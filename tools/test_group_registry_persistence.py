"""Real temporary filesystem tests using a minimal HA Store protocol fake."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest

package = ModuleType("intelbras_mfr")
package.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr")]
sys.modules[package.__name__] = package
from intelbras_mfr.const import STORAGE_KEY, STORAGE_VERSION
from intelbras_mfr.persistence import RegistryPersistence, RegistryStorageError, _atomic_backup
from intelbras_mfr.group_registry_state import GroupRegistryState
from intelbras_mfr.registry import Registry

IEEE = "0x0011223344556677"


class Store:
    def __init__(self, path):
        self.path = path
        self.fail = False
        self.loads = self.saves = 0

    async def async_load(self):
        self.loads += 1
        return json.loads(self.path.read_bytes())["data"] if self.path.exists() else None

    async def async_save(self, data):
        self.saves += 1
        if self.fail:
            raise OSError("synthetic failure")
        raw = json.dumps({"key": STORAGE_KEY, "version": STORAGE_VERSION,
                          "minor_version": 1, "data": data}).encode()
        _atomic_backup(self.path, raw)


class Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / STORAGE_KEY
        self.hass = SimpleNamespace(config=SimpleNamespace(path=lambda *args: str(self.path)),
                                    async_add_executor_job=lambda fn, *args: asyncio.to_thread(fn, *args))
        self.store = Store(self.path)

    def persistence(self, model="LC0001", ieee=IEEE):
        return RegistryPersistence(self.hass, self.store, model_id=model, ieee_addr=ieee)

    async def setup_group(self):
        p = self.persistence()
        await p.load()
        group = await p.mutate_group("create_group", 5, "Morador")
        return p, group

    def proof(self, op, slot=1, **changes):
        return dict(operation_id=op["operation_id"], model_id="LC0001", ieee_addr=IEEE,
                    generation=op["generation"], action=op["action"], group_id=op["group_id"],
                    kind=op["kind"], slot=slot, application_confirmed=True, delivery="confirmed") | changes

    async def test_restart_pending_and_confirm(self):
        p,g = await self.setup_group()
        op = await p.mutate_group("reserve_enroll", g["profile_id"], "rfid", "Tag")
        self.assertEqual(json.loads(self.path.read_bytes())["data"]["operations"][0], op)
        q = self.persistence()
        r = await q.load()
        self.assertEqual(r.pending, op)
        self.assertEqual(r.capacity("rfid")["reserved"], 1)
        with self.assertRaises(ValueError):
            await q.mutate_group("reserve_enroll", g["profile_id"], "pin", "PIN")
        for change in ({"application_confirmed": False}, {"group_id": 6}, {"kind": "pin"},
                       {"ieee_addr": "0x0011223344556678"}, {"delivery": "expired"},
                       {"generation": True}, {"slot": 999}):
            with self.assertRaises(ValueError):
                await q.mutate_group("confirm", self.proof(op) | change)
        result = await q.mutate_group("confirm", self.proof(op))
        self.assertEqual(result["state"], "confirmed")
        self.assertIsNone(GroupRegistryState(IEEE, q.committed).pending)
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm", self.proof(op))
        self.assertEqual(len(q.committed["registry"]["credentials"]), 1)

    async def test_delete_and_uncertain_review(self):
        p,g = await self.setup_group()
        op = await p.mutate_group("reserve_enroll", g["profile_id"], "bio", "Digital")
        row = await p.mutate_group("confirm", self.proof(op))
        delete = await p.mutate_group("reserve_delete", row["record_id"])
        await p.mutate_group("mark_uncertain", delete["operation_id"])
        q = self.persistence()
        r = await q.load()
        self.assertEqual(r.pending["state"], "uncertain")
        self.assertEqual(r.capacity("bio")["used"], 1)
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm", self.proof(delete, slot=2))
        with self.assertRaises(ValueError):
            await q.mutate_group("review_no_effect", delete["operation_id"], owner_verified=False)
        await q.mutate_group("review_no_effect", delete["operation_id"], owner_verified=True)
        second = await q.mutate_group("reserve_delete", row["record_id"])
        await q.mutate_group("confirm", self.proof(second))
        self.assertEqual(q.committed["registry"]["credentials"][0]["state"], "retired")
        self.assertEqual(len(q.committed["operations"]), 3)

    async def test_wrong_model_preserves_legacy_bytes(self):
        old = Registry()
        old.register_user(5, "Morador")
        old.confirm_user(5)
        old.confirm_credential(5, 1, "bio", "Digital")
        await self.store.async_save(old.data)
        raw = self.path.read_bytes()
        p = self.persistence()
        with self.assertRaises(RegistryStorageError):
            await p.load()
        self.assertEqual(self.store.loads, 0)
        self.assertEqual(self.path.read_bytes(), raw)
        legacy = self.persistence("4UYLTLTE")
        restored = await legacy.load()
        self.assertEqual(restored.data, old.data)
        self.assertEqual(self.path.read_bytes(), raw)

    async def test_wrong_ieee_and_legacy_loader(self):
        p,g = await self.setup_group()
        raw = self.path.read_bytes()
        for q in (self.persistence(ieee="0x0011223344556678"), self.persistence("4UYLTLTE")):
            with self.assertRaises(RegistryStorageError):
                await q.load()
        self.assertEqual(self.path.read_bytes(), raw)
        with self.assertRaises(RegistryStorageError):
            await p.save(p.committed)

    async def test_failed_commit_never_returns_reservation(self):
        p,g = await self.setup_group()
        old = deepcopy(p.committed)
        self.store.fail = True
        with self.assertRaises(OSError):
            await p.mutate_group("reserve_enroll", g["profile_id"], "pin", "PIN")
        self.assertEqual(p.committed, old)
        self.assertTrue(p.fault)
        self.assertEqual(json.loads(self.path.read_bytes())["data"], old)
        with self.assertRaises(RegistryStorageError):
            await p.mutate_group("reserve_enroll", g["profile_id"], "pin", "PIN")

    async def test_concurrent_reservations(self):
        p,g = await self.setup_group()
        results = await asyncio.gather(
            p.mutate_group("reserve_enroll",g["profile_id"],"bio","Digital"),
            p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag"),
            return_exceptions=True)
        self.assertEqual(sum(isinstance(r, dict) for r in results), 1)
        self.assertEqual(sum(isinstance(r, ValueError) for r in results), 1)
        self.assertEqual(len(p.committed["operations"]), 1)

    async def test_corrupt_and_missing_file_no_auto_restore(self):
        p,g = await self.setup_group()
        op = await p.mutate_group("reserve_enroll",g["profile_id"],"pin","PIN")
        broken = deepcopy(p.committed)
        broken["operations"][0]["group_id"] = 7
        await self.store.async_save(broken)
        raw = self.path.read_bytes()
        with self.assertRaises(RegistryStorageError):
            await self.persistence().load()
        self.assertEqual(self.path.read_bytes(), raw)
        self.path.unlink()
        with self.assertRaises(RegistryStorageError):
            await self.persistence().load()
        self.assertFalse(self.path.exists())

    def temporal(self, category=32, reference=1, start=1796640000, duration=600):
        return {"category": category, "reference": reference, "start": start, "end": start+duration,
                "days": 127 if category==32 else 0, "from": 60 if category==32 else 0, "to": 120 if category==32 else 0}

    def dynamic(self, start=1796640000):
        return {"category":None,"reference":None,"start":start,"end":start+300,"days":None,"from":None,"to":None}

    def temporal_proof(self, op, slot=1, **changes):
        return dict(operation_id=op["operation_id"],model_id="LC0001",ieee_addr=IEEE,
                    generation=op["generation"],action=op["action"],kind=op["kind"],slot=slot,
                    profile=op["profile"],application_confirmed=True,delivery="confirmed") | changes

    async def test_temporal_create_edit_delete(self):
        p,g = await self.setup_group()
        profile = self.temporal()
        op = await p.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        q = self.persistence()
        r = await q.load()
        self.assertEqual(r.pending,op)
        self.assertEqual(r.capacity("temporary")["reserved"],1)
        with self.assertRaises(ValueError):
            await q.mutate_group("reserve_enroll",g["profile_id"],"pin","PIN")
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm",self.temporal_proof(op,profile=profile | {"reference":2}))
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm",self.temporal_proof(op,delivery="expired"))
        row = await q.mutate_group("confirm",self.temporal_proof(op))
        record_id = row["record_id"]
        updated = profile | {"end":profile["end"]+300,"days":31}
        edit = await q.mutate_group("reserve_temporal_edit",record_id,updated,at=profile["start"]+5)
        self.assertEqual(q.committed["registry"]["credentials"][0]["end"],profile["end"])
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm",self.temporal_proof(edit,slot=2))
        await q.mutate_group("confirm",self.temporal_proof(edit))
        self.assertEqual(q.committed["registry"]["credentials"][0]["end"],updated["end"])
        self.assertEqual(q.committed["operations"][0]["profile"],profile)
        delete = await q.mutate_group("reserve_temporal_delete",record_id)
        await q.mutate_group("mark_uncertain",delete["operation_id"])
        r = await self.persistence().load()
        self.assertEqual(r.capacity("temporary")["used"],1)
        await q.mutate_group("confirm",self.temporal_proof(delete))
        self.assertEqual(q.committed["registry"]["credentials"][0]["state"],"retired")
        replacement = await q.mutate_group("reserve_temporal_create","temporary","Outro",profile)
        new = await q.mutate_group("confirm",self.temporal_proof(replacement))
        self.assertNotEqual(new["record_id"],record_id)
        self.assertEqual((await self.persistence().load()).data,q.committed)

    async def test_dynamic_and_otp_review(self):
        p,_ = await self.setup_group()
        profile = self.dynamic()
        op = await p.mutate_group("reserve_temporal_create","dynamic","Visita",profile)
        row = await p.mutate_group("confirm",self.temporal_proof(op,slot=None))
        with self.assertRaises(ValueError):
            await p.mutate_group("reserve_temporal_create","dynamic","Outro",profile)
        with self.assertRaises(ValueError):
            await p.mutate_group("reserve_temporal_delete",row["record_id"])
        for at,verified in ((profile["end"]+59,True),(profile["end"]+60,False)):
            with self.assertRaises(ValueError):
                await p.mutate_group("review_temporal_inactive",row["record_id"],owner_verified=verified,at=at)
        await p.mutate_group("review_temporal_inactive",row["record_id"],owner_verified=True,at=profile["end"]+60)
        otp = self.temporal(category=0,duration=86400)
        op = await p.mutate_group("reserve_temporal_create","temporary","Visita",otp)
        row = await p.mutate_group("confirm",self.temporal_proof(op))
        with self.assertRaises(ValueError):
            await p.mutate_group("reserve_temporal_edit",row["record_id"],otp,at=otp["start"]+1)
        await p.mutate_group("review_temporal_inactive",row["record_id"],owner_verified=True,at=otp["start"]+1)
        self.assertEqual([r["state"] for r in p.committed["registry"]["credentials"]],["expired","consumed"])
        self.assertEqual((await self.persistence().load()).data,p.committed)

    async def test_uncertain_temporal_recovery(self):
        p,_ = await self.setup_group()
        profile = self.dynamic()
        op = await p.mutate_group("reserve_temporal_create","dynamic","Visita",profile)
        await p.mutate_group("mark_uncertain",op["operation_id"])
        q = self.persistence()
        await q.load()
        with self.assertRaises(ValueError):
            await q.mutate_group("review_pending_temporal_inactive",op["operation_id"],owner_verified=True,at=profile["end"])
        await q.mutate_group("review_pending_temporal_inactive",op["operation_id"],owner_verified=True,at=profile["end"]+60)
        self.assertEqual(q.committed["registry"]["credentials"],[])
        profile = self.temporal()
        op = await q.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        row = await q.mutate_group("confirm",self.temporal_proof(op))
        updated = profile | {"end":profile["end"]+600}
        edit = await q.mutate_group("reserve_temporal_edit",row["record_id"],updated,at=profile["start"]+1)
        await q.mutate_group("mark_uncertain",edit["operation_id"])
        with self.assertRaises(ValueError):
            await q.mutate_group("review_pending_temporal_inactive",edit["operation_id"],owner_verified=True,at=profile["end"]+60)
        await q.mutate_group("review_pending_temporal_inactive",edit["operation_id"],owner_verified=True,at=updated["end"]+60)
        self.assertEqual(q.committed["registry"]["credentials"][0]["state"],"expired")
        self.assertEqual((await self.persistence().load()).data,q.committed)

    async def test_temporal_validation_and_storage_failure(self):
        p,_ = await self.setup_group()
        profile = self.temporal()
        for invalid in (profile | {"pin":"123456"},profile | {"days":True},
                        profile | {"end":profile["start"]+599},profile | {"from":120}):
            with self.assertRaises(ValueError):
                await p.mutate_group("reserve_temporal_create","temporary","Visita",invalid)
        op = await p.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        prior = deepcopy(p.committed)
        self.store.fail = True
        with self.assertRaises(OSError):
            await p.mutate_group("confirm",self.temporal_proof(op))
        self.assertEqual(p.committed,prior)
        self.store.fail = False
        self.assertEqual((await self.persistence().load()).pending,op)
        broken = deepcopy(prior)
        broken["operations"][0]["profile"]["pin"]="123456"
        await self.store.async_save(broken)
        with self.assertRaises(RegistryStorageError):
            await self.persistence().load()

    async def test_group_delete_requires_verified_empty_and_exact_reply(self):
        p,g = await self.setup_group()
        with self.assertRaises(ValueError):
            await p.mutate_group("reserve_group_delete",g["profile_id"],owner_verified_empty=False)
        op = await p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag")
        row = await p.mutate_group("confirm",self.proof(op))
        with self.assertRaises(ValueError):
            await p.mutate_group("reserve_group_delete",g["profile_id"],owner_verified_empty=True)
        delete = await p.mutate_group("reserve_delete",row["record_id"])
        await p.mutate_group("confirm",self.proof(delete))
        op = await p.mutate_group("reserve_group_delete",g["profile_id"],owner_verified_empty=True)
        await p.mutate_group("mark_uncertain",op["operation_id"])
        q = self.persistence()
        restored = await q.load()
        self.assertEqual(restored.pending["state"],"uncertain")
        for bad in ({"slot":1},{"group_id":6},{"kind":"pin"},{"application_confirmed":False}):
            with self.assertRaises(ValueError):
                await q.mutate_group("confirm",self.proof(op,slot=999) | bad)
        await q.mutate_group("confirm",self.proof(op,slot=999))
        new = await q.mutate_group("create_group",5,"Outro")
        self.assertNotEqual(new["profile_id"],g["profile_id"])
        self.assertEqual(q.committed["registry"]["groups"][0]["state"],"retired")
        self.assertEqual((await self.persistence().load()).data,q.committed)

    async def test_factory_reset_preserves_history_and_supersedes_pending(self):
        p,g = await self.setup_group()
        enroll = await p.mutate_group("reserve_enroll",g["profile_id"],"bio","Digital")
        row = await p.mutate_group("confirm",self.proof(enroll))
        profile = self.temporal()
        create = await p.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        temporal = await p.mutate_group("confirm",self.temporal_proof(create))
        edit = await p.mutate_group("reserve_temporal_edit",temporal["record_id"],
                   profile | {"end":profile["end"]+300},at=profile["start"]+1)
        await p.mutate_group("mark_uncertain",edit["operation_id"])
        args = dict(ieee_addr=IEEE,expected_generation=0,confirmation="OWNER_VERIFIED_FACTORY_RESET",at=1796641000)
        for bad in ({"ieee_addr":"0x0011223344556678"},{"expected_generation":True},{"confirmation":"reset"}):
            with self.assertRaises(ValueError):
                await p.mutate_group("review_factory_reset",**(args | bad))
        reset = await p.mutate_group("review_factory_reset",**args)
        self.assertEqual(reset["superseded_operation_id"],edit["operation_id"])
        q = self.persistence()
        restored = await q.load()
        self.assertIsNone(restored.pending)
        self.assertEqual(restored.data["registry"]["generation"],1)
        self.assertEqual([r["state"] for r in restored.data["registry"]["credentials"]],["retired","retired"])
        self.assertEqual(restored.data["operations"][-2]["state"],"superseded_reset")
        self.assertEqual(restored.data["registry"]["credentials"][1]["end"],profile["end"])
        with self.assertRaises(ValueError):
            await q.mutate_group("confirm",self.temporal_proof(edit))
        with self.assertRaises(ValueError):
            await q.mutate_group("review_factory_reset",**args)
        new = await q.mutate_group("create_group",5,"Morador")
        self.assertNotEqual(new["profile_id"],g["profile_id"])
        op = await q.mutate_group("reserve_enroll",new["profile_id"],"bio","Digital")
        current = await q.mutate_group("confirm",self.proof(op))
        self.assertNotEqual(current["record_id"],row["record_id"])
        await q.mutate_group("review_factory_reset",**(args | {"expected_generation":1,"at":1796642000}))
        self.assertEqual((await self.persistence().load()).data,q.committed)
        self.assertEqual(q.committed["registry"]["generation"],2)

    async def test_reset_pending_create_and_corrupt_generation(self):
        p,_ = await self.setup_group()
        op = await p.mutate_group("reserve_temporal_create","dynamic","Visita",self.dynamic())
        await p.mutate_group("review_factory_reset",ieee_addr=IEEE,expected_generation=0,
                             confirmation="OWNER_VERIFIED_FACTORY_RESET",at=1796641000)
        self.assertEqual(p.committed["registry"]["credentials"],[])
        self.assertEqual(p.committed["operations"][0]["state"],"superseded_reset")
        broken = deepcopy(p.committed)
        broken["operations"].pop()
        await self.store.async_save(broken)
        with self.assertRaises(RegistryStorageError):
            await self.persistence().load()

    async def test_reset_failure_keeps_old_generation_and_reservation(self):
        p,g = await self.setup_group()
        op = await p.mutate_group("reserve_group_delete",g["profile_id"],owner_verified_empty=True)
        before = deepcopy(p.committed)
        self.store.fail = True
        with self.assertRaises(OSError):
            await p.mutate_group("review_factory_reset",ieee_addr=IEEE,expected_generation=0,
                                 confirmation="OWNER_VERIFIED_FACTORY_RESET",at=1796641000)
        self.assertEqual(p.committed,before)
        self.assertTrue(p.fault)
        self.store.fail = False
        self.assertEqual((await self.persistence().load()).pending,op)

    async def test_permanent_v1_bridge_commits_before_ack_and_handles_replay(self):
        from intelbras_mfr.credential_bridge import reserved_request, commit_evidence, mailbox_request
        p,g = await self.setup_group()
        op = await p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag")
        request = reserved_request(p,op["operation_id"],now_ms=1796640000000)
        self.assertEqual(request["operation_id"],op["operation_id"])
        self.assertEqual(request["parameters"],{"generation":0,"group_id":5,"kind":"rfid"})
        with self.assertRaises(ValueError):
            mailbox_request(p,op["operation_id"],now_ms=1796640000000,action="credential.ack")
        evidence = self.proof(op) | {"version":1}
        with self.assertRaises(ValueError):
            await commit_evidence(p,evidence,trusted_live_message=False,now_ms=1796640000000)
        with self.assertRaises(ValueError):
            await commit_evidence(p,evidence | {"slot":True},trusted_live_message=True,now_ms=1796640000000)
        ack = await commit_evidence(p,evidence,trusted_live_message=True,now_ms=1796640000000)
        self.assertEqual(ack["operation"],"credential.ack")
        self.assertEqual(ack["parameters"]["expected_operation_id"],op["operation_id"])
        self.assertEqual(json.loads(self.path.read_bytes())["data"]["operations"][0]["state"],"confirmed")
        q=self.persistence();await q.load()
        await commit_evidence(q,evidence,trusted_live_message=True,now_ms=1796640000000)
        self.assertEqual(len(q.committed["registry"]["credentials"]),1)
        with self.assertRaises(ValueError):
            await commit_evidence(q,evidence | {"slot":2},trusted_live_message=True,now_ms=1796640000000)

    async def test_evidence_storage_failure_no_ack(self):
        from intelbras_mfr.credential_bridge import commit_evidence
        p,g=await self.setup_group()
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"bio","Digital")
        self.store.fail=True
        with self.assertRaises(OSError):
            await commit_evidence(p,self.proof(op) | {"version":1},trusted_live_message=True,now_ms=1796640000000)
        self.assertEqual(p.committed["operations"][0]["state"],"reserved")
    async def test_temporal_bridge_exact_profile_and_null_dynamic_slot(self):
        from intelbras_mfr.credential_bridge import reserved_request, commit_evidence
        p,_=await self.setup_group()
        profile=self.dynamic()
        op=await p.mutate_group("reserve_temporal_create","dynamic","Visita",profile)
        req=reserved_request(p,op["operation_id"],now_ms=1796640000000)
        self.assertEqual(req["operation"],"temporal.create")
        self.assertEqual(req["parameters"]["profile"],profile)
        evidence=self.temporal_proof(op,slot=None) | {"version":1}
        with self.assertRaises(ValueError):
            await commit_evidence(p,evidence | {"pin":"12345678"},trusted_live_message=True,now_ms=1796640000000)
        with self.assertRaises(ValueError):
            await commit_evidence(p,evidence | {"profile":profile | {"end":profile["end"]+1}},trusted_live_message=True,now_ms=1796640000000)
        ack=await commit_evidence(p,evidence,trusted_live_message=True,now_ms=1796640000000)
        self.assertEqual(ack["operation"],"credential.ack")
        self.assertIsNone(p.committed["registry"]["credentials"][0]["slot"])
        await commit_evidence(p,evidence,trusted_live_message=True,now_ms=1796640000000)
        self.assertEqual(len(p.committed["registry"]["credentials"]),1)

    async def test_mailbox_review_requires_durable_review_and_cancellation_matches_enrollment(self):
        from intelbras_mfr.credential_bridge import mailbox_request
        p,g=await self.setup_group()
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"pin","PIN")
        kwargs=dict(now_ms=1796640000000)
        req=mailbox_request(p,op["operation_id"],action="credential.cancel",**kwargs)
        self.assertEqual(req["parameters"]["expected_operation_id"],op["operation_id"])
        with self.assertRaises(ValueError):
            mailbox_request(p,op["operation_id"],action="credential.review",**kwargs)
        await p.mutate_group("review_no_effect",op["operation_id"],owner_verified=True)
        self.assertEqual(mailbox_request(p,op["operation_id"],action="credential.review",**kwargs)["parameters"]["confirm"],"OWNER_VERIFIED_NO_EFFECT")
        with self.assertRaises(ValueError):
            mailbox_request(p,op["operation_id"],action="credential.cancel",**kwargs)
        profile=self.dynamic()
        op=await p.mutate_group("reserve_temporal_create","dynamic","Visita",profile)
        with self.assertRaises(ValueError):
            mailbox_request(p,op["operation_id"],action="credential.review_expired",**kwargs)
        await p.mutate_group("review_pending_temporal_inactive",op["operation_id"],owner_verified=True,at=profile["end"]+60)
        self.assertEqual(mailbox_request(p,op["operation_id"],action="credential.review_expired",**kwargs)["parameters"]["confirm"],"OWNER_VERIFIED_INACTIVE_CREDENTIAL")

    async def test_reset_bridge_requires_durable_matching_reconciliation(self):
        from intelbras_mfr.reset_bridge import reset_request,commit_reset_evidence
        from intelbras_mfr.credential_bridge import reserved_request
        p,g=await self.setup_group()
        reset=await p.mutate_group("review_factory_reset",ieee_addr=IEEE,expected_generation=0,
                       confirmation="OWNER_VERIFIED_FACTORY_RESET",at=1796640000)
        new=await p.mutate_group("create_group",5,"Morador")
        op=await p.mutate_group("reserve_enroll",new["profile_id"],"bio","Digital")
        now=1796640010000
        req=reset_request(p,now_ms=now,action="registry.reset_reconcile")
        self.assertEqual(req["parameters"]["reset_id"],reset["operation_id"])
        with self.assertRaises(ValueError):
            reserved_request(p,op["operation_id"],now_ms=now)
        evidence=dict(version=1,model_id="LC0001",ieee_addr=IEEE,reset_id=reset["operation_id"],
                      old_generation=0,new_generation=1,state="reconciled",applied_at=now)
        for bad in ({"new_generation":2},{"reset_id":"f"*32},{"applied_at":now+1}):
            with self.assertRaises(ValueError):
                await commit_reset_evidence(p,evidence | bad,trusted_live_message=True,now_ms=now)
        with self.assertRaises(ValueError):
            await commit_reset_evidence(p,evidence,trusted_live_message=False,now_ms=now)
        await commit_reset_evidence(p,evidence,trusted_live_message=True,now_ms=now)
        q=self.persistence();await q.load()
        with self.assertRaises(ValueError):
            reserved_request(q,op["operation_id"],now_ms=now+14999)
        self.assertEqual(reserved_request(q,op["operation_id"],now_ms=now+15000)["parameters"]["generation"],1)
        await commit_reset_evidence(q,evidence,trusted_live_message=True,now_ms=now+15000)
        self.assertEqual(q.committed["operations"][0]["reconciled_at"],now)

    async def managed_runtime(self, p, *, enabled=True):
        from intelbras_mfr.managed_runtime import ManagedCredentialRuntime
        from intelbras_mfr.router import MFRDeviceRouter
        router = MFRDeviceRouter("lab/z2m", IEEE, "LC0001", managed_model=True)
        callbacks, sent = {}, []
        async def subscribe(topic, handler, *, qos):
            self.assertEqual(qos, 1)
            callbacks[topic] = handler
            return lambda: callbacks.pop(topic, None)
        async def publish(topic, raw, *, qos, retain):
            self.assertEqual(qos, 1)
            self.assertIs(retain, False)
            req = json.loads(json.loads(raw)["mfr_operation_v1"])
            sent.append((topic, req))
        async def user(user_id):
            return SimpleNamespace(is_active=True, is_admin=user_id == "admin")
        self.hass.auth = SimpleNamespace(async_get_user=user)
        self.hass.is_running = True
        runtime = ManagedCredentialRuntime(self.hass, p, router, subscribe=subscribe,
                   publish=publish, allow_transmit=lambda: enabled, now_ms=lambda: 1796640000000)
        await runtime.start()
        self.addAsyncCleanup(runtime.close)
        runtime.broker_state(True)
        async def receive(topic, payload, retain=False):
            await callbacks[topic](SimpleNamespace(topic=topic, payload=payload, retain=retain))
        await receive(router.bridge_devices_topic, json.dumps([
            dict(model_id="LC0001", ieee_address=IEEE, friendly_name="lock")]), True)
        await receive(router.bridge_state_topic, "online", True)
        self.assertEqual(sent, [])
        return runtime, callbacks, sent, receive

    async def test_managed_runtime_dispatch_and_live_evidence(self):
        p,g = await self.setup_group()
        runtime, callbacks, sent, receive = await self.managed_runtime(p)
        with self.assertRaises(ValueError):
            await runtime.reserve_and_send("viewer","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        self.assertEqual(p.committed["operations"], [])
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        op = p.committed["operations"][0]
        self.assertEqual(op["state"], "uncertain")
        self.assertEqual(sent[0][0], "lab/z2m/lock/set")
        self.assertEqual(sent[0][1]["operation_id"], oid)
        self.assertEqual(json.loads(self.path.read_bytes())["data"]["operations"][0]["state"],"uncertain")
        topic = runtime.topic("credential_evidence_v1")
        proof = self.proof(op) | {"version":1}
        await receive(topic,json.dumps(proof),True)
        await receive(topic,json.dumps(proof | {"ieee_addr":"0x0011223344556678"}))
        await receive(topic,json.dumps(proof)[:-1]+',"version":1}')
        self.assertEqual(len(sent),1)
        self.assertEqual(p.committed["operations"][0]["state"],"uncertain")
        await receive(topic,json.dumps(proof))
        self.assertEqual(p.committed["operations"][0]["state"],"confirmed")
        self.assertEqual(sent[-1][1]["operation"],"credential.ack")
        await receive(topic,json.dumps(proof))
        self.assertEqual(len(p.committed["registry"]["credentials"]),1)
        self.assertEqual(sent[-1][1]["operation"],"credential.ack")
        with self.assertRaises(ValueError):
            await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        req = sent[-1][1]
        result = self.local_completion(req)
        await receive(runtime.topic("operation_result_v1"),json.dumps(result),True)
        self.assertNotIn("mailbox_reconciled",p.committed["operations"][0])
        await receive(runtime.topic("operation_result_v1"),json.dumps(result | {"reason":"operation_failed_or_uncertain"}))
        self.assertNotIn("mailbox_reconciled",p.committed["operations"][0])
        await receive(runtime.topic("operation_result_v1"),json.dumps(result))
        self.assertTrue(p.committed["operations"][0]["mailbox_reconciled"])
        await runtime.close()
        self.assertEqual(callbacks,{})

    async def test_managed_runtime_restart_never_resends(self):
        p,g = await self.setup_group()
        runtime, _, sent, _ = await self.managed_runtime(p)
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        await runtime.close()
        q = self.persistence()
        await q.load()
        restarted, _, again, receive = await self.managed_runtime(q)
        self.assertEqual(again, [])
        with self.assertRaises(ValueError):
            await restarted.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        await restarted.replay_evidence("admin",oid)
        self.assertEqual([req["operation"] for _,req in again],["credential.result"])
        await receive(restarted.topic("credential_evidence_v1"),json.dumps(self.proof(q.committed["operations"][0]) | {"version":1}))
        self.assertEqual(q.committed["operations"][0]["state"],"confirmed")
        self.assertEqual([req["operation"] for _,req in again],["credential.result","credential.ack"])

    async def test_managed_runtime_failed_storage_or_route_never_publishes(self):
        p,g = await self.setup_group()
        runtime, _, sent, receive = await self.managed_runtime(p)
        await receive(runtime.router.bridge_devices_topic,json.dumps([
            dict(model_id="4UYLTLTE",ieee_address=IEEE,friendly_name="lock")]),True)
        with self.assertRaises(ValueError):
            await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        await receive(runtime.router.bridge_devices_topic,json.dumps([
            dict(model_id="LC0001",ieee_address=IEEE,friendly_name="lock")]),True)
        self.store.fail = True
        with self.assertRaises(OSError):
            await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        self.assertEqual(sent,[])

    async def test_managed_runtime_publish_failure_preserves_uncertainty(self):
        p,g = await self.setup_group()
        runtime, _, sent, _ = await self.managed_runtime(p)
        async def fail(*args, **kwargs):
            raise OSError("MQTT offline")
        runtime._publish = fail
        with self.assertRaises(OSError):
            await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        self.assertEqual(p.committed["operations"][0]["state"],"uncertain")
        self.assertEqual(sent,[])

    def local_completion(self, req):
        return dict(version=1, operation_id=req["operation_id"], operation=req["operation"],
                    target=req["target"], observed_at="2026-12-07T12:00:00Z", stage="submission",
                    submission="not_sent", delivery=None, application_confirmed=False,
                    physical_confirmed=False, reason="local_operation_completed")

    async def test_managed_review_reconciliation_survives_restart(self):
        p,g = await self.setup_group()
        runtime, _, sent, _ = await self.managed_runtime(p)
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        with self.assertRaises(ValueError):
            await runtime.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        runtime._now = lambda: 1796640140000
        await runtime.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        self.assertEqual(p.committed["operations"][0]["state"],"reviewed_no_effect")
        self.assertEqual(sent[-1][1]["operation"],"credential.review")
        await runtime.close()
        q = self.persistence()
        await q.load()
        restarted, _, again, receive = await self.managed_runtime(q)
        self.assertEqual(again, [])
        with self.assertRaises(ValueError):
            await restarted.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        await restarted.reconcile_mailbox("admin",oid)
        req = again[-1][1]
        self.assertEqual(req["operation"],"credential.review")
        await receive(restarted.topic("operation_result_v1"),json.dumps(self.local_completion(req)))
        self.assertTrue(q.committed["operations"][0]["mailbox_reconciled"])
        await restarted.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        self.assertEqual([req["operation"] for _,req in again],["credential.review","credential.enroll"])

    def progress_message(self, op, event="enrollment_observed", **fields):
        return dict(version=1, operation_id=op["operation_id"], model_id="LC0001",
                    ieee_addr=IEEE, generation=op["generation"], group_id=op["group_id"],
                    kind=op["kind"], event=event, application_confirmed=False) | fields

    async def test_managed_enrollment_progress_and_cancel_racing_success(self):
        p,g = await self.setup_group()
        runtime, _, sent, receive = await self.managed_runtime(p)
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        op = p.committed["operations"][0]
        topic = runtime.topic("credential_progress_v1")
        start = self.progress_message(op,stage=0,slot_ref=4,progress=3,detail=0)
        with self.assertRaises(ValueError):
            await runtime.cancel_enrollment("admin",oid)
        for bad in (start | {"generation":1}, start | {"kind":"pin"}, start | {"progress":5},
                    start | {"pin":"123456"}, start | {"application_confirmed":True}):
            await receive(topic,json.dumps(bad))
        await receive(topic,json.dumps(start),True)
        self.assertFalse((await runtime.enrollment_status("admin",oid))["cancel_available"])
        await receive(topic,json.dumps(start))
        self.assertTrue((await runtime.enrollment_status("admin",oid))["cancel_available"])
        await receive(topic,json.dumps(start | {"stage":252,"progress":1}))
        await receive(topic,json.dumps(start | {"stage":252,"progress":2,"detail":1}))
        status = await runtime.enrollment_status("admin",oid)
        self.assertEqual((status["observed_readings"],status["last_reading"]),(1,"rejected"))
        await receive(topic,json.dumps(start | {"stage":252,"slot_ref":5,"progress":3}))
        self.assertEqual((await runtime.enrollment_status("admin",oid))["observed_readings"],1)
        with self.assertRaises(ValueError):
            await runtime.cancel_enrollment("viewer",oid)
        runtime._now = lambda: 1796640020000
        await runtime.cancel_enrollment("admin",oid)
        cancel = sent[-1][1]
        self.assertEqual(cancel["operation"],"credential.cancel")
        self.assertEqual(p.committed["operations"][0]["cancel_id"],cancel["operation_id"])
        with self.assertRaises(ValueError):
            await runtime.cancel_enrollment("admin",oid)
        close = self.progress_message(op,"cancel_reply_correlated",cancel_id=cancel["operation_id"],requires_review=True)
        await receive(topic,json.dumps(close | {"cancel_id":"f"*32}))
        self.assertEqual((await runtime.enrollment_status("admin",oid))["state"],"cancel_requested")
        await receive(topic,json.dumps(close))
        self.assertEqual((await runtime.enrollment_status("admin",oid))["state"],"cancel_reply_requires_review")
        self.assertEqual(p.committed["operations"][0]["state"],"uncertain")
        await receive(topic,json.dumps(start | {"stage":255}))
        self.assertFalse((await runtime.enrollment_status("admin",oid))["application_confirmed"])
        await receive(runtime.topic("credential_evidence_v1"),json.dumps(self.proof(op,slot=4) | {"version":1}))
        self.assertTrue((await runtime.enrollment_status("admin",oid))["application_confirmed"])
        self.assertEqual(len(p.committed["registry"]["credentials"]),1)

    async def test_managed_cancel_restart_and_review_window(self):
        p,g = await self.setup_group()
        runtime, _, sent, receive = await self.managed_runtime(p)
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        op = p.committed["operations"][0]
        start = self.progress_message(op,stage=0,slot_ref=1,progress=2,detail=0)
        await receive(runtime.topic("credential_progress_v1"),json.dumps(start))
        runtime._now = lambda: 1796640020000
        await runtime.cancel_enrollment("admin",oid)
        await runtime.close()
        q = self.persistence()
        await q.load()
        restarted, _, again, receive = await self.managed_runtime(q)
        await receive(restarted.topic("credential_progress_v1"),json.dumps(start))
        self.assertEqual((await restarted.enrollment_status("admin",oid))["state"],"requires_review")
        with self.assertRaises(ValueError):
            await restarted.cancel_enrollment("admin",oid)
        restarted._now = lambda: 1796640140000
        with self.assertRaises(ValueError):
            await restarted.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        restarted._now = lambda: 1796640160000
        await restarted.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        self.assertEqual([req["operation"] for _,req in again],["credential.review"])

    async def test_managed_physical_abort_and_route_change(self):
        p,g = await self.setup_group()
        runtime, _, sent, receive = await self.managed_runtime(p)
        oid = await runtime.reserve_and_send("admin","reserve_enroll",g["profile_id"],"rfid","Tag",owner_confirmed=True)
        op = p.committed["operations"][0]
        topic = runtime.topic("credential_progress_v1")
        start = self.progress_message(op,stage=0,slot_ref=1,progress=1,detail=0)
        await receive(topic,json.dumps(start))
        await receive(topic,json.dumps(start | {"stage":253,"progress":0,"detail":8}))
        status = await runtime.enrollment_status("admin",oid)
        self.assertEqual(status["state"],"terminated_requires_review")
        self.assertEqual(status["detail"],8)
        self.assertFalse(status["cancel_available"])
        with self.assertRaises(ValueError):
            await runtime.cancel_enrollment("admin",oid)
        runtime.broker_state(False)
        runtime.broker_state(True)
        await receive(runtime.router.bridge_state_topic,"online",True)
        await receive(topic,json.dumps(start))
        self.assertEqual((await runtime.enrollment_status("admin",oid))["state"],"requires_review")
        self.assertEqual(len(sent),1)

    def auth_message(self, req, now, event, **fields):
        from datetime import datetime, timezone
        return dict(version=1,model_id="LC0001",ieee_addr=IEEE,operation_id=req["operation_id"],
            operation=req["operation"],event=event,
            observed_at=datetime.fromtimestamp(now/1000,timezone.utc).isoformat()) | fields

    async def test_managed_control_inspect_register_remote_and_no_optimism(self):
        p,g = await self.setup_group()
        rt,_,sent,receive = await self.managed_runtime(p)
        now = [1796640000000]
        rt._now = lambda: now[0]
        with self.assertRaises(ValueError):
            await rt.control_request("admin","remote.unlock",{})
        with self.assertRaises(ValueError):
            await rt.control_request("viewer","authorization.inspect",{})
        await rt.control_request("admin","authorization.inspect",{})
        req=sent[-1][1]
        topic=rt.topic("remote_authorization_status")
        status=self.auth_message(req,now[0],"status",state="unregistered",expires_at=None,
                                 registration_operation_id=None,control_operation_id=None)
        await receive(topic,json.dumps(status),True)
        await receive(topic,json.dumps(status | {"code":"12345678"}))
        self.assertIsNone((await rt.control_status("admin"))["authorization"])
        await receive(topic,json.dumps(status))
        self.assertEqual((await rt.control_status("admin"))["authorization"]["state"],"unregistered")
        now[0]+=15000
        await rt.control_request("admin","authorization.register",{"confirm":"OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"})
        req=sent[-1][1]
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        confirmed=self.auth_message(req,now[0],"registration_confirmed",state="registered",
                         expires_at=now[0]//1000+600,registration_operation_id=req["operation_id"],control_operation_id=None)
        await receive(topic,json.dumps(confirmed | {"registration_operation_id":"f"*32}))
        self.assertIsNone((await rt.control_status("admin"))["authorization"])
        await receive(topic,json.dumps(confirmed))
        now[0]+=60000
        await rt.control_request("admin","remote.unlock",{})
        req=sent[-1][1]
        await receive(topic,json.dumps(self.auth_message(req,now[0],"remote_application_accepted",physical_confirmed=False)))
        result=await rt.control_status("admin")
        self.assertEqual(result["operation"]["state"],"remote_application_accepted")
        self.assertFalse(result["operation"]["physical_confirmed"])
        now[0]+=60000
        with self.assertRaises(ValueError):
            await rt.control_request("admin","remote.unlock",{})

    async def test_automatic_authorization_renewal_durable_single_attempt(self):
        p,g = await self.setup_group()
        rt,_,sent,receive = await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        rt._auto_renew=lambda:True
        await rt._renewal_tick()
        self.assertEqual(sent,[])
        now[0]+=30000
        await rt._renewal_tick()
        req=sent[-1][1]
        self.assertEqual(req["operation"],"authorization.inspect")
        registration="a"*32
        end=now[0]//1000+240
        status=self.auth_message(req,now[0],"status",state="registered",expires_at=end,
                                 registration_operation_id=registration,control_operation_id=None)
        await receive(rt.topic("remote_authorization_status"),json.dumps(status))
        now[0]+=30000
        await rt._renewal_tick()
        req=sent[-1][1]
        self.assertEqual(req["operation"],"authorization.renew")
        self.assertEqual(req["parameters"],{"expected_operation_id":registration})
        self.assertEqual(p.committed["authorization_renewal_attempt"]["operation_id"],req["operation_id"])
        await rt.close()
        q=self.persistence();await q.load()
        restarted,_,again,receive=await self.managed_runtime(q)
        restarted._now=lambda:now[0]
        restarted._auto_renew=lambda:True
        now[0]+=60000
        await restarted._renewal_tick()
        req=again[-1][1]
        self.assertEqual(req["operation"],"authorization.inspect")
        await receive(restarted.topic("remote_authorization_status"),json.dumps(
            self.auth_message(req,now[0],"status",state="registered",expires_at=end,
                              registration_operation_id=registration,control_operation_id=None)))
        now[0]+=30000
        await restarted._renewal_tick()
        self.assertEqual(len(again),1)
        self.assertEqual(q.committed["authorization_renewal_attempt"]["registration_id"],registration)

    async def test_annual_renewal_waits_until_seven_day_window(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000+30000]
        rt._now=lambda:now[0]
        rt._auto_renew=lambda:True
        await rt._renewal_tick()
        registration="a"*32
        end=now[0]//1000+365*86400
        async def report():
            req=sent[-1][1]
            await receive(rt.topic("remote_authorization_status"),json.dumps(
                self.auth_message(req,now[0],"status",state="registered",expires_at=end,
                                  registration_operation_id=registration,control_operation_id=None)))
        await report()
        now[0]+=30000
        await rt._renewal_tick()
        self.assertEqual(len(sent),1)
        now[0]=(end-7*86400)*1000
        await rt._renewal_tick()
        self.assertEqual(sent[-1][1]["operation"],"authorization.inspect")
        await report()
        now[0]+=15000
        await rt._renewal_tick()
        self.assertEqual(sent[-1][1]["operation"],"authorization.renew")
        self.assertEqual(len(sent),3)

    async def test_native_on_demand_inspect_releases_only_on_correlated_status(self):
        import asyncio
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        with self.assertRaises(ValueError):
            await rt.native_position_request("viewer","unlocked")
        self.assertEqual(sent,[])
        task=asyncio.create_task(rt.native_position_request("admin","unlocked"))
        try:
            for _ in range(40):
                if sent:
                    break
                await asyncio.sleep(0)
            req=sent[-1][1]
            self.assertEqual(req["operation"],"authorization.inspect")
            self.assertFalse(rt.controls.idle(now[0]))
            row=self.auth_message(req,now[0],"status",state="registered",
                expires_at=now[0]//1000+365*86400,registration_operation_id="a"*32,control_operation_id=None)
            await receive(rt.topic("remote_authorization_status"),json.dumps(row),True)
            await receive(rt.topic("remote_authorization_status"),json.dumps(row | {"operation_id":"f"*32}))
            self.assertFalse(rt.controls.idle(now[0]))
            self.assertEqual(len(sent),1)
            await receive(rt.topic("remote_authorization_status"),json.dumps(row))
            for _ in range(40):
                if len(sent)==2:
                    break
                await asyncio.sleep(0)
            self.assertEqual(sent[-1][1]["operation"],"remote.unlock")
            self.assertEqual(rt.controls.quiet_until,now[0]+60000)
            self.assertEqual(len(sent),2)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

    async def test_native_on_demand_inspect_refuses_unregistered(self):
        import asyncio
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        task=asyncio.create_task(rt.native_position_request("admin","locked"))
        for _ in range(40):
            if sent:
                break
            await asyncio.sleep(0)
        req=sent[-1][1]
        self.assertEqual(req["operation"],"authorization.inspect")
        await receive(rt.topic("remote_authorization_status"),json.dumps(
            self.auth_message(req,rt._now(),"status",state="unregistered",expires_at=None,
                registration_operation_id=None,control_operation_id=None)))
        with self.assertRaises(ValueError):
            await asyncio.wait_for(task,1)
        self.assertEqual(len(sent),1)

    async def test_automatic_renewal_never_registers_or_interrupts_pending(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000+30000]
        rt._now=lambda:now[0]
        await rt._renewal_tick()
        self.assertEqual(sent,[])
        rt._auto_renew=lambda:True
        await rt._renewal_tick()
        req=sent[-1][1]
        await receive(rt.topic("remote_authorization_status"),json.dumps(
            self.auth_message(req,now[0],"status",state="unregistered",expires_at=None,
                              registration_operation_id=None,control_operation_id=None)))
        now[0]+=30000
        await rt._renewal_tick()
        self.assertEqual(len(sent),1)
        await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        now[0]+=180000
        await rt._renewal_tick()
        self.assertEqual(len(sent),2)

    async def test_managed_control_route_restart_and_volume_clock(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        with self.assertRaises(ValueError):
            await rt.control_request("admin","volume.set",{"level":5})
        await rt.control_request("admin","volume.set",{"level":3})
        req=sent[-1][1]
        result=self.local_completion(req) | {"stage":"delivery","submission":"accepted","delivery":"confirmed","reason":"transport_delivery_observed"}
        await receive(rt.topic("operation_result_v1"),json.dumps(result))
        state=await rt.control_status("admin")
        self.assertEqual(state["operation"]["delivery"],"confirmed")
        self.assertFalse(state["operation"]["physical_confirmed"])
        with self.assertRaises(ValueError):
            await rt.control_request("admin","clock.sync",{"time_zone":"America/Sao_Paulo"})
        rt.broker_state(False);rt.broker_state(True)
        await receive(rt.router.bridge_state_topic,"online",True)
        self.assertIsNone((await rt.control_status("admin"))["operation"])
        with self.assertRaises(ValueError):
            await rt.control_request("admin","clock.sync",{"time_zone":"America/Sao_Paulo"})
        now[0]+=60000
        await rt.control_request("admin","clock.sync",{"time_zone":"America/Sao_Paulo"})
        self.assertEqual(sent[-1][1]["operation"],"clock.sync")
        await rt.close()
        q=self.persistence();await q.load()
        restarted,_,again,_=await self.managed_runtime(q)
        self.assertEqual(again,[])
        with self.assertRaises(ValueError):
            await restarted.control_request("admin","remote.lock",{})

    async def test_managed_native_telemetry_binding_and_freshness(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,callbacks,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        data=rt.native.data
        state="lab/z2m/lock"
        events=rt.topic("events")
        await receive(state,json.dumps(dict(battery=73,linkquality=120,mfr_last_message_rssi=-65,
            mfr_volume_reported=5,mfr_lock_state="locked")),True)
        self.assertEqual(data["telemetry"],dict(battery=73,linkquality=120,mfr_last_message_rssi=-65))
        self.assertEqual(data["lock_state_source"],"mqtt_cached")
        def position(stamp, value, **kw):
            return dict(ieee_addr=IEEE,observed_at=datetime.fromtimestamp(stamp/1000,timezone.utc).isoformat(),
                        event="lock_state",lock_state=value) | kw
        now[0]+=1000
        event=position(now[0],"unlocked")
        await receive(events,json.dumps(event),True)
        await receive(events,json.dumps(event | {"ieee_addr":"0x0011223344556678"}))
        self.assertEqual(data["lock_state"],"locked")
        await receive(events,json.dumps(event))
        self.assertEqual(data["lock_state_source"],"mqtt_report")
        self.assertEqual(data["lock_state"],"unlocked")
        await receive(state,json.dumps(dict(mfr_lock_state="locked")))
        await receive(events,json.dumps(position(now[0]-500,"locked")))
        self.assertEqual(data["lock_state"],"unlocked")
        await receive(rt.topic("volume_reported"),json.dumps(dict(ieee_addr=IEEE,observed_at=event["observed_at"],volume=3)))
        await receive(state,json.dumps(dict(mfr_volume_reported=0)))
        self.assertEqual(data["telemetry"]["mfr_volume_reported"],3)
        old=callbacks[state]
        await receive(rt.router.bridge_devices_topic,json.dumps([
            dict(model_id="LC0001",ieee_address=IEEE,friendly_name="renamed")]),True)
        self.assertNotIn(state,callbacks)
        await old(SimpleNamespace(topic=state,payload='{"battery":1}',retain=False))
        self.assertNotIn("battery",data["telemetry"])
        await receive("lab/z2m/renamed",'{"battery":71}',True)
        self.assertEqual(data["telemetry"]["battery"],71)
        self.assertEqual(sent,[])
        await rt.close()
        self.assertEqual(callbacks,{})

    async def test_managed_native_access_only_verified_methods(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        methods=[]
        rt.native.data["access_event_listeners"].add(methods.append)
        topic=rt.topic("events")
        event=dict(ieee_addr=IEEE,observed_at=datetime.fromtimestamp(rt._now()/1000,timezone.utc).isoformat(),
                   event="access",method="rfid",access_ref_be32=1234)
        await receive(topic,json.dumps(event),True)
        await receive(topic,json.dumps(event | {"method":"dynamic_pin","access_ref_be32":2}))
        await receive(topic,json.dumps(event | {"pin":"123456"}))
        self.assertEqual(methods,[])
        await receive(topic,json.dumps(event))
        await receive(topic,json.dumps(event))
        await receive(topic,json.dumps(event | {"method":"fingerprint"}))
        await receive(topic,json.dumps(event | {"method":"pin"}))
        self.assertEqual(methods,["rfid","fingerprint","pin"])
        self.assertEqual(sent,[])

    async def test_managed_native_lock_requires_application_and_position(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        await rt.control_request("admin","authorization.inspect",{})
        req=sent[-1][1]
        await receive(rt.topic("remote_authorization_status"),json.dumps(self.auth_message(req,now[0],"status",
            state="registered",expires_at=now[0]//1000+600,registration_operation_id="a"*32,control_operation_id=None)))
        now[0]+=15000
        import asyncio
        task=asyncio.create_task(rt.native_position_request("admin","unlocked"))
        for _ in range(30):
            if len(sent)==2:
                break
            await asyncio.sleep(0)
        self.assertEqual(sent[-1][1]["operation"],"remote.unlock")
        req=sent[-1][1]
        await receive("lab/z2m/lock",'{"mfr_lock_state":"unlocked"}')
        await receive(rt.topic("remote_authorization_status"),json.dumps(self.auth_message(req,now[0],
            "remote_application_accepted",physical_confirmed=False)))
        self.assertFalse(task.done())
        now[0]+=1000
        await receive(rt.topic("events"),json.dumps(dict(ieee_addr=IEEE,
            observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat(),
            event="lock_state",lock_state="unlocked")))
        await asyncio.wait_for(task,1)
        self.assertEqual(rt.native.data["lock_state_source"],"mqtt_report")
        self.assertEqual(len(sent),2)

    async def test_managed_reset_fence_restart_and_reconciliation(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        args=dict(ieee_addr=IEEE,expected_generation=0,
                  confirmation="OWNER_APPROVED_PREPARE_FACTORY_RESET")
        oid=await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        with self.assertRaises(ValueError):
            await rt.prepare_reset("admin",**args)
        now[0]+=136000
        with self.assertRaises(ValueError):
            await rt.prepare_reset("viewer",**args)
        prep=await rt.prepare_reset("admin",**args)
        self.assertEqual(len(sent),1)
        await rt.close()
        q=self.persistence();await q.load()
        restarted,_,again,receive=await self.managed_runtime(q)
        restarted._now=lambda:now[0]
        self.assertEqual((await restarted.reset_status("admin"))["preparation"],prep)
        self.assertEqual(again,[])
        with self.assertRaises(ValueError):
            await restarted.control_request("admin","authorization.inspect",{})
        with self.assertRaises(ValueError):
            await restarted.replay_evidence("admin",oid)
        with self.assertRaises(ValueError):
            await q.mutate_group("review_no_effect",oid,owner_verified=True)
        verified=args | {"confirmation":"OWNER_VERIFIED_FACTORY_RESET","preparation_id":prep["preparation_id"]}
        with self.assertRaises(ValueError):
            await restarted.verify_reset("admin",**(verified | {"preparation_id":"f"*32}))
        reset=await restarted.verify_reset("admin",**verified)
        rid=reset["reset_id"]
        self.assertEqual(q.committed["operations"][0]["state"],"superseded_reset")
        self.assertNotIn("reset_preparation",q.committed)
        self.assertEqual(q.committed["registry"]["generation"],1)
        self.assertEqual(again[-1][1]["operation"],"registry.reset_reconcile")
        with self.assertRaises(ValueError):
            await restarted.control_request("admin","volume.set",{"level":1})
        await restarted.recover_reset("admin",rid,replay_only=True)
        await restarted.recover_reset("admin",rid,replay_only=False)
        self.assertEqual([req["operation"] for _,req in again],
                         ["registry.reset_reconcile","registry.reset_result","registry.reset_reconcile"])
        evidence=dict(version=1,model_id="LC0001",ieee_addr=IEEE,reset_id=rid,
                      old_generation=0,new_generation=1,state="reconciled",applied_at=now[0])
        await receive(restarted.topic("registry_reset_evidence_v1"),json.dumps(evidence),True)
        self.assertNotIn("reconciled_at",q.committed["operations"][-1])
        await receive(restarted.topic("registry_reset_evidence_v1"),json.dumps(evidence))
        self.assertEqual(q.committed["operations"][-1]["reconciled_at"],now[0])
        with self.assertRaises(ValueError):
            await restarted.control_request("admin","volume.set",{"level":1})
        now[0]+=15000
        await restarted.control_request("admin","volume.set",{"level":1})
        self.assertEqual(again[-1][1]["operation"],"volume.set")

    async def test_managed_native_delegation_does_not_grant_admin_services(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000]
        rt._now=lambda:now[0]
        await rt.control_request("admin","authorization.inspect",{})
        req=sent[-1][1]
        await receive(rt.topic("remote_authorization_status"),json.dumps(self.auth_message(req,now[0],"status",
            state="registered",expires_at=now[0]//1000+600,registration_operation_id="a"*32,control_operation_id=None)))
        now[0]+=15000
        checked=[]
        async def authorize(context):
            checked.append(context)
            if context not in ("operator","system"):
                raise ValueError("not delegated")
        rt._native_authorize=authorize
        with self.assertRaises(ValueError):
            await rt.native_position_request("viewer","locked")
        with self.assertRaises(ValueError):
            await rt.control_request("operator","remote.lock",{})
        self.assertEqual(len(sent),1)
        import asyncio
        task=asyncio.create_task(rt.native_position_request("operator","locked"))
        for _ in range(30):
            if len(sent)==2:
                break
            await asyncio.sleep(0)
        self.assertEqual(sent[-1][1]["operation"],"remote.lock")
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(checked,["viewer","operator"])

    async def test_managed_clock_diagnostic_utc_and_route(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000];rt._now=lambda:now[0]
        topic=rt.topic("mfr7000_clock_trial")
        message=dict(ieee_addr=IEEE,model_id="LC0001",event="clock_observation",
            observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat(),
            transaction_id=3,time_zone="America/Sao_Paulo",application_confirmed=False,
            clock_utc_epoch=now[0]//1000-9,expected_utc_epoch=now[0]//1000,drift_seconds=-9)
        data=rt.native.data["diagnostics"]
        for bad in (message | {"drift_seconds":9},message | {"application_confirmed":True},
                    message | {"time_zone":"invalid/zone"},message | {"expected_utc_epoch":now[0]//1000-10800},
                    message | {"ieee_addr":"0x0011223344556678"}):
            await receive(topic,json.dumps(bad))
        await receive(topic,json.dumps(message),True)
        self.assertEqual(data,{})
        await receive(topic,json.dumps(message))
        self.assertEqual(data["clock_observation"]["drift_seconds"],-9)
        self.assertEqual(data["clock_observation"]["reference"],"utc")
        delivery={k:message[k] for k in ("ieee_addr","model_id","observed_at","transaction_id","time_zone","application_confirmed")}
        delivery.update(event="delivery_callback",automatic=True,outcome="confirmed",detail="transport",aps_ack_requested=True)
        for bad in (delivery|{"outcome":"failed"},delivery|{"automatic":False},delivery|{"application_confirmed":True}):
            await receive(topic,json.dumps(bad))
        self.assertNotIn("clock_delivery",data)
        await receive(topic,json.dumps(delivery),True)
        self.assertNotIn("clock_delivery",data)
        await receive(topic,json.dumps(delivery))
        self.assertEqual(data["clock_delivery"]["delivery"],"confirmed")
        self.assertFalse(data["clock_delivery"]["application_confirmed"])
        self.assertEqual(data["clock_observation"]["drift_seconds"],-9)
        now[0]+=1000
        await receive(topic,json.dumps(message | {"clock_utc_epoch":now[0]//1000-2,"drift_seconds":-1}))
        self.assertEqual(data["clock_observation"]["drift_seconds"],-9)
        rt.broker_state(False)
        self.assertEqual(data,{})
        self.assertEqual(sent,[])

    async def test_managed_live_alerts_and_no_candidate_promotion(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        calls=[]
        async def failed(ieee, method):calls.append(("failure",ieee,method))
        async def battery(ieee, value):calls.append(("battery",ieee,value))
        async def access(ieee,method,at):calls.append(("access",ieee,method))
        async def close():pass
        rt.native.data["security"]=SimpleNamespace(incorrect_credential=failed,battery_reading=battery,
                                                    disconnected=lambda:None)
        rt.native.data["notification_audit"]=SimpleNamespace(managed_access=access,close=close)
        at=datetime.fromtimestamp(rt._now()/1000,timezone.utc).isoformat()
        topic=rt.topic("mfr7000_observation")
        msg=dict(ieee_addr=IEEE,model_id="LC0001",observed_at=at,event="incorrect_rfid",code=2)
        await receive(topic,json.dumps(msg),True)
        await receive(topic,json.dumps(msg | {"code":1}))
        await receive(topic,json.dumps(msg | {"event":"battery_candidate","value":12}))
        await receive(topic,json.dumps(msg | {"event":"tamper_alarm"}))
        self.assertEqual(calls,[])
        await receive(topic,json.dumps(msg))
        await receive(topic,json.dumps(msg))
        await receive("lab/z2m/lock",'{"battery":73}',True)
        await receive("lab/z2m/lock",'{"battery":18}')
        event=dict(ieee_addr=IEEE,observed_at=at,event="access",method="inside")
        await receive(rt.topic("events"),json.dumps(event))
        await receive(rt.topic("events"),json.dumps(event))
        self.assertEqual(calls,[("failure",IEEE,"rfid"),("battery",IEEE,18),("access",IEEE,"inside")])
        self.assertEqual(sent,[])

    async def test_managed_reused_preferences_and_notification_delivery(self):
        from intelbras_mfr.alert_preferences import AlertPreferences, VerifiedPreferenceStore, DEFAULTS
        from intelbras_mfr.notification_audit import NotificationAudit, valid_audit, DEFAULTS as AUDIT_DEFAULTS
        from intelbras_mfr.security import SecurityAlerts
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        calls=[]
        async def call(domain,service,data,blocking=True):
            calls.append((domain,service,data))
        self.hass.services=SimpleNamespace(async_call=call)
        self.hass.config.language="pt-BR"
        self.hass.config.time_zone="America/Sao_Paulo"
        class PrefStore(Store):
            def __init__(self,path,key):
                super().__init__(path);self.key=key
            async def async_save(self,data):
                if self.fail:raise OSError("synthetic failure")
                _atomic_backup(self.path,json.dumps(dict(key=self.key,version=1,minor_version=1,data=data)).encode())
        async def make(key,defaults,validator):
            raw=PrefStore(Path(self.tmp.name)/key,key)
            verified=VerifiedPreferenceStore(self.hass,raw,key,validator)
            self.assertIsNone(await verified.async_load())
            await verified.async_save(dict(defaults))
            return verified,raw
        from intelbras_mfr.alert_preferences import valid_snapshot
        verified,raw=await make("alerts",DEFAULTS,valid_snapshot)
        audited,_=await make("audit",AUDIT_DEFAULTS,valid_audit)
        prefs=AlertPreferences(self.hass,verified,lambda:True)
        audit=NotificationAudit(self.hass,audited,lambda:True,rt.router)
        await prefs.load();await audit.load()
        security=SecurityAlerts(self.hass,rt.router,lambda:True,prefs)
        security.audit=audit
        await security.incorrect_credential(IEEE,"rfid")
        self.assertEqual(calls,[])
        await prefs.set_value("repeated_failures",True)
        await prefs.set_value("low_battery",True)
        await audit.set_value("each_access",True)
        await security.incorrect_credential(IEEE,"rfid")
        await security.battery_reading(IEEE,73)
        await security.battery_reading(IEEE,19)
        await audit.managed_access(IEEE,"rfid","2026-12-07T12:00:00Z")
        self.assertEqual(len(calls),3)
        self.assertIn("Tentativa de acesso incorreta",calls[0][2]["title"])
        self.assertIn("Bateria baixa",calls[1][2]["title"])
        self.assertIn("Tag RFID",calls[2][2]["message"])
        self.assertEqual(audit.values["notification_count"],2)
        await audit.set_value("each_access",False)
        emergency=dict(method="rfid",emergency_credential=True,credential_match_status="identified",
                       credential_match_count=1,user_id=g["profile_id"])
        await audit.managed_access(IEEE,"rfid","2026-12-07T12:00:00Z")
        await audit.managed_access(IEEE,"rfid","2026-12-07T12:00:00Z",
                                  emergency_event=emergency | {"credential_match_status":"ambiguous"},event_key="a")
        self.assertEqual(len(calls),3)
        await audit.managed_access(IEEE,"rfid","2026-12-07T12:00:00Z",emergency_event=emergency,event_key="a")
        self.assertEqual(len(calls),4)
        self.assertIn("Acesso de emergência",calls[-1][2]["title"])
        self.assertEqual(audit.values["notification_count"],3)
        reloaded=AlertPreferences(self.hass,verified,lambda:True);await reloaded.load()
        self.assertTrue(reloaded.values["low_battery"])
        self.assertEqual(sent,[])

    async def test_managed_inactive_cleanup_blocks_reuse_until_durable_receipt(self):
        p,g=await self.setup_group()
        profile=self.dynamic()
        op=await p.mutate_group("reserve_temporal_create","dynamic","Visita",profile)
        row=await p.mutate_group("confirm",self.temporal_proof(op,slot=None))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[(profile["end"]+59)*1000];rt._now=lambda:now[0]
        consent="OWNER_VERIFIED_INACTIVE_CREDENTIAL"
        with self.assertRaises(ValueError):
            await rt.prepare_inactive("admin",row["record_id"],confirmation=consent)
        now[0]+=1000
        with self.assertRaises(ValueError):
            await rt.prepare_inactive("viewer",row["record_id"],confirmation=consent)
        result=await rt.prepare_inactive("admin",row["record_id"],confirmation=consent)
        review=result["review_id"]
        req=sent[-1][1]
        self.assertEqual(req["operation"],"credential.inactive")
        self.assertEqual(req["parameters"]["creation_id"],op["operation_id"])
        self.assertEqual(p.committed["registry"]["credentials"][0]["state"],"confirmed")
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_temporal_create","dynamic","Outra",profile,owner_confirmed=True)
        await rt.close()
        q=self.persistence();await q.load()
        rt,_,again,receive=await self.managed_runtime(q);rt._now=lambda:now[0]
        self.assertEqual((await rt.inactive_status("admin"))["pending"]["review_id"],review)
        self.assertEqual(again,[])
        await rt.recover_inactive("admin",review)
        retry=again[-1][1]
        self.assertNotEqual(retry["operation_id"],req["operation_id"])
        self.assertEqual(retry["parameters"],req["parameters"])
        topic=rt.topic("operation_result_v1")
        await receive(topic,json.dumps(self.local_completion(req)))
        await receive(topic,json.dumps(self.local_completion(retry)),True)
        await receive(topic,json.dumps(self.local_completion(retry) | {"reason":"operation_failed_or_uncertain"}))
        self.assertEqual(q.committed["registry"]["credentials"][0]["state"],"confirmed")
        await receive(topic,json.dumps(self.local_completion(retry)))
        self.assertNotIn("inactive_review",q.committed)
        self.assertEqual(q.committed["registry"]["credentials"][0]["state"],"expired")
        self.assertEqual((await self.persistence().load()).data,q.committed)
        self.assertEqual(GroupRegistryState(IEEE,q.committed).capacity("dynamic")["used"],0)

    async def test_managed_consumed_otp_cleanup_preserves_review_time(self):
        p,g=await self.setup_group()
        profile=self.temporal(category=0,duration=86400)
        op=await p.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        row=await p.mutate_group("confirm",self.temporal_proof(op))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[(profile["start"]+1)*1000];rt._now=lambda:now[0]
        result=await rt.prepare_inactive("admin",row["record_id"],confirmation="OWNER_VERIFIED_INACTIVE_CREDENTIAL")
        now[0]=(profile["end"]+61)*1000
        await rt.recover_inactive("admin",result["review_id"])
        await receive(rt.topic("operation_result_v1"),json.dumps(self.local_completion(sent[-1][1])))
        self.assertEqual(p.committed["registry"]["credentials"][0]["state"],"consumed")

    async def test_missing_mailbox_explicit_recovery_and_predecessor(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000];rt._now=lambda:now[0]
        oid=await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","PIN",owner_confirmed=True)
        consent="OWNER_VERIFIED_NO_MAILBOX_EFFECT"
        now[0]+=136000
        with self.assertRaises(ValueError):
            await rt.recover_missing_mailbox("admin",oid,confirmation=consent)
        await rt.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        with self.assertRaises(ValueError):
            await rt.recover_missing_mailbox("viewer",oid,confirmation=consent)
        await rt.recover_missing_mailbox("admin",oid,confirmation=consent)
        req=sent[-1][1]
        self.assertEqual(req["parameters"]["previous_operation_id"],None)
        await receive(rt.topic("operation_result_v1"),json.dumps(self.local_completion(req)))
        self.assertTrue(p.committed["operations"][0]["mailbox_reconciled"])
        next_id=await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"bio","Digital",owner_confirmed=True)
        now[0]+=136000
        await rt.review_operation("admin",next_id,confirmation="OWNER_VERIFIED_NO_EFFECT")
        await rt.recover_missing_mailbox("admin",next_id,confirmation=consent)
        self.assertEqual(sent[-1][1]["parameters"]["previous_operation_id"],oid)
        await rt.close()
        q=self.persistence();await q.load()
        restarted,_,again,receive=await self.managed_runtime(q)
        restarted._now=lambda:now[0]
        self.assertEqual(again,[])
        await restarted.recover_missing_mailbox("admin",next_id,confirmation=consent)
        await receive(restarted.topic("operation_result_v1"),json.dumps(self.local_completion(again[-1][1])))
        self.assertTrue(q.committed["operations"][-1]["mailbox_reconciled"])
        self.assertEqual([req["operation"] for _,req in again],["credential.review"])

    async def test_managed_shared_access_journal_and_restart_dedup(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        path=Path(self.tmp.name)/"history.sqlite3"
        events=[]
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:events.append(a))
        async def attach(runtime):
            ctx=runtime.native.data
            self.hass.data={DOMAIN:ctx}
            history=AccessHistory(self.hass,ctx,path)
            await history.load()
            self.assertTrue(history.ready)
            ctx["access_history"]=history
            return history
        history=await attach(rt)
        live=[]
        rt.native.data["access_event_listeners"].add(live.append)
        topic=rt.topic("events")
        at=datetime.fromtimestamp(rt._now()/1000,timezone.utc).isoformat()
        event=dict(ieee_addr=IEEE,observed_at=at,event="access",method="rfid",access_ref_be32=1)
        await receive(topic,json.dumps(event),True)
        await receive(topic,json.dumps(event | {"method":"dynamic_pin","access_ref_be32":2}))
        self.assertEqual((await rt.history_snapshot("admin"))["total"],0)
        await receive(topic,json.dumps(event))
        await receive(topic,json.dumps(event))
        await receive(topic,json.dumps(event | {"access_ref_be32":2}))
        inside={k:v for k,v in event.items() if k!="access_ref_be32"} | {"method":"inside"}
        await receive(topic,json.dumps(inside))
        page=await rt.history_snapshot("admin")
        self.assertEqual(page["total"],3)
        self.assertEqual([row["method"] for row in page["rows"]],["inside","rfid","rfid"])
        self.assertTrue(all(not row["person"] and not row["ha_account_name"] for row in page["rows"]))
        self.assertEqual(page["rows"][1]["identification"],"unmatched")
        self.assertEqual(live,["rfid","rfid","inside"])
        with self.assertRaises(ValueError):
            await rt.history_snapshot("viewer")
        await rt.close()
        restarted,_,again,receive=await self.managed_runtime(p)
        await attach(restarted)
        seen=[]
        restarted.native.data["access_event_listeners"].add(seen.append)
        await receive(topic,json.dumps(event | {"observed_at":at.replace("+00:00","Z")}))
        self.assertEqual(seen,[])
        self.assertEqual((await restarted.history_snapshot("admin"))["total"],3)
        self.assertEqual((await restarted.history_clear("admin"))["cleared"],3)
        await receive(topic,json.dumps(inside))
        self.assertEqual((await restarted.history_snapshot("admin"))["total"],0)
        self.assertEqual(sent+again,[])

    async def test_managed_history_keeps_legacy_rows_and_fails_without_false_identity(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        ctx=rt.native.data
        self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        path=Path(self.tmp.name)/"history.sqlite3"
        history=AccessHistory(self.hass,ctx,path);await history.load()
        ctx["access_history"]=history
        at=datetime.fromtimestamp(rt._now()/1000,timezone.utc).isoformat()
        self.assertTrue(await history.append(dict(observed_at=at,received_at=at,method="inside",
            display_snapshot="Fechadura aberta por dentro",credential_match_status="not_applicable"),"legacy-key"))
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"pin","Pessoal")
        await p.mutate_group("confirm",self.proof(op,slot=1))
        event=dict(ieee_addr=IEEE,observed_at=at,event="access",method="pin",access_ref_be32=1)
        await receive(rt.topic("events"),json.dumps(event))
        page=await rt.history_snapshot("admin")
        self.assertEqual(page["total"],2)
        self.assertEqual(page["rows"][0]["description"],"PIN · Identidade não verificada")
        self.assertEqual(page["rows"][0]["person"],"")
        self.assertEqual(page["rows"][1]["description"],"Porta aberta por dentro")
        path.unlink()
        live=[]
        ctx["access_event_listeners"].add(live.append)
        await receive(rt.topic("events"),json.dumps(event | {"access_ref_be32":2}))
        self.assertTrue(history.fault)
        self.assertEqual(live,["pin"])
        self.assertEqual((await rt.history_snapshot("admin"))["state"],"storage_error")
        self.assertFalse(path.exists())
        self.assertEqual(sent,[])

    async def test_managed_access_identity_kind_slot_and_reuse(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640000000];rt._now=lambda:now[0]
        ctx=rt.native.data
        self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        async def enrolled(group,kind,slot,label):
            op=await p.mutate_group("reserve_enroll",group["profile_id"],kind,label)
            confirmed=await p.mutate_group("confirm",self.proof(op,slot=slot))
            await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
            return confirmed
        async def access(method,ref,offset=0):
            stamp=datetime.fromtimestamp((now[0]+offset)/1000,timezone.utc).isoformat()
            await receive(rt.topic("events"),json.dumps(dict(ieee_addr=IEEE,event="access",
                method=method,access_ref_be32=ref,observed_at=stamp)))
        pin=await enrolled(g,"pin",1,"Pessoal")
        other=await p.mutate_group("create_group",6,"Visitante")
        await enrolled(other,"rfid",1,"Tag")
        await enrolled(g,"bio",4,"Indicador")
        now[0]+=3000
        await access("pin",1)
        await access("rfid",1)
        await access("fingerprint",4)
        await access("pin",0x10001)
        page=await rt.history_snapshot("admin")
        self.assertEqual([(x["method"],x["person"]) for x in page["rows"]],
                         [("pin",""),("fingerprint","Morador"),("rfid","Visitante"),("pin","Morador")])
        # Deletion and reuse across users. The old row is immutable; a
        # delayed report preceding the latest commit is kept anonymous.
        now[0]+=1000
        deletion=await p.mutate_group("reserve_delete",pin["record_id"])
        await p.mutate_group("confirm",self.proof(deletion,slot=1))
        await p.mutate_group("confirm_mailbox_reconciliation",deletion["operation_id"],generation=0)
        await enrolled(other,"pin",1,"Novo")
        now[0]+=3000
        await access("pin",1,-4000)
        await access("pin",1)
        page=await rt.history_snapshot("admin")
        self.assertEqual(page["rows"][0]["person"],"Visitante")
        # Same-time dedup can retain the original historic attribution but
        # never replace it with the new one.
        self.assertEqual([x["person"] for x in page["rows"] if x["method"]=="pin" and "Pessoal" in x["description"]],["Morador"])
        now[0]+=1000
        await p.mutate_group("rename_group",other["profile_id"],"Novo nome")
        now[0]+=1000
        await access("pin",1)
        self.assertEqual((await rt.history_snapshot("admin"))["rows"][0]["person"],"")
        now[0]+=2000
        await access("pin",1)
        self.assertEqual((await rt.history_snapshot("admin"))["rows"][0]["person"],"Novo nome")
        self.assertEqual(sent,[])

    async def test_managed_access_ambiguous_or_pending_identity(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_classifier import managed_access_projection
        p,g=await self.setup_group()
        other=await p.mutate_group("create_group",6,"Visitante")
        for group in (g,other):
            op=await p.mutate_group("reserve_enroll",group["profile_id"],"rfid","Tag")
            await p.mutate_group("confirm",self.proof(op,slot=2))
            await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        at=datetime.fromtimestamp(1796640000,timezone.utc)
        raw=dict(ieee_addr=IEEE,event="access",method="rfid",access_ref_be32=2,observed_at=at.isoformat())
        _,event=managed_access_projection(raw,IEEE,now=at,inventory=p.committed)
        self.assertEqual(event["credential_match_status"],"ambiguous")
        self.assertEqual(event["person"],"")
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[1796640003000];rt._now=lambda:now[0]
        self.assertIsNotNone(rt._identity_inventory(datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat(),now[0]))
        await p.mutate_group("reserve_enroll",g["profile_id"],"pin","Pendente")
        now[0]+=3000
        self.assertIsNone(rt._identity_inventory(datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat(),now[0]))
        self.assertEqual(sent,[])

    async def test_temporal_access_methods_never_infer_consumption(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        from copy import deepcopy
        p,g=await self.setup_group()
        profile=self.temporal(category=0,duration=86400)
        op=await p.mutate_group("reserve_temporal_create","temporary","Visita",profile)
        await p.mutate_group("confirm",self.temporal_proof(op))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[max((profile["start"]+5)*1000,rt._now()+5000)];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        live=[];ctx["access_event_listeners"].add(live.append)
        before=deepcopy(p.committed)
        stamp=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat()
        raw=dict(ieee_addr=IEEE,event="access",method="temporary_pin",access_ref_be32=1,observed_at=stamp)
        topic=rt.topic("events")
        await receive(topic,json.dumps(raw),True)
        for bad in (raw | {"access_ref_be32":2},raw | {"event":"access_candidate"},
                    raw | {"method":"remote"},raw | {"access_ref_be32":True},
                    raw | {"pin":"123456"}):
            await receive(topic,json.dumps(bad))
        self.assertEqual(live,[])
        await receive(topic,json.dumps(raw))
        await receive(topic,json.dumps(raw))
        await receive(topic,json.dumps(raw | {"method":"dynamic_pin"}))
        self.assertEqual(live,["temporary_pin","dynamic_pin"])
        rows=(await rt.history_snapshot("admin"))["rows"]
        self.assertEqual([r["method"] for r in rows],["dynamic_pin","temporary_pin"])
        self.assertTrue(all(r["identification"]=="unmatched" and r["person"]=="" for r in rows))
        self.assertEqual(before,p.committed)
        self.assertEqual(sent,[])

    async def test_managed_remote_access_journal_dedup_by_operation(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[rt._now()+3000];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        live=[];ctx["access_event_listeners"].add(live.append)
        raw=dict(ieee_addr=IEEE,event="access",method="remote",
                 remote_operation_id="a"*32,observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat())
        topic=rt.topic("events")
        for bad in (raw | {"remote_operation_id":"bad"},raw | {"event":"access_candidate"},
                    raw | {"operation":"remote.lock"},raw | {"access_ref_be32":1}):
            await receive(topic,json.dumps(bad))
        await receive(topic,json.dumps(raw),True)
        self.assertEqual(live,[])
        await receive(topic,json.dumps(raw))
        now[0]+=1000
        await receive(topic,json.dumps(raw | {"observed_at":datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat()}))
        self.assertEqual(live,["remote"])
        row=(await rt.history_snapshot("admin"))["rows"][0]
        self.assertEqual(row["description"],"Abertura remota")
        self.assertEqual(row["identification"],"not_applicable")
        self.assertEqual(row["person"],"")
        self.assertEqual(sent,[])

    async def test_managed_recovery_history_only_and_ack_after_commit(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        from copy import deepcopy
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p,enabled=False)
        now=[rt._now()+5000];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        path=Path(self.tmp.name)/"history.sqlite3"
        history=AccessHistory(self.hass,ctx,path)
        await history.load();ctx["access_history"]=history
        live=[];acks=[];ctx["access_event_listeners"].add(live.append)
        async def publish(topic,raw,*,qos,retain):
            self.assertEqual(topic,rt.topic("access_ack"))
            self.assertEqual(qos,1);self.assertFalse(retain)
            self.assertGreater((await rt.history_snapshot("admin"))["total"],0)
            acks.append(json.loads(raw))
        rt._publish=publish
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"pin","Pessoal")
        await p.mutate_group("confirm",self.proof(op,slot=1))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        before=deepcopy(p.committed)
        stamp=lambda delta:datetime.fromtimestamp((now[0]+delta)/1000,timezone.utc).isoformat()
        raw=dict(ieee_addr=IEEE,event="access",method="pin",access_ref_be32=1,observed_at=stamp(-60000))
        env=dict(model_id="LC0001",event=raw)
        topic=rt.topic("access_recovery")
        for bad in (env | {"model_id":"4UYLTLTE"}, env | {"event":raw | {"pin":"123456"}},
                    env | {"event":raw | {"observed_at":stamp(-86401000)}},
                    env | {"event":raw | {"ieee_addr":"0x0011223344556678"}}):
            await receive(topic,json.dumps(bad))
        await receive(topic,json.dumps(env),True)
        self.assertEqual(acks,[])
        await receive(topic,json.dumps(env))
        await receive(topic,json.dumps(env))
        self.assertEqual(acks,[env,env])
        page=await rt.history_snapshot("admin")
        self.assertEqual(page["total"],1)
        self.assertEqual(page["rows"][0]["person"],"")
        self.assertEqual(page["rows"][0]["identification"],"unmatched")
        self.assertEqual(live,[])
        self.assertEqual(p.committed,before)
        # A live event followed by replay must retain the original row.
        now[0]+=3000
        fresh=raw | {"observed_at":stamp(0)}
        await receive(rt.topic("events"),json.dumps(fresh))
        await receive(topic,json.dumps(env | {"event":fresh}))
        self.assertEqual(live,["pin"])
        self.assertEqual((await rt.history_snapshot("admin"))["total"],2)
        self.assertEqual(len(acks),3)
        path.unlink()
        await receive(topic,json.dumps(env | {"event":raw | {"access_ref_be32":2}}))
        self.assertEqual(len(acks),3)
        self.assertTrue(history.fault)
        self.assertEqual(sent,[])

    async def test_managed_account_link_form_and_history_badges(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p,enabled=False)
        now=[rt._now()+5000];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        uid="a"*32
        users={"admin":SimpleNamespace(id="admin",is_active=True,is_admin=True,name="Admin"),
               uid:SimpleNamespace(id=uid,is_active=True,is_admin=False,name="Pessoa Teste"),
               "b"*32:SimpleNamespace(id="b"*32,is_active=False,is_admin=False,name="Inativa")}
        async def get_user(id):return users.get(id)
        async def get_users():return list(users.values())
        self.hass.auth=SimpleNamespace(async_get_user=get_user,async_get_users=get_users)
        form=rt.account_form;admin=SimpleNamespace(user_id="admin")
        target=dict(profile_id=g["profile_id"],generation=0)
        with self.assertRaises(ValueError):
            await form.read(SimpleNamespace(user_id=uid),**target)
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag")
        await p.mutate_group("confirm",self.proof(op,slot=2))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        form_data=await form.read(admin,**target)
        self.assertEqual([x["id"] for x in form_data["accounts"]],[uid])
        with self.assertRaises(ValueError):
            await form.save(admin,**target,binding=form_data["binding"],account_id="b"*32)
        await form.save(admin,**target,binding=form_data["binding"],account_id=uid)
        with self.assertRaises(ValueError):
            await form.save(admin,**target,binding=form_data["binding"],account_id="")
        q=self.persistence();await q.load()
        self.assertEqual(q.committed["registry"]["groups"][0]["ha_account_link"]["account_id"],uid)
        now[0]+=3000
        async def access():
            raw=dict(ieee_addr=IEEE,event="access",method="rfid",access_ref_be32=2,
                observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat())
            await receive(rt.topic("events"),json.dumps(raw))
        await access()
        page=await rt.history_snapshot("admin")
        self.assertEqual(page["rows"][0]["person"],"Morador")
        self.assertEqual(page["rows"][0]["ha_account_badge"],"PT")
        users[uid].name="Outro Nome"
        now[0]+=3000
        await access()
        users[uid].is_active=False
        now[0]+=3000
        await access()
        rows=(await rt.history_snapshot("admin"))["rows"]
        self.assertEqual([row["ha_account_name"] for row in rows],["","Outro Nome","Pessoa Teste"])
        current=await form.read(admin,**target)
        await form.save(admin,**target,binding=current["binding"],account_id="")
        self.assertNotIn("ha_account_link",p.committed["registry"]["groups"][0])
        self.assertEqual(sent,[])

    async def test_managed_remote_actor_only_exact_unlock_operation(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[rt._now()+5000];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        uid="a"*32
        async def get_user(id):return SimpleNamespace(id=id,name="Pessoa Teste",is_active=True,is_admin=id==uid)
        self.hass.auth=SimpleNamespace(async_get_user=get_user)
        await rt.control_request(uid,"authorization.inspect",{})
        req=sent[-1][1]
        await receive(rt.topic("remote_authorization_status"),json.dumps(self.auth_message(req,now[0],"status",
            state="registered",expires_at=now[0]//1000+600,registration_operation_id="c"*32,control_operation_id=None)))
        now[0]+=15000
        result=await rt.control_request(uid,"remote.unlock",{})
        self.assertNotIn(uid,json.dumps(sent))
        now[0]+=1000
        async def access(oid):
            await receive(rt.topic("events"),json.dumps(dict(ieee_addr=IEEE,event="access",method="remote",
                remote_operation_id=oid,observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat())))
        await access("f"*32)
        now[0]+=1000
        await access(result["operation_id"])
        rows=(await rt.history_snapshot(uid))["rows"]
        self.assertEqual([row["ha_account_badge"] for row in rows],["PT",""])
        self.assertTrue(all(not row["person"] for row in rows))
        self.assertEqual(len(sent),2)

    async def test_history_audit_same_user_three_methods_then_group_reuse(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[rt._now()+5000];rt._now=lambda:now[0]
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        history=AccessHistory(self.hass,ctx,Path(self.tmp.name)/"history.sqlite3")
        await history.load();ctx["access_history"]=history
        account="a"*32
        async def get_user(uid):
            return SimpleNamespace(id=uid,name="Pessoa Teste",is_active=True,is_admin=uid=="admin")
        self.hass.auth=SimpleNamespace(async_get_user=get_user)
        async def enroll(group,kind,label):
            op=await p.mutate_group("reserve_enroll",group["profile_id"],kind,label)
            await p.mutate_group("confirm",self.proof(op,slot=1))
            await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        def stamp():
            return datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat()
        for kind,label in (("bio","Indicador"),("pin","Pessoal"),("rfid","Tag")):
            await enroll(g,kind,label)
        await p.mutate_group("set_account_link",g["profile_id"],account_id=account,since=stamp())
        now[0]+=3000
        async def access(method):
            await receive(rt.topic("events"),json.dumps(dict(ieee_addr=IEEE,event="access",
                method=method,access_ref_be32=1,observed_at=stamp())))
        for method in ("fingerprint","pin","rfid"):
            await access(method)
        rows=(await rt.history_snapshot("admin"))["rows"]
        self.assertEqual([row["method"] for row in rows],["rfid","pin","fingerprint"])
        self.assertTrue(all(row["person"]=="Morador" and row["ha_account_badge"]=="PT" for row in rows))
        now[0]+=3000
        for row in p.committed["registry"]["credentials"]:
            op=await p.mutate_group("reserve_delete",row["record_id"])
            await p.mutate_group("confirm",self.proof(op,slot=1))
            await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        op=await p.mutate_group("reserve_group_delete",g["profile_id"],owner_verified_empty=True)
        await p.mutate_group("confirm",self.proof(op,slot=999))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        self.assertNotIn("ha_account_link",p.committed["registry"]["groups"][0])
        new=await p.mutate_group("create_group",5,"Novo morador")
        self.assertNotEqual(new["profile_id"],g["profile_id"])
        await enroll(new,"rfid","Nova tag")
        now[0]+=3000
        await access("rfid")
        rows=(await rt.history_snapshot("admin"))["rows"]
        self.assertEqual(rows[0]["person"],"Novo morador")
        self.assertEqual(rows[0]["ha_account_badge"],"")
        self.assertTrue(all(row["person"]=="Morador" and row["ha_account_badge"]=="PT" for row in rows[1:]))
        await p.mutate_group("set_account_link",new["profile_id"],account_id=account,since=stamp())
        await p.mutate_group("review_factory_reset",ieee_addr=IEEE,expected_generation=0,
            confirmation="OWNER_VERIFIED_FACTORY_RESET",at=now[0]//1000)
        self.assertTrue(all("ha_account_link" not in row for row in p.committed["registry"]["groups"]))
        self.assertEqual((await rt.history_snapshot("admin"))["rows"],rows)
        self.assertEqual(sent,[])

    async def test_shared_assignment_journal_both_model_layouts(self):
        from datetime import datetime, timezone, timedelta
        from intelbras_mfr.access_history import AccessHistory, assignment_context
        from intelbras_mfr.const import DOMAIN
        for model in ("4UYLTLTE","LC0001"):
            with self.subTest(model=model):
                if model == "LC0001":
                    state=GroupRegistryState(IEEE)
                    person=state.create_group(5,"Morador")
                    data=state.data
                    repo=None
                else:
                    repo=Registry()
                    data=deepcopy(repo.data)
                    person=None
                router=SimpleNamespace(model_id=model,ieee=IEEE)
                persistence=SimpleNamespace(committed=data,fault=False)
                ctx=dict(router=router,persistence=persistence,entry_id="synthetic-entry",registry=repo)
                self.hass.data={DOMAIN:ctx}
                self.hass.is_running=True
                self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
                path=Path(self.tmp.name)/(model+".sqlite3")
                history=AccessHistory(self.hass,ctx,path)
                await history.load()
                self.assertTrue(history.ready)
                binding=assignment_context(ctx)
                self.assertIsNotNone(binding)
                at=datetime.now(timezone.utc)
                event=dict(observed_at=at.isoformat(),received_at=at.isoformat(),method="pin",
                           credential_id=7,display_snapshot="PIN",credential_match_status="unmatched")
                self.assertTrue(await history.append_once(event,"first",assignment_snapshot=binding))
                row=(await history.snapshot())["rows"][0]
                self.assertIn("assignment_token",row)
                args=dict(row_id=row["id"],token=row["assignment_token"],profile_id="",label="Morador")
                with self.assertRaises(ValueError):
                    await history.change_assignment(**(args|{"token":"0"*64}))
                with self.assertRaises(ValueError):
                    await history.change_assignment(**(args|{"label":"123456"}))
                result=await history.change_assignment(**args)
                self.assertEqual(result,{"saved":True,"transmitted":False})
                with self.assertRaises(ValueError):
                    await history.change_assignment(**args)
                future=event|{"observed_at":(at+timedelta(seconds=10)).isoformat()}
                self.assertTrue(await history.append_once(future,"later",assignment_snapshot=binding))
                page=await history.snapshot()
                self.assertEqual(page["rows"][0]["identification"],"assigned")
                self.assertEqual(page["rows"][0]["person"],"Morador")
                self.assertFalse(page["rows"][0]["emergency"])
                self.assertEqual(page["rows"][1]["identification"],"unmatched")
                self.assertEqual(page["rows"][1]["person"],"")
                self.assertNotIn("assignment_token",page["rows"][1])
                self.assertEqual(len(page["assignments"]),1)
                record=page["assignments"][0]["id"]
                physical={"available":True,"values":{"generation":0,"users":[]}}
                if person:
                    physical["values"]["users"].append(dict(id=5,profile_id=person["profile_id"],
                        generation=0,name="Morador físico",status="confirmed",credentials=[]))
                projection=await history.merge_people(physical)
                local=next(u for u in projection["values"]["users"] if u.get("local_only"))
                c=local["credentials"][0]
                self.assertEqual(c["record_id"],record)
                self.assertTrue(c["imported"])
                self.assertEqual(c["label"],"PIN 7")
                self.assertFalse(c["emergency"])
                self.assertEqual(len(physical["values"]["users"]),int(bool(person)))
                self.assertTrue(await history.change_assignment(assignment_id=record,action="rename",expected_label="PIN 7",label="Porta") )
                with self.assertRaises(ValueError):
                    await history.change_assignment(assignment_id=record,action="rename",expected_label="PIN 7",label="Outro")
                await history.change_assignment(assignment_id=record,action="rename_person",expected_label="Morador",label="Maria")
                await history.change_assignment(assignment_id=record,action="emergency",expected_enabled=False,enabled=True)
                updated=await history.merge_people(physical)
                updated_local=next(u for u in updated["values"]["users"] if u.get("local_only"))
                self.assertEqual(updated_local["profile_id"],local["profile_id"])
                self.assertEqual(updated_local["name"],"Maria")
                self.assertEqual(updated_local["credentials"][0]["label"],"Porta")
                self.assertTrue(updated_local["credentials"][0]["emergency"])
                emergency=event|{"observed_at":(at+timedelta(seconds=20)).isoformat()}
                self.assertTrue(await history.append_once(emergency,"emergency",assignment_snapshot=binding))
                self.assertTrue(emergency["emergency_credential"])
                self.assertEqual(emergency["assignment_id"],record)
                self.assertEqual(emergency["person"],"Maria")
                self.assertEqual((await history.snapshot())["rows"][0]["description"],"PIN #7 · Porta")
                self.assertFalse((await history.snapshot())["rows"][1]["emergency"])
                await history.change_assignment(assignment_id=record,action="emergency",expected_enabled=True,enabled=False)
                # Explicitly no naming of delayed/recovered or ambiguous events.
                later=event|{"observed_at":(at+timedelta(seconds=30)).isoformat()}
                await history.append_once(later.copy(),"recovered")
                await history.append_once(later|{"credential_match_status":"ambiguous"},"ambiguous",assignment_snapshot=binding)
                self.assertTrue(all(r["identification"]!="assigned" for r in (await history.snapshot())["rows"][:2]))
                self.assertFalse(any(r["emergency"] for r in (await history.snapshot())["rows"][:2]))
                restarted=AccessHistory(self.hass,ctx,path)
                await restarted.load()
                self.assertEqual(len((await restarted.snapshot())["assignments"]),1)
                # Changing physical identity/entry cannot reuse the attribution.
                ctx["entry_id"]="another-entry"
                self.assertEqual((await restarted.snapshot())["assignments"],[])
                ctx["entry_id"]="synthetic-entry"
                self.assertEqual((await restarted.change_assignment(assignment_id=page["assignments"][0]["id"]))["removed"],True)
                self.assertEqual((await restarted.snapshot())["assignments"],[])
                original=(await restarted.snapshot())["rows"][-1]
                self.assertEqual(original["identification"],"unmatched")
                self.assertNotIn("assignment_token",original)
                self.assertEqual((await restarted.merge_people(physical)),physical)

    async def test_history_audit_pagination_and_clear_receipts(self):
        from datetime import datetime, timezone, timedelta
        from intelbras_mfr.access_history import AccessHistory
        from intelbras_mfr.const import DOMAIN
        import sqlite3
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        ctx=rt.native.data;self.hass.data={DOMAIN:ctx}
        self.hass.bus=SimpleNamespace(async_fire=lambda *a:None)
        path=Path(self.tmp.name)/"history.sqlite3"
        history=AccessHistory(self.hass,ctx,path);await history.load()
        ctx["access_history"]=history
        at=datetime.now(timezone.utc)
        events=[]
        for i in reversed(range(55)):
            observed=(at-timedelta(seconds=i)).isoformat()
            event=dict(observed_at=observed,received_at=at.isoformat(),
                method=("rfid","fingerprint","pin","temporary_pin","dynamic_pin","remote","inside")[i%7],
                display_snapshot=str(i),credential_match_status="unmatched")
            key="audit-"+str(i)
            self.assertTrue(await history.append_once(event,key))
            events.append((event,key))
        page=await rt.history_snapshot("admin")
        tail=await rt.history_snapshot("admin",page["next_before_id"])
        self.assertEqual(page["total"],55)
        self.assertEqual(tail["total"],55)
        self.assertEqual(len(page["rows"]),50)
        self.assertEqual(len(tail["rows"]),5)
        self.assertIsNone(tail["next_before_id"])
        self.assertEqual([int(x["description"]) for x in page["rows"]+tail["rows"]],list(range(55)))
        # Simulate missing old receipts while rows are still present.
        with sqlite3.connect(path) as con:
            con.execute("DELETE FROM access_receipts")
        self.assertEqual((await rt.history_clear("admin"))["cleared"],55)
        for event,key in events:
            self.assertIs(await history.append_once(event,key),False)
        self.assertEqual((await rt.history_snapshot("admin"))["total"],0)
        path.unlink()
        with self.assertRaises(ValueError):
            await rt.history_clear("admin")
        self.assertTrue(history.fault)
        self.assertFalse(path.exists())
        self.assertEqual(sent,[])

    async def test_managed_people_projection_and_guarded_rename(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p,enabled=False)
        for kind in ("bio","pin","rfid"):
            op=await p.mutate_group("reserve_enroll",g["profile_id"],kind,"Acesso")
            await p.mutate_group("confirm",self.proof(op,slot=1))
            await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        with self.assertRaises(ValueError):
            await rt.people_snapshot("viewer")
        data=(await rt.people_snapshot("admin"))["values"]
        self.assertEqual(data["model_id"],"LC0001")
        row=data["users"][0]
        self.assertEqual(row["name"],"Morador")
        self.assertEqual({c["kind"] for c in row["credentials"]},{"bio","pin","rfid"})
        self.assertEqual({c["id"] for c in row["credentials"]},{1})
        self.assertEqual(len({c["record_id"] for c in row["credentials"]}),3)
        self.assertNotIn("policy_evidence",row)
        self.assertNotIn("operations",data)
        with self.assertRaises(ValueError):
            await rt.rename_person("admin",g["profile_id"],1,"Morador","Novo")
        with self.assertRaises(ValueError):
            await rt.rename_person("admin",g["profile_id"],0,"Antigo","Novo")
        out=await rt.rename_person("admin",g["profile_id"],0,"Morador","Novo")
        self.assertEqual(out["name"],"Novo")
        self.assertFalse(out["transmitted"])
        self.assertEqual((await rt.people_snapshot("admin"))["values"]["users"][0]["name"],"Novo")
        self.assertEqual(sent,[])

    async def test_managed_emergency_is_local_identity_bound_and_persistent(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_classifier import managed_access_projection
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag")
        row=await p.mutate_group("confirm",self.proof(op,slot=2))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        rid=row["record_id"]
        target=(g["profile_id"],0,"rfid",2,"Tag")
        with self.assertRaises(ValueError):
            await rt.set_credential_emergency("viewer",rid,*target,False,True)
        with self.assertRaises(ValueError):
            await rt.set_credential_emergency("admin",rid,*target,True,False)
        result=await rt.set_credential_emergency("admin",rid,*target,False,True)
        self.assertEqual(result,{"record_id":rid,"emergency":True,"transmitted":False})
        q=self.persistence();await q.load()
        self.assertIn("emergency_since",q.committed["registry"]["credentials"][0])
        self.assertTrue((await rt.people_snapshot("admin"))["values"]["users"][0]["credentials"][0]["emergency"])
        at=datetime.fromtimestamp(rt._now()/1000+4,timezone.utc)
        raw=dict(ieee_addr=IEEE,event="access",method="rfid",access_ref_be32=2,observed_at=at.isoformat())
        def classify(data,recovery=False):
            return managed_access_projection(raw,IEEE,now=at,inventory=data,recovery=recovery)[1]
        self.assertTrue(classify(q.committed)["emergency_credential"])
        self.assertFalse(classify(q.committed,True)["emergency_credential"])
        other=await p.mutate_group("create_group",6,"Outro")
        other_op=await p.mutate_group("reserve_enroll",other["profile_id"],"rfid","Outra tag")
        await p.mutate_group("confirm",self.proof(other_op,slot=2))
        await p.mutate_group("confirm_mailbox_reconciliation",other_op["operation_id"],generation=0)
        self.assertEqual(classify(p.committed)["credential_match_status"],"ambiguous")
        self.assertFalse(classify(p.committed)["emergency_credential"])
        await rt.set_credential_emergency("admin",rid,*target,True,False)
        self.assertNotIn("emergency_since",p.committed["registry"]["credentials"][0])
        self.assertEqual(sent,[])

    async def test_managed_credential_rename_and_removal_target_binding(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        op=await p.mutate_group("reserve_enroll",g["profile_id"],"rfid","Tag")
        await p.mutate_group("confirm",self.proof(op,slot=1))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        row=(await rt.people_snapshot("admin"))["values"]["users"][0]["credentials"][0]
        rid=row["record_id"]
        target=(g["profile_id"],0,"rfid",1,"Tag")
        with self.assertRaises(ValueError):
            await rt.rename_credential("viewer",rid,*target,"Nova")
        with self.assertRaises(ValueError):
            await rt.rename_credential("admin",rid,g["profile_id"],1,"rfid",1,"Tag","Nova")
        with self.assertRaises(ValueError):
            await rt.rename_credential("admin",rid,*target,"123456")
        result=await rt.rename_credential("admin",rid,*target,"Nova")
        self.assertEqual(result,{"record_id":rid,"label":"Nova","transmitted":False})
        self.assertEqual(p.committed["operations"][0]["label"],"Tag")
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_delete",rid,owner_confirmed=True,expected_credential=target)
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_group_delete",g["profile_id"],owner_confirmed=True,
                                      owner_verified_empty=True,expected_owner=(0,5,"Morador"))
        self.assertEqual(sent,[])
        oid=await rt.reserve_and_send("admin","reserve_delete",rid,owner_confirmed=True,
                                      expected_credential=(g["profile_id"],0,"rfid",1,"Nova"))
        self.assertEqual(len(sent),1)
        self.assertEqual(p.committed["registry"]["credentials"][0]["state"],"confirmed")
        self.assertEqual(p.committed["operations"][-1]["operation_id"],oid)
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_delete",rid,owner_confirmed=True,
                                      expected_credential=(g["profile_id"],0,"rfid",1,"Nova"))
        self.assertEqual(len(sent),1)

    async def test_group_suggestion_high_watermark_and_fallback(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        self.assertEqual((await rt.person_create_form("admin"))["suggested_group_id"],6)
        await p.mutate_group("create_group",998,"Outro")
        self.assertEqual((await rt.person_create_form("admin"))["suggested_group_id"],1)
        self.assertEqual(sent,[])

    async def test_redacted_diagnostics_never_serialize_registry_or_router(self):
        from intelbras_mfr.diagnostics import redacted_snapshot
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        ctx=rt.native.data
        ctx["persistence"]=p
        ctx["managed_runtime"]=rt
        snapshot=redacted_snapshot(ctx)
        self.assertEqual(snapshot["model"],"MFR 7000")
        self.assertEqual(snapshot["counters"]["registry_people"],1)
        self.assertEqual(snapshot["counters"]["registry_credentials"],0)
        encoded=json.dumps(snapshot)
        for private in (IEEE,"Morador",g["profile_id"],rt.router.base_topic):
            self.assertNotIn(private,encoded)
        self.assertEqual(sent,[])

    async def test_dashboard_managed_creation_and_enrollment_binding(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        form=await rt.person_create_form("admin")
        self.assertTrue(form["available"])
        self.assertEqual(form["suggested_group_id"],6)
        with self.assertRaises(ValueError):
            await rt.create_person("admin",0,6,"Nova","","wrong")
        row=(await rt.create_person("admin",0,6,"Nova","","OWNER_VERIFIED_UNUSED_GROUP"))["user"]
        self.assertEqual(sent,[])
        args=(row["profile_id"],0,6,"Nova")
        self.assertTrue((await rt.enrollment_form("admin",*args))["can_start"])
        with self.assertRaises(ValueError):
            await rt.reserve_and_send("admin","reserve_enroll",row["profile_id"],"rfid","Tag",
                                      owner_confirmed=True,expected_owner=(0,6,"Antiga"))
        self.assertEqual(sent,[])
        oid=await rt.reserve_and_send("admin","reserve_enroll",row["profile_id"],"rfid","Tag",
                                      owner_confirmed=True,expected_owner=(0,6,"Nova"))
        snapshot=await rt.enrollment_form("admin",*args)
        self.assertFalse(snapshot["can_start"])
        self.assertEqual(snapshot["enrollment"]["operation_id"],oid)
        self.assertEqual(snapshot["enrollment"]["expected_readings"],1)
        self.assertFalse(snapshot["enrollment"]["application_confirmed"])
        self.assertIsNone((await rt.enrollment_form("admin",g["profile_id"],0,5,"Morador"))["enrollment"])
        self.assertEqual(len(sent),1)

    async def test_managed_temporal_dashboard_generated_profile_and_secret_free_projection(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=rt._now()//1000
        form=await rt.temporal_dashboard_snapshot("admin")
        self.assertTrue(form["ready"])
        self.assertEqual(form["suggested_reference"],1)
        with self.assertRaises(ValueError):
            await rt.temporal_dashboard_snapshot("viewer")
        with self.assertRaises(ValueError):
            await rt.create_generated_temporal("admin",1,"dynamic","Visita",None,"OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY")
        self.assertEqual(sent,[])
        res=await rt.create_generated_temporal("admin",0,"dynamic","Visita",None,"OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY")
        op=p.committed["operations"][-1]
        self.assertEqual(op["profile"],self.dynamic(start=now))
        self.assertEqual(res["operation_id"],op["operation_id"])
        self.assertFalse((await rt.temporal_dashboard_snapshot("admin"))["ready"])
        await p.mutate_group("confirm",self.temporal_proof(op,slot=None))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        form=await rt.temporal_dashboard_snapshot("admin")
        self.assertFalse(form["dynamic_available"])
        self.assertTrue(form["rows"][0]["can_reveal"])
        self.assertFalse(form["rows"][0]["can_revoke"])
        self.assertNotIn("pin",form["rows"][0])
        self.assertEqual(len(sent),1)

    async def test_managed_scheduled_dashboard_period_routine_and_stale_edit(self):
        from datetime import datetime, timezone, timedelta
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        self.hass.config.time_zone="UTC"
        now=rt._now()//1000
        self.assertIsNone((await rt.temporal_dashboard_snapshot("admin"))["schedule_time_zone"])
        stamp=datetime.fromtimestamp(now,timezone.utc)
        rt.native.data["diagnostics"]["clock_observation"]={"observed_at":stamp.isoformat(),
            "time_zone":"UTC","reference":"utc","within_15_seconds":True}
        start=stamp+timedelta(minutes=3)
        end=start+timedelta(hours=1)
        local=lambda dt:dt.strftime("%Y-%m-%dT%H:%M")
        args=dict(generation=0,label="Visita",reference=1,mode="period",time_zone="UTC",
                  start_local=local(start),end_local=local(end),days=127,first=0,last=1439,
                  confirmation="OWNER_VERIFIED_SCHEDULE")
        for bad in (args|{"time_zone":"America/Sao_Paulo"}, args|{"days":31},
                    args|{"start_local":local(stamp)}, args|{"end_local":local(start+timedelta(days=2))}):
            with self.assertRaises(ValueError):
                await rt.save_scheduled_temporal("admin",**bad)
        self.assertEqual(sent,[])
        await rt.save_scheduled_temporal("admin",**args)
        op=p.committed["operations"][-1]
        self.assertEqual(op["profile"]["category"],32)
        row=await p.mutate_group("confirm",self.temporal_proof(op))
        await p.mutate_group("confirm_mailbox_reconciliation",op["operation_id"],generation=0)
        form=await rt.temporal_dashboard_snapshot("admin")
        self.assertEqual(form["suggested_schedule_reference"],2)
        self.assertTrue(form["rows"][0]["can_edit"])
        edited=args|{"mode":"routine","days":31,"first":480,"last":1080,
                     "start_local":None,"record_id":row["record_id"],"expected_profile":op["profile"],
                     "end_local":local(end+timedelta(minutes=30))}
        with self.assertRaises(ValueError):
            await rt.save_scheduled_temporal("admin",**(edited|{"expected_profile":op["profile"]|{"days":96}}))
        await rt.save_scheduled_temporal("admin",**edited)
        edit=p.committed["operations"][-1]
        self.assertEqual(edit["profile"]["start"],op["profile"]["start"])
        self.assertEqual(edit["profile"]["days"],31)
        self.assertEqual(edit["profile"]["from"],480)
        self.assertEqual(len(sent),2)

    async def test_managed_settings_bound_volume_and_authorization(self):
        from datetime import datetime, timezone
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[rt._now()];rt._now=lambda:now[0]
        form=await rt.control_form("admin")
        self.assertEqual(form["actions"],["volume.set","authorization.inspect"])
        self.assertFalse(form["transmitted"])
        with self.assertRaises(ValueError):
            await rt.apply_control_form("viewer","volume.set",{"level":2},form["binding"])
        with self.assertRaises(ValueError):
            await rt.apply_control_form("admin","volume.set",{"level":2},"a"*64)
        with self.assertRaises(ValueError):
            await rt.apply_control_form("admin","authorization.renew",{},form["binding"])
        self.assertEqual(sent,[])
        req=await rt.apply_control_form("admin","volume.set",{"level":2},form["binding"])
        self.assertFalse((await rt.control_form("admin"))["volume_confirmed"])
        result=self.local_completion(sent[-1][1]) | {"stage":"delivery","submission":"accepted","delivery":"confirmed","reason":"transport_delivery_observed"}
        await receive(rt.topic("operation_result_v1"),json.dumps(result))
        self.assertFalse((await rt.control_form("admin"))["volume_confirmed"])
        now[0]+=1000
        await receive(rt.topic("volume_reported"),json.dumps(dict(ieee_addr=IEEE,observed_at=datetime.fromtimestamp(now[0]/1000,timezone.utc).isoformat(),volume=2)))
        self.assertTrue((await rt.control_form("admin"))["volume_confirmed"])
        with self.assertRaises(ValueError):
            await rt.apply_control_form("admin","volume.set",{"level":1},form["binding"])
        now[0]+=60000
        fresh=await rt.control_form("admin")
        await rt.apply_control_form("admin","authorization.inspect",{},fresh["binding"])
        req=sent[-1][1]
        await receive(rt.topic("remote_authorization_status"),json.dumps(self.auth_message(req,now[0],"status",
            state="unregistered",expires_at=None,registration_operation_id=None,control_operation_id=None)))
        now[0]+=15000
        fresh=await rt.control_form("admin")
        self.assertIn("authorization.register",fresh["actions"])
        self.assertIn("authorization.adopt",fresh["actions"])
        self.assertNotIn("authorization.renew",fresh["actions"])
        self.assertEqual(len(sent),2)

    async def test_managed_dashboard_recovery_projection_and_restart(self):
        p,g=await self.setup_group()
        rt,_,sent,receive=await self.managed_runtime(p)
        now=[rt._now()];rt._now=lambda:now[0]
        with self.assertRaises(ValueError):
            await rt.recovery_dashboard_snapshot("viewer")
        idle=await rt.recovery_dashboard_snapshot("admin")
        self.assertEqual(idle["phase"],"idle")
        self.assertEqual(idle["actions"],[])
        self.assertEqual(sent,[])
        oid=await rt.reserve_and_send("admin","reserve_enroll",g["profile_id"],"pin","Acesso",owner_confirmed=True)
        pending=await rt.recovery_dashboard_snapshot("admin")
        self.assertEqual(pending["target"]["id"],oid)
        self.assertEqual(pending["phase"],"uncertain")
        self.assertIn("replay",pending["actions"])
        self.assertNotIn("review_no_effect",pending["actions"])
        self.assertEqual(len(sent),1)
        now[0]+=136000
        pending=await rt.recovery_dashboard_snapshot("admin")
        self.assertIn("review_no_effect",pending["actions"])
        await rt.review_operation("admin",oid,confirmation="OWNER_VERIFIED_NO_EFFECT")
        pending=await rt.recovery_dashboard_snapshot("admin")
        self.assertEqual(pending["phase"],"mailbox_pending")
        self.assertEqual(pending["actions"],[])
        self.assertEqual(sent[-1][1]["operation"],"credential.review")
        await rt.close()
        q=self.persistence();await q.load()
        restarted,_,again,_=await self.managed_runtime(q)
        restarted._now=lambda:now[0]
        pending=await restarted.recovery_dashboard_snapshot("admin")
        self.assertEqual(pending["target"]["id"],oid)
        self.assertIn("reconcile",pending["actions"])
        self.assertIn("missing_mailbox",pending["actions"])
        self.assertEqual(again,[])
        now[0]+=136000
        prepared=await restarted.prepare_reset("admin",ieee_addr=IEEE,expected_generation=0,
                                              confirmation="OWNER_APPROVED_PREPARE_FACTORY_RESET")
        snapshot=await restarted.recovery_dashboard_snapshot("admin")
        self.assertEqual(snapshot["phase"],"reset_prepared")
        self.assertEqual(snapshot["target"]["id"],prepared["preparation_id"])
        self.assertEqual(snapshot["actions"],["reset_verify"])
        self.assertEqual(again,[])
        await restarted.verify_reset("admin",ieee_addr=IEEE,expected_generation=0,
            preparation_id=prepared["preparation_id"],confirmation="OWNER_VERIFIED_FACTORY_RESET")
        snapshot=await restarted.recovery_dashboard_snapshot("admin")
        self.assertEqual(snapshot["generation"],1)
        self.assertEqual(snapshot["phase"],"reset_pending")
        self.assertEqual(snapshot["actions"],["reset_result","reset_reconcile"])
        self.assertEqual(again[-1][1]["operation"],"registry.reset_reconcile")
        self.assertNotIn("profile",snapshot)

if __name__ == "__main__":
    unittest.main()
