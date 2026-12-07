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


if __name__ == "__main__":
    unittest.main()
