"""Cross-language OAEP roundtrip; synthetic credentials, no HA or RF."""
import asyncio
import base64
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
package = ModuleType("intelbras_mfr")
package.__path__ = [str(ROOT / "custom_components/intelbras_mfr")]
sys.modules[package.__name__] = package
from intelbras_mfr.group_registry_state import GroupRegistryState
from intelbras_mfr.pin_reveal import PendingPinReveal

IEEE = "0x0011223344556677"
NOW = 1796640000000

class RevealTests(unittest.TestCase):
    def setUp(self):
        self.r = GroupRegistryState(IEEE)
        profile = dict(category=None, reference=None,start=NOW//1000,end=NOW//1000+300,days=None,**{"from":None,"to":None})
        op = self.r.reserve_temporal_create("dynamic","Visita",profile)
        row = self.r.confirm(dict(operation_id=op["operation_id"],model_id="LC0001",ieee_addr=IEEE,
              generation=0,action="temporal_create",kind="dynamic",slot=None,profile=profile,
              application_confirmed=True,delivery="confirmed"))
        self.record_id = row["record_id"]
        self.p = SimpleNamespace(committed=self.r.data,fault=False)
        self.args = dict(principal_id="admin",authorized_admin=True,now_ms=NOW)

    def challenge(self):
        return PendingPinReveal(self.p,self.record_id,**self.args)

    def seal(self, challenge, *, change=None):
        request = challenge.request
        if change:
            request.update(change)
        script = """
import {sealPin} from './zigbee2mqtt/external_extensions/intelbras_mfr/pin-reveal.mjs';
import {readFileSync} from 'node:fs';
process.stdout.write(JSON.stringify(sealPin(JSON.parse(readFileSync(0,'utf8')),'12345678')));
"""
        return json.loads(subprocess.run(["node","--input-type=module","-e",script],input=json.dumps(request),
            text=True,capture_output=True,check=True,cwd=ROOT).stdout)

    def consume(self,c,payload,**changes):
        return c.consume(self.p,payload,**(self.args | {"trusted_live_message":True} | changes))

    def test_cross_language_and_single_use(self):
        c=self.challenge()
        payload=self.seal(c)
        self.assertEqual(self.consume(c,payload),"12345678")
        with self.assertRaises(ValueError):
            self.consume(c,payload)

    def test_auth_expiry_and_changed_record(self):
        with self.assertRaises(ValueError):
            PendingPinReveal(self.p,self.record_id,**(self.args | {"authorized_admin":False}))
        c=self.challenge();payload=self.seal(c)
        with self.assertRaises(ValueError):
            self.consume(c,payload,principal_id="other")
        with self.assertRaises(ValueError):
            self.consume(c,payload,trusted_live_message=False)
        with self.assertRaises(ValueError):
            self.consume(c,payload,now_ms=NOW+10000)
        c=self.challenge();payload=self.seal(c)
        self.p.committed["registry"]["credentials"][0]["state"]="expired"
        with self.assertRaises(ValueError):
            self.consume(c,payload)

    def test_wrong_key_tamper_and_request_binding(self):
        c=self.challenge();other=self.challenge()
        payload=self.seal(other)
        payload.update(operation_id=c.request["operation_id"],target=c.request["target"],expires_at=c.request["expires_at"])
        with self.assertRaises(ValueError):
            self.consume(c,payload)
        c=self.challenge();payload=self.seal(c)
        payload["ciphertext"]=("A" if payload["ciphertext"][0]!="A" else "B")+payload["ciphertext"][1:]
        with self.assertRaises(ValueError):
            self.consume(c,payload)
        c=self.challenge();payload=self.seal(c,change={"expires_at":NOW+9999})
        payload["expires_at"]=c.request["expires_at"]
        with self.assertRaises(ValueError):
            self.consume(c,payload)

class RuntimeRevealTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from intelbras_mfr.managed_runtime import ManagedCredentialRuntime
        from intelbras_mfr.router import MFRDeviceRouter
        fixture = RevealTests()
        fixture.setUp()
        self.p, self.record_id = fixture.p, fixture.record_id
        self.p.model_id, self.p.ieee_addr = "LC0001", IEEE
        self.p.committed["operations"][0]["mailbox_reconciled"] = True
        self.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.public = base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        self.callbacks, self.sent = {}, []
        self.published = asyncio.Event()
        self.admin = True
        async def get_user(uid):
            return SimpleNamespace(is_active=True, is_admin=uid=="admin" and self.admin)
        self.hass = SimpleNamespace(is_running=True, data={},
            auth=SimpleNamespace(async_get_user=get_user),
            async_add_executor_job=lambda fn,*a: asyncio.to_thread(fn,*a),
            async_create_task=lambda coro,name: asyncio.create_task(coro,name=name))
        async def subscribe(topic,handler,*,qos):
            self.callbacks[topic]=handler
            return lambda: self.callbacks.pop(topic,None)
        async def publish(topic,raw,*,qos,retain):
            self.sent.append(json.loads(json.loads(raw)["mfr_operation_v1"]))
            self.published.set()
        router=MFRDeviceRouter("lab/z2m",IEEE,"LC0001",managed_model=True)
        self.runtime=ManagedCredentialRuntime(self.hass,self.p,router,subscribe=subscribe,
            publish=publish,allow_transmit=lambda:True,now_ms=lambda:NOW)
        await self.runtime.start()
        self.addAsyncCleanup(self.runtime.close)
        self.runtime.broker_state(True)
        router.update(json.dumps([dict(model_id="LC0001",ieee_address=IEEE,friendly_name="lock")]))
        router.update_bridge_state("online")
        from intelbras_mfr.const import DOMAIN
        self.hass.data[DOMAIN]={"managed_runtime":self.runtime}

    async def test_write_readiness_projection_is_read_only_and_distinguishes_gates(self):
        r = self.runtime
        initial = await r.temporal_dashboard_snapshot("admin")
        self.assertTrue(initial["ready"])
        self.assertEqual(initial["readiness"], "ready")
        r._allow_transmit = lambda: False
        disabled = await r.temporal_dashboard_snapshot("admin")
        self.assertFalse(disabled["ready"])
        self.assertEqual(disabled["readiness"], "transmission_disabled")
        self.assertFalse(disabled["transmitted"])
        self.assertEqual(disabled["rows"][0]["can_reveal"], False)
        r._allow_transmit = lambda: True
        r.broker_state(False)
        offline = await r.temporal_dashboard_snapshot("admin")
        self.assertFalse(offline["ready"])
        self.assertEqual(offline["readiness"], "communication_unavailable")
        r.broker_state(True)
        r.router.update_bridge_state("online")
        r._require_idle_mailbox = lambda: (_ for _ in ()).throw(ValueError("private internal reason"))
        pending = await r.temporal_dashboard_snapshot("admin")
        self.assertFalse(pending["ready"])
        self.assertEqual(pending["readiness"], "operation_pending")
        self.assertNotIn("private internal reason", json.dumps(pending))
        self.assertEqual(self.sent, [])

    def sealed(self):
        request=self.sent[-1]
        return RevealTests().seal(SimpleNamespace(request=request))

    async def receive(self,payload,retain=False):
        topic=self.runtime.topic("pin_sealed_v1")
        await self.callbacks[topic](SimpleNamespace(topic=topic,payload=json.dumps(payload),retain=retain))

    def open_browser(self,result):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        label=json.dumps(["intelbras_mfr.browser_pin.v1",self.record_id,result["request_id"]],
                         separators=(",",":")).encode()
        return self.key.decrypt(base64.b64decode(result["ciphertext"]),padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=label)).decode()

    async def test_private_runtime_encrypted_reply_and_single_use(self):
        with self.assertRaises(ValueError):
            await self.runtime.reveal_pin_for_browser("viewer",self.record_id,self.public)
        self.assertEqual(self.sent,[])
        task=asyncio.create_task(self.runtime.reveal_pin_for_browser("admin",self.record_id,self.public))
        await asyncio.wait_for(self.published.wait(),2)
        payload=await asyncio.to_thread(self.sealed)
        await self.receive(payload,True)
        await self.receive(payload | {"operation_id":"f"*32})
        self.assertFalse(task.done())
        with self.assertRaises(ValueError):
            await self.runtime.reveal_pin_for_browser("admin",self.record_id,self.public)
        await self.receive(payload)
        result=await task
        self.assertEqual(self.open_browser(result),"12345678")
        self.assertNotIn("pin",result)
        self.assertNotIn("12345678",json.dumps(result))
        self.assertIsNone(self.runtime._pin_job)
        await self.receive(payload)
        self.assertIsNone(self.runtime._pin_job)

    async def test_route_change_discards_private_challenge(self):
        task=asyncio.create_task(self.runtime.reveal_pin_for_browser("admin",self.record_id,self.public))
        await asyncio.wait_for(self.published.wait(),2)
        challenge=self.runtime._pin_job["challenge"]
        self.runtime.broker_state(False)
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertIsNone(self.runtime._pin_job)
        with self.assertRaises(ValueError):
            _=challenge.request

    async def test_websocket_disconnect_and_authorization(self):
        from intelbras_mfr.managed_pin_websocket import start_private_request
        results, errors=[],[]
        conn=SimpleNamespace(user=SimpleNamespace(id="admin",is_active=True,is_admin=True),
            subscriptions={},send_result=lambda mid,res:results.append((mid,res)),
            send_error=lambda *a:errors.append(a))
        msg=dict(id=1,record_id=self.record_id,public_key=self.public)
        start_private_request(self.hass,conn,msg)
        await asyncio.wait_for(self.published.wait(),2)
        challenge=self.runtime._pin_job["challenge"]
        conn.subscriptions[1]()
        for _ in range(10):
            if self.runtime._pin_job is None:
                break
            await asyncio.sleep(0)
        self.assertIsNone(self.runtime._pin_job)
        self.assertEqual(results,[])
        with self.assertRaises(ValueError):
            _=challenge.request
        self.published.clear()
        start_private_request(self.hass,conn,msg | {"id":2})
        await asyncio.wait_for(self.published.wait(),2)
        payload=await asyncio.to_thread(self.sealed)
        self.admin=False
        await self.receive(payload)
        for _ in range(10):
            if 2 not in conn.subscriptions:
                break
            await asyncio.sleep(0)
        self.assertEqual(results,[])
        self.assertTrue(errors)
        self.assertIsNone(self.runtime._pin_job)

if __name__=="__main__":
    unittest.main()
