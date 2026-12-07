"""Cross-language OAEP roundtrip; synthetic credentials, no HA or RF."""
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

if __name__=="__main__":
    unittest.main()
