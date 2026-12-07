import json
from pathlib import Path
import sys
from types import ModuleType
import unittest

package = ModuleType("intelbras_mfr")
package.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr")]
sys.modules[package.__name__] = package
from intelbras_mfr import operation_contract as module
from intelbras_mfr.model_catalog import model_profile, model_capabilities, admitted_models, valid_volume, supports_operation_v1

class ContractTest(unittest.TestCase):
    def test_build(self):
        args = dict(model_id="LC0001", ieee_addr="0x0011223344556677", operation="volume.set",
                    parameters={"level": 3}, now_ms=1796640000000, operation_id="a"*32)
        request = module.build_request(**args)
        self.assertEqual(json.loads(module.mqtt_payload(request)["mfr_operation_v1"]), request)
        self.assertEqual(request["expires_at"], 1796640010000)
        for change in ({"parameters": {"level": 4}}, {"parameters": {"level": True}}, {"ttl_ms": 15001},
                       {"model_id": "gfj5esbz"}, {"operation": "remoteUnlock"}):
            with self.assertRaises(ValueError):
                module.build_request(**(args | change))
        result = dict(version=1, operation_id=request["operation_id"], operation=request["operation"],
                      target=request["target"], observed_at="2026-12-07T13:00:00Z", stage="submission",
                      submission="accepted", delivery=None, application_confirmed=False, physical_confirmed=False,
                      reason="local_transport_accepted")
        self.assertTrue(module.matches_result(result, request))
        self.assertFalse(module.matches_result(result | {"application_confirmed": True}, request))

    def test_managed_authorization(self):
        args = dict(model_id="LC0001", ieee_addr="0x0011223344556677", now_ms=1796640000000)
        self.assertEqual(module.build_request(**args, operation="authorization.register", parameters={"confirm": "OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"})["operation"], "authorization.register")
        with self.assertRaises(ValueError):
            module.build_request(**args, operation="authorization.register", parameters={})
        with self.assertRaises(ValueError):
            module.build_request(**(args | {"model_id": "4UYLTLTE"}), operation="remote.unlock", parameters={})

    def test_model_catalog(self):
        self.assertEqual(admitted_models(), {"4UYLTLTE": "MFR 3000 V"})
        cbc = model_capabilities("4UYLTLTE")
        lc = model_capabilities("LC0001")
        self.assertEqual(cbc["remote_authorization"], "zero_bytes")
        self.assertEqual(lc["remote_authorization"], "registered_code")
        self.assertEqual(dict(cbc["credential_limits"]), {"bio": 100, "pin": 100, "temporary": 10})
        self.assertEqual(dict(lc["credential_limits"]), {"bio": 100, "pin": None, "rfid": 100, "temporary": None, "dynamic": None})
        self.assertEqual(lc["documented_capacity"]["passwords"], 8)
        self.assertIsNone(lc["documented_capacity"]["smart_mode_password_split"])
        self.assertIn("rfid", lc["credential_kinds"])
        self.assertFalse(supports_operation_v1("4UYLTLTE", "authorization.register"))
        self.assertTrue(supports_operation_v1("LC0001", "authorization.register"))
        self.assertFalse(valid_volume("LC0001", 4))
        self.assertTrue(valid_volume("4UYLTLTE", 5))
        self.assertFalse(valid_volume("4UYLTLTE", True))
        self.assertIsNone(model_capabilities("gfj5esbz"))
        self.assertIsNone(model_profile("unknown"))
        with self.assertRaises(TypeError):
            cbc["volume_levels"] = (0,)

if __name__ == "__main__":
    unittest.main()
