import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("operation_contract", Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr/operation_contract.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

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

if __name__ == "__main__":
    unittest.main()
