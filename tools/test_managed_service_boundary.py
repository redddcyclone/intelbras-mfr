"""Actual service registration/schema tests using a minimal HA service registry.

No HA installation, MQTT broker, hardware, or user data required.
"""
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
import unittest
import voluptuous as vol

pkg = ModuleType("intelbras_mfr")
pkg.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr")]
sys.modules[pkg.__name__] = pkg
for name in ("homeassistant", "homeassistant.core", "homeassistant.exceptions"):
    sys.modules[name] = ModuleType(name)
class HomeAssistantError(Exception):
    pass
sys.modules["homeassistant.exceptions"].HomeAssistantError = HomeAssistantError
ONLY = object()
sys.modules["homeassistant.core"].SupportsResponse = SimpleNamespace(ONLY=ONLY)

from intelbras_mfr.managed_services import register_managed_services
from intelbras_mfr.const import DOMAIN

class Services:
    def __init__(self):
        self.rows = {}
        self.fail_at = None
    def async_register(self, domain, name, fn, *, schema, supports_response):
        if name == self.fail_at:
            raise RuntimeError("synthetic registration failure")
        assert supports_response is ONLY
        assert (domain, name) not in self.rows
        self.rows[domain, name] = (fn, schema)
    def async_remove(self, domain, name):
        self.rows.pop((domain, name), None)
    async def invoke(self, name, uid, data):
        fn, schema = self.rows[DOMAIN, name]
        return await fn(SimpleNamespace(context=SimpleNamespace(user_id=uid), data=schema(data)))

class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.services = Services()
        self.calls = []
        self.ctx = {}
        async def admin(uid):
            if uid != "admin":
                raise ValueError("not admin")
        async def get_user(uid):
            return SimpleNamespace(is_active=True, is_admin=uid=="admin", system_generated=False)
        async def emergency(*args):
            self.calls.append(args)
            return {"record_id":args[1],"emergency":args[-1],"transmitted":False}
        async def reserve(*args, **kwargs):
            self.calls.append((args, kwargs))
            return "f"*32
        self.runtime = SimpleNamespace(native=SimpleNamespace(data=self.ctx),
            _admin=admin,set_credential_emergency=emergency,reserve_and_send=reserve)
        self.ctx["managed_runtime"] = self.runtime
        self.hass = SimpleNamespace(data={DOMAIN:self.ctx},services=self.services,
            auth=SimpleNamespace(async_get_user=get_user))
        self.target = dict(record_id="a"*32,profile_id="b"*32,generation=0,
            kind="rfid",slot=1,expected_label="Tag")
    async def test_registration_isolation_and_cleanup(self):
        self.services.rows["other","keep"] = object()
        cleanup = register_managed_services(self.hass,self.runtime)
        names = {name for domain,name in self.services.rows if domain == DOMAIN}
        self.assertTrue({"dashboard_access","managed_credential_emergency_set","managed_credential_remove",
                         "managed_reset_verify","registry_projection_snapshot"} <= names)
        self.assertFalse(names & {"credential_emergency_set_v5021","temporary_create_v49",
                                  "request_credential_removal","finalize_user_removal"})
        r = await self.services.invoke("dashboard_access","admin",{})
        self.assertEqual(r["capabilities"]["model_id"],"LC0001")
        self.assertFalse(r["capabilities"]["ha_admitted"])
        self.assertEqual(await self.services.invoke("dashboard_access","viewer",{}),{"role":"denied"})
        self.assertEqual(self.calls,[])
        cleanup()
        self.assertEqual(set(self.services.rows),{("other","keep")})
        cleanup = register_managed_services(self.hass,self.runtime)
        self.assertEqual({name for domain,name in self.services.rows if domain == DOMAIN},names)
        cleanup()
    async def test_emergency_schema_permissions_stale_runtime(self):
        cleanup = register_managed_services(self.hass,self.runtime)
        data = self.target | {"expected_enabled":False,"enabled":True}
        for bad in (data | {"enabled":"true"},data | {"kind":"temporary"},data | {"pin":"123456"},
                    {k:v for k,v in data.items() if k!="profile_id"}):
            with self.assertRaises(vol.Invalid):
                await self.services.invoke("managed_credential_emergency_set","admin",bad)
        for uid in (None,"viewer"):
            with self.assertRaises(HomeAssistantError):
                await self.services.invoke("managed_credential_emergency_set",uid,data)
        self.assertEqual(self.calls,[])
        r=await self.services.invoke("managed_credential_emergency_set","admin",data)
        self.assertEqual(r,{"record_id":"a"*32,"emergency":True,"transmitted":False})
        self.assertEqual(self.calls,[("admin","a"*32,"b"*32,0,"rfid",1,"Tag",False,True)])
        self.ctx["managed_runtime"]=object()
        self.assertEqual(await self.services.invoke("dashboard_access","admin",{}),{"role":"denied"})
        with self.assertRaises(HomeAssistantError):
            await self.services.invoke("managed_credential_emergency_set","admin",data)
        self.assertEqual(len(self.calls),1)
        cleanup()
    async def test_removal_requires_explicit_confirmation_and_bound_identity(self):
        cleanup=register_managed_services(self.hass,self.runtime)
        for bad in (self.target,self.target | {"confirmation":"wrong"}):
            with self.assertRaises(vol.Invalid):
                await self.services.invoke("managed_credential_remove","admin",bad)
        self.assertEqual(self.calls,[])
        r=await self.services.invoke("managed_credential_remove","admin",self.target | {"confirmation":"OWNER_APPROVED"})
        self.assertEqual(r,{"operation_id":"f"*32,"state":"awaiting_application_evidence"})
        self.assertEqual(self.calls,[(("admin","reserve_delete","a"*32),
            {"owner_confirmed":True,"expected_credential":("b"*32,0,"rfid",1,"Tag")})])
        cleanup()
    async def test_partial_registration_failure_rolls_back(self):
        self.services.rows["other","keep"]=object()
        self.services.fail_at="managed_credential_emergency_set"
        with self.assertRaises(RuntimeError):
            register_managed_services(self.hass,self.runtime)
        self.assertEqual(set(self.services.rows),{("other","keep")})

if __name__ == "__main__":
    unittest.main()
