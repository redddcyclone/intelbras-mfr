import sys
from pathlib import Path
from types import ModuleType
import unittest

package = ModuleType("intelbras_mfr")
package.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components/intelbras_mfr")]
sys.modules[package.__name__] = package
from intelbras_mfr.credential_identity import physical_identity, legacy_identity
from intelbras_mfr.group_registry import GroupRegistry

IEEE = "0x0011223344556677"
NOW = 1796640000


class GroupTests(unittest.TestCase):
    def setUp(self):
        self.r = GroupRegistry(IEEE)
        self.g = self.r.create_group(5,"Morador")

    def add(self,kind,slot,op):
        return self.r.record_confirmed(operation_id=f"{op:032x}",kind=kind,slot=slot,
                                       profile_id=self.g["profile_id"],label="Acesso")

    def test_identity(self):
        row = {"user_id":5,"credential_id":1,"kind":"bio"}
        self.assertEqual(legacy_identity(row),("4UYLTLTE","bio",5,1))
        self.assertEqual(row,{"user_id":5,"credential_id":1,"kind":"bio"})
        self.assertNotEqual(physical_identity("LC0001","pin",owner_id=5,slot=1),
                            physical_identity("LC0001","rfid",owner_id=5,slot=1))
        with self.assertRaises(ValueError):
            physical_identity("LC0001","bio",owner_id=5,slot=999)

    def test_slots(self):
        pin = self.add("pin",1,1)
        self.add("rfid",1,2)
        self.add("bio",1,3)
        with self.assertRaises(ValueError):
            self.add("pin",1,4)
        with self.assertRaises(ValueError):
            self.r.retire_empty_group(self.g["profile_id"],owner_verified=True)
        self.r.retire_confirmed(pin["record_id"],owner_verified=True)
        new = self.add("pin",1,4)
        self.assertNotEqual(pin["record_id"],new["record_id"])
        self.assertEqual(GroupRegistry(IEEE,self.r.data).data,self.r.data)

    def test_limits(self):
        for i in range(1,101):
            self.add("bio",i,i)
        self.assertEqual(self.r.capacity("bio"),{"used":100,"limit":100,"physical_inventory_known":False})
        with self.assertRaises(ValueError):
            self.add("bio",101,101)
        self.assertIsNone(self.r.capacity("pin")["limit"])
        self.assertEqual(self.r.capacity("rfid")["limit"],100)

    def test_temporary_dynamic(self):
        otp = self.r.record_confirmed(operation_id="a"*32,kind="temporary",label="Visita",slot=1,category=0,reference=1,start=NOW,end=NOW+86400)
        self.r.record_confirmed(operation_id="b"*32,kind="temporary",label="Serviço",slot=1,category=32,reference=1,start=NOW,end=NOW+600)
        with self.assertRaises(ValueError):
            self.r.record_confirmed(operation_id="e"*32,kind="temporary",label="Outro",slot=2,category=0,reference=1,start=NOW,end=NOW+86400)
        dynamic = self.r.record_confirmed(operation_id="c"*32,kind="dynamic",label="Visita",start=NOW,end=NOW+300)
        with self.assertRaises(ValueError):
            self.r.record_confirmed(operation_id="d"*32,kind="dynamic",label="Outro",start=NOW,end=NOW+300)
        with self.assertRaises(ValueError):
            self.r.mark_inactive(dynamic["record_id"],owner_verified=True,at=NOW+299)
        self.r.mark_inactive(dynamic["record_id"],owner_verified=True,at=NOW+300)
        self.r.mark_inactive(otp["record_id"],owner_verified=True,at=NOW+1)
        self.assertEqual(self.r.capacity("temporary")["used"],1)
        self.assertEqual(self.r.capacity("dynamic")["used"],0)
        self.assertEqual(GroupRegistry(IEEE,self.r.data).data,self.r.data)

    def test_binding_and_history(self):
        self.add("pin",1,1)
        with self.assertRaises(ValueError):
            GroupRegistry("0x0011223344556678",self.r.data)
        invalid=self.r.data
        invalid["credentials"][0]["pin"]="123456"
        with self.assertRaises(ValueError):
            GroupRegistry(IEEE,invalid)
        with self.assertRaises(ValueError):
            self.add("pin",2,1)
        snapshot=self.r.data
        snapshot["groups"].clear()
        self.assertEqual(len(self.r.data["groups"]),1)

    def test_group_reuse(self):
        self.r.rename_group(self.g["profile_id"],"Pessoa")
        self.r.retire_empty_group(self.g["profile_id"],owner_verified=True)
        new=self.r.create_group(5,"Outro")
        self.assertNotEqual(new["profile_id"],self.g["profile_id"])
        self.assertEqual(len(self.r.data["groups"]),2)

class AdmissionTests(unittest.TestCase):
    def test_experimental_entry_gate(self):
        from intelbras_mfr import model_catalog as catalog
        from unittest.mock import patch
        self.assertEqual(catalog.admitted_models(), {"4UYLTLTE":"MFR 3000 V"})
        self.assertTrue(catalog.entry_model_allowed({}))
        self.assertTrue(catalog.entry_model_allowed({"model_id":"4UYLTLTE"}))
        for model in ("gfj5esbz","w1ulysrx","unknown","4UYLTLTE"):
            self.assertFalse(catalog.entry_model_allowed({"model_id":model,catalog.EXPERIMENTAL_OPTION:True}))
        for flag in (None,False,1,"true"):
            self.assertFalse(catalog.entry_model_allowed({"model_id":"LC0001",catalog.EXPERIMENTAL_OPTION:flag}))
        config={"model_id":"LC0001",catalog.EXPERIMENTAL_OPTION:True}
        with patch.object(catalog,"EXPERIMENTAL_LC0001_BUILD",True):
            self.assertTrue(catalog.entry_model_allowed(config))
        with patch.object(catalog,"EXPERIMENTAL_LC0001_BUILD",False):
            self.assertFalse(catalog.entry_model_allowed(config))

    def test_managed_discovery_is_explicit_and_single_lock(self):
        from intelbras_mfr.router import MFRDeviceRouter
        row={"model_id":"LC0001","ieee_address":IEEE,"friendly_name":"lock"}
        default=MFRDeviceRouter()
        self.assertFalse(default.update([row]))
        with self.assertRaises(ValueError):
            MFRDeviceRouter(configured_model_id="LC0001",managed_model=True)
        managed=MFRDeviceRouter("zigbee2mqtt",IEEE,"LC0001",managed_model=True)
        self.assertTrue(managed.update([row]))
        self.assertEqual(managed.model_id,"LC0001")
        self.assertFalse(managed.update([row,{"model_id":"4UYLTLTE",
            "ieee_address":"0x0011223344556678","friendly_name":"other"}]))
        self.assertFalse(managed.update([row | {"model_id":"4UYLTLTE"}]))

class DashboardCapabilityTests(unittest.TestCase):
    def test_shared_dashboard_model_gates(self):
        from intelbras_mfr.presentation import TEMPLATES, adapt_dashboard, dashboard_capabilities
        template = (TEMPLATES / "dashboard.yaml").read_text()
        cbc = dashboard_capabilities("4UYLTLTE")
        managed = dashboard_capabilities("LC0001")
        self.assertEqual(adapt_dashboard(template,"4UYLTLTE"),template)
        self.assertEqual(cbc["volume_levels"],list(range(6)))
        self.assertFalse(cbc["dynamic_pin"])
        self.assertTrue(cbc["user_policy"])
        self.assertEqual(managed["volume_levels"],list(range(4)))
        self.assertTrue(managed["dynamic_pin"])
        self.assertTrue(managed["emergency_credential"])
        self.assertTrue(cbc["emergency_credential"])
        self.assertIn("rfid",managed["credential_kinds"])
        self.assertFalse(managed["user_policy"])
        self.assertFalse(managed["ha_admitted"])
        rendered=adapt_dashboard(template,"LC0001")
        import re
        self.assertEqual(re.findall(r"^  path: ([a-z-]+)$",rendered,re.M),managed["ready_views"])
        self.assertNotIn("intelbras-mfr-result-summary-card",rendered)
        self.assertIn("intelbras-mfr-volume-form-card",rendered)
        self.assertIn("intelbras-mfr-authorization-form-card",rendered)
        self.assertIn("path: operacoes-pendentes",rendered)
        self.assertIn("kind: managed_recovery",rendered)
        self.assertNotIn("perform_action: intelbras_mfr.finalize_credential_removal",rendered)
        self.assertNotIn("intelbras-mfr-authorization-form-card",template)
        self.assertIn("intelbras-mfr-quick-navigation-card",rendered)
        self.assertIn("intelbras-mfr-people-card",rendered)
        self.assertNotIn("path: permissoes",rendered)
        self.assertNotIn("intelbras-mfr-registry-gate-card",rendered)
        self.assertIn("intelbras-mfr-access-history-card",rendered)
        self.assertIn("intelbras-mfr-alert-preferences-card",rendered)
        self.assertIn('preference_keys: ["repeated_failures", "low_battery", "battery_threshold", "each_access"]',rendered)
        self.assertEqual(rendered.count("model_id: LC0001"),13)
        self.assertEqual(rendered.count("route_model: LC0001"),len(managed["ready_views"]))
        self.assertNotIn("route_model:",template)
        with self.assertRaises(ValueError):
            adapt_dashboard(template.replace("custom:intelbras-mfr-people-card",
                "custom:intelbras-mfr-unreviewed-card",1),"LC0001")
        with self.assertRaises(ValueError):
            adapt_dashboard(template.replace("  path: permissoes","  path: new-admin-view"),"LC0001")
        self.assertNotIn("show_entity_picture: true",rendered)
        for bad in ("gfj5esbz","w1ulysrx","unknown"):
            with self.assertRaises(ValueError):
                adapt_dashboard(template,bad)
        with self.assertRaises(ValueError):
            adapt_dashboard(template.replace("  path: historico","  path: pagina-principal"),"LC0001")


if __name__ == "__main__":
    unittest.main()
