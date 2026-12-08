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

    def test_managed_administrator_pin_has_no_registry_identity(self):
        from datetime import datetime, timezone
        from intelbras_mfr.access_classifier import managed_access_projection
        now = datetime.fromtimestamp(NOW, timezone.utc)
        payload = dict(ieee_addr=IEEE, observed_at=now.isoformat(), event="access", method="administrator_pin")
        _, event = managed_access_projection(payload, IEEE, now=now)
        self.assertEqual(event["display_snapshot"], "Senha de administrador")
        self.assertEqual(event["credential_match_status"], "not_applicable")
        self.assertFalse(event["emergency_credential"])
        with self.assertRaises(ValueError):
            managed_access_projection(payload | {"access_ref_be32": 0}, IEEE, now=now)

class AdmissionTests(unittest.TestCase):
    def test_build_admission(self):
        from intelbras_mfr import model_catalog as catalog
        from unittest.mock import patch
        self.assertEqual(catalog.admitted_models(), {"4UYLTLTE":"MFR 3000 V"})
        for enabled in (False,True):
            with patch.object(catalog,"EXPERIMENTAL_LC0001_BUILD",enabled):
                self.assertTrue(catalog.entry_model_allowed({}))
                self.assertTrue(catalog.entry_model_allowed({"model_id":"4UYLTLTE"}))
                self.assertEqual(catalog.entry_model_allowed({"model_id":"LC0001"}),enabled)
                self.assertEqual("LC0001" in catalog.discovery_models(),enabled)
                for model in ("gfj5esbz","w1ulysrx","unknown"):
                    self.assertFalse(catalog.entry_model_allowed({"model_id":model}))

    def test_discovery_and_runtime_routes_remain_separate(self):
        from intelbras_mfr.router import MFRDeviceRouter
        from intelbras_mfr import model_catalog as catalog
        from unittest.mock import patch
        row={"model_id":"LC0001","ieee_address":IEEE,"friendly_name":"lock"}
        cbc=row | {"model_id":"4UYLTLTE"}
        self.assertFalse(MFRDeviceRouter().update([row]))
        self.assertTrue(MFRDeviceRouter().update([cbc]))
        with patch.object(catalog,"EXPERIMENTAL_LC0001_BUILD",False):
            self.assertFalse(MFRDeviceRouter(discovery=True).update([row]))
        with patch.object(catalog,"EXPERIMENTAL_LC0001_BUILD",True):
            route=MFRDeviceRouter(discovery=True)
            self.assertTrue(route.update([row]))
            self.assertEqual((route.model_id,route.ieee),("LC0001",IEEE))
            bound=MFRDeviceRouter(preferred_ieee=IEEE,configured_model_id="LC0001",discovery=True)
            self.assertTrue(bound.update([row]))
            self.assertFalse(bound.update([cbc]))
            self.assertEqual(bound.status,"configured_model_mismatch")
            for other in ("4UYLTLTE","gfj5esbz","LC0001"):
                self.assertFalse(MFRDeviceRouter(discovery=True).update([row,{"model_id":other,
                    "ieee_address":"0x0011223344556678","friendly_name":"other"}]))
            self.assertTrue(MFRDeviceRouter(discovery=True).update([cbc]))
            self.assertFalse(MFRDeviceRouter(discovery=True).update([row | {"model_id":"gfj5esbz"}]))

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

