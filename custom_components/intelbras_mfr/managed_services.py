"""Explicit, administrator-only service boundary for the managed HA runtime.

No raw MQTT payloads, arbitrary method names, evidence or PINs accepted.
"""
import re
import voluptuous as vol
from homeassistant.core import SupportsResponse
from homeassistant.exceptions import HomeAssistantError
from .const import DOMAIN

ID = vol.Match(r"^[a-f0-9]{32}$")
LABEL = vol.All(str, vol.Length(min=1, max=80))
OWNER = vol.In(["OWNER_APPROVED"])
PROFILE = vol.Schema({vol.Required(k): object for k in (
    "category", "reference", "start", "end", "days", "from", "to")})


def register_managed_services(hass, runtime):
    names = []

    def add(name, fields, handler):
        async def call(service_call):
            if hass.data.get(DOMAIN, {}).get("managed_runtime") is not runtime:
                raise HomeAssistantError("Runtime indisponível")
            try:
                await runtime._admin(service_call.context.user_id)
                return await handler(service_call.context.user_id, service_call.data)
            except Exception:
                # No caller payload or underlying secret-bearing exception in the response.
                raise HomeAssistantError("Operação não confirmada. Consulte o registro antes de repetir.") from None
        hass.services.async_register(DOMAIN, name, call, schema=vol.Schema(fields),
                                     supports_response=SupportsResponse.ONLY)
        names.append(name)

    async def metadata(uid, method, *args):
        result = await runtime.user_metadata(uid, method, *args)
        return {"user": result}

    async def reserve(uid, method, *args, **kwargs):
        oid = await runtime.reserve_and_send(uid, method, *args, owner_confirmed=True, **kwargs)
        return {"operation_id": oid, "state": "awaiting_application_evidence"}

    async def recover(uid, method, data):
        if method == "review":
            await runtime.review_operation(uid, data["operation_id"], confirmation=data["confirmation"])
        elif method == "reconcile":
            await runtime.reconcile_mailbox(uid, data["operation_id"])
        else:
            await runtime.replay_evidence(uid, data["operation_id"])
        return {"operation_id": data["operation_id"], "state": "reconciliation_requested"}

    async def recover_missing(uid, data):
        await runtime.recover_missing_mailbox(uid, data["operation_id"], confirmation=data["confirmation"])
        return {"operation_id": data["operation_id"], "state": "reconciliation_requested"}

    def cleanup():
        for name in names:
            hass.services.async_remove(DOMAIN, name)

    try:
        from .access_permissions import role
        from .presentation import dashboard_capabilities
        async def dashboard_access(call):
            ctx = runtime.native.data
            if hass.data.get(DOMAIN, {}).get("managed_runtime") is not runtime:
                return {"role": "denied"}
            caller_role = await role(hass, ctx, call.context)
            result = {"role": caller_role}
            if caller_role in ("admin", "operator"):
                result["capabilities"] = dashboard_capabilities("LC0001")
            return result
        hass.services.async_register(DOMAIN, "dashboard_access", dashboard_access,
            schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
        names.append("dashboard_access")
        add("registry_projection_snapshot", {vol.Optional("include_local"): bool}, lambda u,d: runtime.people_snapshot(u,d.get("include_local",False)))
        add("managed_person_create_form", {}, lambda u,d: runtime.person_create_form(u))
        add("managed_person_create", {vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("group_id"): vol.All(int,vol.Range(min=1,max=998)),
            vol.Required("label"): LABEL, vol.Required("account_id"): vol.Any("",ID),
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_UNUSED_GROUP"])},
            lambda u,d: runtime.create_person(u,d["generation"],d["group_id"],d["label"],d["account_id"],d["confirmation"]))
        enrollment_target = {vol.Required("profile_id"): ID, vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("group_id"): vol.All(int,vol.Range(min=1,max=998)), vol.Required("expected_name"): LABEL}
        add("managed_enrollment_form", enrollment_target,
            lambda u,d: runtime.enrollment_form(u,d["profile_id"],d["generation"],d["group_id"],d["expected_name"]))
        add("managed_enrollment_start", {**enrollment_target, vol.Required("kind"): vol.In(["bio","pin","rfid"]),
            vol.Required("label"): LABEL, vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_enroll",d["profile_id"],d["kind"],d["label"],
                expected_owner=(d["generation"],d["group_id"],d["expected_name"])))
        add("managed_person_rename", {vol.Required("profile_id"): ID,
            vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("expected_name"): LABEL, vol.Required("label"): LABEL},
            lambda u,d: runtime.rename_person(u,d["profile_id"],d["generation"],d["expected_name"],d["label"]))
        credential_target = {vol.Required("record_id"): ID, vol.Required("profile_id"): ID,
            vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("kind"): vol.In(["bio","pin","rfid"]),
            vol.Required("slot"): vol.All(int,vol.Range(min=1,max=65535)),
            vol.Required("expected_label"): LABEL}
        credential_args = lambda d: (d["profile_id"],d["generation"],d["kind"],d["slot"],d["expected_label"])
        add("managed_credential_label_set", {**credential_target, vol.Required("label"): LABEL},
            lambda u,d: runtime.rename_credential(u,d["record_id"],*credential_args(d),d["label"]))
        add("managed_credential_emergency_set", {**credential_target,
            vol.Required("expected_enabled"): bool, vol.Required("enabled"): bool},
            lambda u,d: runtime.set_credential_emergency(u,d["record_id"],*credential_args(d),
                d["expected_enabled"],d["enabled"]))
        add("managed_credential_remove", {**credential_target,vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_delete",d["record_id"],expected_credential=credential_args(d)))
        add("managed_person_remove", {**enrollment_target,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_EMPTY_GROUP"])},
            lambda u,d: reserve(u,"reserve_group_delete",d["profile_id"],owner_verified_empty=True,
                expected_owner=(d["generation"],d["group_id"],d["expected_name"])))
        add("access_history_snapshot", {vol.Optional("before_id"): vol.All(int,vol.Range(min=1,max=2**63-1))},
            lambda u,d: runtime.history_snapshot(u,d.get("before_id")))
        add("access_assignment_set", {vol.Required("row_id"): vol.All(int,vol.Range(min=1,max=2**63-1)),
            vol.Required("token"): vol.Match(r"^[a-f0-9]{64}$"),
            vol.Required("profile_id"): vol.Any("",ID), vol.Required("label"): vol.All(str,vol.Length(max=80))},
            lambda u,d: runtime.history_assignment(u,**d))
        add("access_assignment_edit", {vol.Required("assignment_id"): ID,
            vol.Required("action"): vol.In(["rename","rename_person","emergency"]),
            vol.Optional("expected_label"): str, vol.Optional("label"): vol.All(str,vol.Length(max=80)),
            vol.Optional("expected_enabled"): bool, vol.Optional("enabled"): bool},
            lambda u,d: runtime.history_assignment(u,**d))
        add("access_assignment_remove", {vol.Required("assignment_id"): ID},
            lambda u,d: runtime.history_assignment(u,**d))
        add("dashboard_history_clear", {vol.Required("kind"): vol.In(["access"])},
            lambda u,d: runtime.history_clear(u))
        from types import SimpleNamespace
        context = lambda uid: SimpleNamespace(user_id=uid)
        add("account_link_accounts", {}, lambda u,d: runtime.account_form.accounts(context(u)))
        target = {vol.Required("profile_id"): ID, vol.Required("generation"): vol.All(int,vol.Range(min=0))}
        add("account_link_read", target, lambda u,d: runtime.account_form.read(context(u), **d))
        add("account_link_save", {**target, vol.Required("binding"): vol.Match(r"^[a-f0-9]{64}$"),
            vol.Required("account_id"): vol.Any("", ID)}, lambda u,d: runtime.account_form.save(context(u), **d))
        add("managed_user_create", {vol.Required("group_id"): vol.All(int, vol.Range(min=1,max=998)),
            vol.Required("label"): LABEL},
            lambda u,d: metadata(u,"create_group",d["group_id"],d["label"]))
        add("managed_user_rename", {vol.Required("user_id"): ID, vol.Required("label"): LABEL},
            lambda u,d: metadata(u,"rename_group",d["user_id"],d["label"]))
        add("managed_credential_enroll", {vol.Required("user_id"): ID,
            vol.Required("kind"): vol.In(["bio","pin","rfid"]), vol.Required("label"): LABEL,
            vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_enroll",d["user_id"],d["kind"],d["label"]))
        add("managed_credential_delete", {vol.Required("record_id"): ID, vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_delete",d["record_id"]))
        add("managed_user_delete", {vol.Required("user_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_EMPTY_GROUP"])},
            lambda u,d: reserve(u,"reserve_group_delete",d["user_id"],owner_verified_empty=True))
        add("managed_temporal_dashboard_snapshot", {}, lambda u,d: runtime.temporal_dashboard_snapshot(u))
        add("managed_temporal_schedule_save", {
            vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("label"): LABEL,
            vol.Required("reference"): vol.All(int,vol.Range(min=1,max=255)),
            vol.Required("mode"): vol.In(["period","routine"]),
            vol.Required("time_zone"): vol.All(str,vol.Length(min=1,max=64)),
            vol.Required("start_local"): vol.Any(None,vol.Match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")),
            vol.Required("end_local"): vol.Match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$"),
            vol.Required("days"): vol.All(int,vol.Range(min=1,max=127)),
            vol.Required("first"): vol.All(int,vol.Range(min=0,max=1439)),
            vol.Required("last"): vol.All(int,vol.Range(min=0,max=1439)),
            vol.Required("record_id"): vol.Any(None,ID),
            vol.Required("expected_profile"): vol.Any(None,PROFILE),
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_SCHEDULE"])},
            lambda u,d: runtime.save_scheduled_temporal(u,**d))
        add("managed_temporal_generate", {vol.Required("generation"): vol.All(int,vol.Range(min=0)),
            vol.Required("kind"): vol.In(["temporary","dynamic"]), vol.Required("label"): LABEL,
            vol.Required("reference"): vol.Any(None,vol.All(int,vol.Range(min=1,max=255))),
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY"])},
            lambda u,d: runtime.create_generated_temporal(u,d["generation"],d["kind"],d["label"],d["reference"],d["confirmation"]))
        add("managed_temporal_create", {vol.Required("kind"): vol.In(["temporary","dynamic"]),
            vol.Required("label"): LABEL, vol.Required("profile"): PROFILE,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY"])},
            lambda u,d: reserve(u,"reserve_temporal_create",d["kind"],d["label"],d["profile"]))
        add("managed_temporal_edit", {vol.Required("record_id"): ID,
            vol.Required("profile"): PROFILE, vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_temporal_edit",d["record_id"],d["profile"],at=runtime._now()//1000))
        add("managed_temporal_delete", {vol.Required("record_id"): ID, vol.Required("confirmation"): OWNER},
            lambda u,d: reserve(u,"reserve_temporal_delete",d["record_id"]))
        add("managed_enrollment_status", {vol.Required("operation_id"): ID},
            lambda u,d: runtime.enrollment_status(u,d["operation_id"]))
        add("managed_enrollment_cancel", {vol.Required("operation_id"): ID,
            vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.cancel_enrollment(u,d["operation_id"]))
        add("managed_control_status", {}, lambda u,d: runtime.control_status(u))
        add("managed_control_form_read", {}, lambda u,d: runtime.control_form(u))
        binding = vol.Match(r"^[a-f0-9]{64}$")
        add("managed_volume_form_apply", {vol.Required("level"): vol.All(int,vol.Range(min=0,max=3)),
            vol.Required("binding"): binding}, lambda u,d: runtime.apply_control_form(u,"volume.set",
                {"level":d["level"]},d["binding"]))
        async def apply_auth_form(u,d):
            op = d["operation"]
            params = {k:v for k,v in (("confirm",d.get("confirmation")),
                ("expected_operation_id",d.get("expected_operation_id"))) if v is not None}
            return await runtime.apply_control_form(u,op,params,d["binding"])
        add("managed_authorization_form_apply", {vol.Required("operation"): vol.In([
            "authorization.inspect","authorization.register","authorization.adopt",
            "authorization.renew","authorization.recover","authorization.resume"]),
            vol.Required("binding"): binding,vol.Optional("confirmation"): vol.In([
            "OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION","OWNER_VERIFIED_LEGACY_AUTHORIZATION",
            "OWNER_VERIFIED_CONTROL_IDLE"]),vol.Optional("expected_operation_id"):ID},apply_auth_form)
        add("managed_authorization_inspect", {}, lambda u,d: runtime.control_request(u,"authorization.inspect",{}))
        add("managed_authorization_register", {vol.Required("confirmation"):
            vol.In(["OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"])},
            lambda u,d: runtime.control_request(u,"authorization.register",{"confirm":d["confirmation"]}))
        add("managed_authorization_adopt", {vol.Required("confirmation"):
            vol.In(["OWNER_VERIFIED_LEGACY_AUTHORIZATION"])},
            lambda u,d: runtime.control_request(u,"authorization.adopt",{"confirm":d["confirmation"]}))
        add("managed_authorization_renew", {vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.control_request(u,"authorization.renew",{}))
        add("managed_authorization_recover", {vol.Required("expected_operation_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"])},
            lambda u,d: runtime.control_request(u,"authorization.recover",{
                "confirm":d["confirmation"],"expected_operation_id":d["expected_operation_id"]}))
        add("managed_authorization_resume", {vol.Required("expected_operation_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_CONTROL_IDLE"])},
            lambda u,d: runtime.control_request(u,"authorization.resume",{
                "confirm":d["confirmation"],"expected_operation_id":d["expected_operation_id"]}))
        add("managed_remote_lock", {vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.control_request(u,"remote.lock",{}))
        add("managed_remote_unlock", {vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.control_request(u,"remote.unlock",{}))
        add("managed_volume_set", {vol.Required("level"): vol.All(int,vol.Range(min=0,max=3)),
            vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.control_request(u,"volume.set",{"level":d["level"]}))
        add("managed_clock_sync", {vol.Required("time_zone"): str, vol.Required("confirmation"): OWNER},
            lambda u,d: runtime.control_request(u,"clock.sync",{"time_zone":d["time_zone"]}))
        add("managed_recovery_dashboard_snapshot", {}, lambda u,d: runtime.recovery_dashboard_snapshot(u))
        add("managed_inactive_status", {}, lambda u,d: runtime.inactive_status(u))
        add("managed_inactive_review", {vol.Required("record_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_INACTIVE_CREDENTIAL"])},
            lambda u,d: runtime.prepare_inactive(u,d["record_id"],confirmation=d["confirmation"]))
        add("managed_inactive_reconcile", {vol.Required("review_id"): ID},
            lambda u,d: runtime.recover_inactive(u,d["review_id"]))
        add("managed_reset_status", {}, lambda u,d: runtime.reset_status(u))
        add("managed_reset_prepare", {vol.Required("ieee_addr"): str,
            vol.Required("expected_generation"): int,
            vol.Required("confirmation"): vol.In(["OWNER_APPROVED_PREPARE_FACTORY_RESET"])},
            lambda u,d: runtime.prepare_reset(u, **d))
        add("managed_reset_verify", {vol.Required("ieee_addr"): str,
            vol.Required("expected_generation"): int, vol.Required("preparation_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_FACTORY_RESET"])},
            lambda u,d: runtime.verify_reset(u, **d))
        add("managed_reset_reconcile", {vol.Required("reset_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_FACTORY_RESET"])},
            lambda u,d: runtime.recover_reset(u,d["reset_id"],replay_only=False))
        add("managed_reset_result", {vol.Required("reset_id"): ID},
            lambda u,d: runtime.recover_reset(u,d["reset_id"],replay_only=True))
        add("managed_operation_replay", {vol.Required("operation_id"): ID},
            lambda u,d: recover(u,"replay",d))
        add("managed_operation_reconcile", {vol.Required("operation_id"): ID},
            lambda u,d: recover(u,"reconcile",d))
        add("managed_operation_missing_mailbox", {vol.Required("operation_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_NO_MAILBOX_EFFECT"])},
            lambda u,d: recover_missing(u,d))
        add("managed_operation_review", {vol.Required("operation_id"): ID,
            vol.Required("confirmation"): vol.In(["OWNER_VERIFIED_NO_EFFECT","OWNER_VERIFIED_INACTIVE_CREDENTIAL"])},
            lambda u,d: recover(u,"review",d))
    except BaseException:
        cleanup()
        raise
    return cleanup
