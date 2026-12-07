"""Pure v1 MQTT contract helpers. Not connected to runtime HA services yet."""
from __future__ import annotations

import json
import re
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_ID = re.compile(r"[a-f0-9]{32}")
_IEEE = re.compile(r"0x[0-9a-f]{16}")
from .model_catalog import model_capabilities, supports_operation_v1, valid_volume
from .temporal_profile import validate_profile
_MAX_TTL_MS = 15000


def build_request(*, model_id, ieee_addr, operation, parameters, now_ms, ttl_ms=10000, operation_id=None):
    """Build a non-secret semantic request; authorization is a separate step."""
    if (not isinstance(model_id, str) or not supports_operation_v1(model_id, operation)
            or not isinstance(ieee_addr, str) or not _IEEE.fullmatch(ieee_addr)
            or type(now_ms) is not int or now_ms <= 0 or type(ttl_ms) is not int
            or not 1 <= ttl_ms <= _MAX_TTL_MS or type(parameters) is not dict):
        raise ValueError("invalid v1 target or deadline")
    operation_id = uuid4().hex if operation_id is None else operation_id
    if not isinstance(operation_id, str) or not _ID.fullmatch(operation_id):
        raise ValueError("invalid v1 operation ID")
    if operation == "volume.set":
        if set(parameters) != {"level"} or type(parameters["level"]) is not int or not valid_volume(model_id, parameters["level"]):
            raise ValueError("invalid v1 volume")
    elif operation == "clock.sync":
        zone = parameters.get("time_zone")
        if set(parameters) != {"time_zone"} or not isinstance(zone, str) or not re.fullmatch(r"[A-Za-z0-9_+./-]{1,64}", zone):
            raise ValueError("invalid v1 time zone")
        try:
            ZoneInfo(zone)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("unknown v1 time zone") from None
    elif operation in ("registry.reset_reconcile", "registry.reset_result"):
        expected = {"old_generation", "new_generation", "reset_id"}
        if operation == "registry.reset_reconcile":
            expected.add("confirm")
        old, new, reset_id = (parameters.get(k) for k in ("old_generation", "new_generation", "reset_id"))
        if (set(parameters) != expected or type(old) is not int or type(new) is not int
                or not 0 <= old < 9007199254740991 or new != old + 1
                or not isinstance(reset_id, str) or not _ID.fullmatch(reset_id)
                or (operation == "registry.reset_reconcile" and parameters["confirm"] != "OWNER_VERIFIED_FACTORY_RESET")):
            raise ValueError("invalid reset reconciliation")
    elif operation.startswith("temporal.") or operation in ("credential.inactive", "credential.reveal"):
        generation, kind, profile = (parameters.get(k) for k in ("generation", "kind", "profile"))
        validate_profile(kind, profile)
        if type(generation) is not int or not 0 <= generation <= 9007199254740991:
            raise ValueError("invalid generation")
        slot = parameters.get("slot")
        valid_slot = slot is None if kind == "dynamic" else type(slot) is int and 1 <= slot <= 998
        if operation == "temporal.create" and set(parameters) == {"confirm","generation","kind","profile"} and parameters["confirm"] == "OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY":
            pass
        elif operation == "temporal.edit" and set(parameters) == {"generation","kind","profile","slot"} and kind == "temporary" and profile["category"] == 32 and valid_slot:
            pass
        elif operation == "temporal.delete" and set(parameters) == {"confirm","generation","kind","profile","slot"} and kind == "temporary" and valid_slot and parameters["confirm"] == "OWNER_APPROVED_CREDENTIAL_DELETE":
            pass
        elif (operation == "credential.inactive"
              and set(parameters) == {"confirm","generation","kind","profile","slot","creation_id","review_id"}
              and valid_slot and parameters["confirm"] == "OWNER_VERIFIED_INACTIVE_CREDENTIAL"
              and all(isinstance(parameters[k], str) and _ID.fullmatch(parameters[k])
                      for k in ("creation_id", "review_id"))):
            pass
        elif (operation == "credential.reveal" and set(parameters) == {"confirm","creation_id","generation","kind","profile","public_key","slot"}
              and valid_slot and parameters["confirm"] == "OWNER_APPROVED_PIN_REVEAL"
              and isinstance(parameters["creation_id"], str) and _ID.fullmatch(parameters["creation_id"])
              and isinstance(parameters["public_key"], str) and re.fullmatch(r"[A-Za-z0-9+/]{392}", parameters["public_key"])):
            pass
        else:
            raise ValueError("invalid temporal operation")
    elif operation.startswith("credential.") or operation == "group.delete":
        generation, group, kind = (parameters.get(k) for k in ("generation", "group_id", "kind"))
        valid_gen = type(generation) is int and 0 <= generation <= 9007199254740991
        valid_group = type(group) is int and 1 <= group <= 998
        valid_kind = kind in ("bio", "pin", "rfid")
        expected = parameters.get("expected_operation_id")
        valid_id = isinstance(expected, str) and _ID.fullmatch(expected)
        slot = parameters.get("slot")
        if not valid_gen:
            raise ValueError("invalid generation")
        if operation == "credential.enroll" and set(parameters) == {"generation", "group_id", "kind"} and valid_group and valid_kind:
            pass
        elif (operation == "credential.delete" and set(parameters) == {"confirm", "generation", "group_id", "kind", "slot"}
              and valid_group and valid_kind and type(slot) is int and 1 <= slot <= 998
              and parameters["confirm"] == "OWNER_APPROVED_CREDENTIAL_DELETE"):
            pass
        elif (operation == "group.delete" and set(parameters) == {"confirm", "generation", "group_id"} and valid_group
              and parameters["confirm"] == "OWNER_VERIFIED_EMPTY_GROUP"):
            pass
        elif operation in ("credential.result", "credential.ack", "credential.cancel") and set(parameters) == {"expected_operation_id", "generation"} and valid_id:
            pass
        elif (operation == "credential.review_expired" and set(parameters) == {"confirm", "expected_operation_id", "generation"}
              and valid_id and parameters["confirm"] == "OWNER_VERIFIED_INACTIVE_CREDENTIAL"):
            pass
        elif (operation == "credential.review" and set(parameters) == {"confirm", "expected_operation_id", "generation"}
              and valid_id and parameters["confirm"] == "OWNER_VERIFIED_NO_EFFECT"):
            pass
        elif (operation == "credential.review"
              and set(parameters) == {"confirm", "expected_operation_id", "generation", "previous_operation_id"}
              and valid_id and parameters["confirm"] == "OWNER_VERIFIED_NO_MAILBOX_EFFECT"
              and (parameters["previous_operation_id"] is None
                   or (isinstance(parameters["previous_operation_id"], str)
                       and _ID.fullmatch(parameters["previous_operation_id"])
                       and parameters["previous_operation_id"] != expected))):
            pass
        else:
            raise ValueError("invalid managed credential operation")
    elif model_capabilities(model_id)["remote_authorization"] == "registered_code":
        if operation in ("authorization.inspect", "authorization.renew", "remote.lock", "remote.unlock") and not parameters:
            pass
        elif (operation == "authorization.renew" and set(parameters) == {"expected_operation_id"}
              and isinstance(parameters["expected_operation_id"], str) and _ID.fullmatch(parameters["expected_operation_id"])):
            pass
        elif operation == "authorization.register" and parameters == {"confirm": "OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"}:
            pass
        elif operation == "authorization.adopt" and parameters == {"confirm": "OWNER_VERIFIED_LEGACY_AUTHORIZATION"}:
            pass
        elif (operation == "authorization.resume" and set(parameters) == {"confirm", "expected_operation_id"}
              and parameters["confirm"] == "OWNER_VERIFIED_CONTROL_IDLE"
              and isinstance(parameters["expected_operation_id"], str) and _ID.fullmatch(parameters["expected_operation_id"])):
            pass
        elif (operation == "authorization.recover" and set(parameters) == {"confirm", "expected_operation_id"}
              and parameters["confirm"] == "OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION"
              and isinstance(parameters["expected_operation_id"], str) and _ID.fullmatch(parameters["expected_operation_id"])):
            pass
        else:
            raise ValueError("invalid managed authorization operation")
    else:
        raise ValueError("unsupported v1 operation")
    return {"version": 1, "operation_id": operation_id, "operation": operation,
            "target": {"ieee_addr": ieee_addr, "model_id": model_id},
            "expires_at": now_ms + ttl_ms, "parameters": dict(parameters)}


def mqtt_payload(request):
    """Existing device /set topic; no new subscription or write on import."""
    return {"mfr_operation_v1": json.dumps(request, separators=(",", ":"))}


def matches_result(result, request):
    """Only match identity and the explicitly non-confirming v1 evidence."""
    if type(result) is not dict or set(result) != {
        "version", "operation_id", "operation", "target", "observed_at",
        "stage", "submission", "delivery", "application_confirmed",
        "physical_confirmed", "reason"
    }:
        return False
    return (type(result["version"]) is int and result["version"] == 1
            and all(result[k] == request[k] for k in ("operation_id", "operation", "target"))
            and result["stage"] in ("submission", "delivery")
            and result["submission"] in ("accepted", "unknown", "not_sent")
            and (result["submission"] != "not_sent" or (result["operation"] in ("authorization.inspect", "authorization.adopt", "authorization.resume", "credential.result", "credential.ack", "credential.review", "credential.review_expired", "credential.inactive", "credential.reveal", "registry.reset_reconcile", "registry.reset_result") and result["stage"] == "submission" and result["delivery"] is None))
            and result["delivery"] in (None, "confirmed", "expired", "failed")
            and (result["stage"] != "delivery" or result["delivery"] is not None)
            and result["application_confirmed"] is False and result["physical_confirmed"] is False)
