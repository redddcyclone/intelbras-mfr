"""Permanent credential v1 request/evidence adapter.

Runtime must establish a trusted, non-retained subscription and admin
authorization. This module does not publish, subscribe or retransmit.
"""
from .operation_contract import build_request
from .reset_bridge import require_reconciled

_ACTIONS = {"enroll": "credential.enroll", "delete": "credential.delete", "group_delete": "group.delete",
            "temporal_create": "temporal.create", "temporal_edit": "temporal.edit", "temporal_delete": "temporal.delete"}


def reserved_request(persistence, operation_id, *, now_ms):
    """Build only from the verified committed reservation, not a UI payload."""
    data = persistence.committed
    if persistence.fault or not data or data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    require_reconciled(data, now_ms)
    op = next((r for r in data["operations"] if r["operation_id"] == operation_id), None)
    if (not op or op["state"] != "reserved" or op["action"] not in _ACTIONS
            or op["generation"] != data["registry"]["generation"]):
        raise ValueError("no current reserved operation")
    if op["action"].startswith("temporal_"):
        params = {"generation":op["generation"], "kind":op["kind"], "profile":op["profile"]}
        if op["action"] == "temporal_create":
            params["confirm"] = "OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY"
        else:
            params["slot"] = op["slot"]
            if op["action"] == "temporal_delete":
                params["confirm"] = "OWNER_APPROVED_CREDENTIAL_DELETE"
    else:
        params = {"generation":op["generation"], "group_id":op["group_id"]}
        if op["action"] != "group_delete":
            params["kind"] = op["kind"]
        if op["action"] == "delete":
            params.update(slot=op["slot"], confirm="OWNER_APPROVED_CREDENTIAL_DELETE")
        elif op["action"] == "group_delete":
            params["confirm"] = "OWNER_VERIFIED_EMPTY_GROUP"
    return build_request(model_id="LC0001", ieee_addr=data["ieee_addr"], operation=_ACTIONS[op["action"]],
                         parameters=params, now_ms=now_ms, operation_id=operation_id)


def mailbox_request(persistence, operation_id, *, now_ms, action):
    data = persistence.committed
    if persistence.fault or not data or data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    require_reconciled(data, now_ms)
    op = next((r for r in data["operations"] if r["operation_id"] == operation_id), None)
    if not op or op["action"] not in _ACTIONS or op["generation"] != data["registry"]["generation"]:
        raise ValueError("unknown current operation")
    if action == "credential.ack" and op["state"] != "confirmed":
        raise ValueError("durable confirmation required before acknowledgement")
    if action == "credential.result" and op["state"] not in ("reserved","uncertain","confirmed"):
        raise ValueError("no current operation evidence")
    if action == "credential.cancel" and (op["action"] != "enroll" or op["state"] not in ("reserved","uncertain")):
        raise ValueError("current enrollment required")
    if action == "credential.review" and op["state"] != "reviewed_no_effect":
        raise ValueError("durable owner review required")
    if action == "credential.review_expired" and (not op["action"].startswith("temporal_") or op["state"] != "reviewed_inactive"):
        raise ValueError("durable inactivity review required")
    if action not in ("credential.ack","credential.result","credential.cancel","credential.review","credential.review_expired"):
        raise ValueError("unsupported mailbox request")
    params = {"generation":op["generation"],"expected_operation_id":operation_id}
    if action == "credential.review":
        params["confirm"] = "OWNER_VERIFIED_NO_EFFECT"
    elif action == "credential.review_expired":
        params["confirm"] = "OWNER_VERIFIED_INACTIVE_CREDENTIAL"
    return build_request(model_id="LC0001", ieee_addr=data["ieee_addr"], operation=action,
                         parameters=params, now_ms=now_ms)


async def commit_evidence(persistence, payload, *, trusted_live_message, now_ms):
    """Commit before building ACK. Duplicate delivery can only acknowledge the same proof."""
    if trusted_live_message is not True or type(payload) is not dict:
        raise ValueError("invalid credential evidence")
    temporal = payload.get("action") in ("temporal_create","temporal_edit","temporal_delete")
    if set(payload) != {
        "version","operation_id","model_id","ieee_addr","generation","action",
        "kind","slot","application_confirmed","delivery", "profile" if temporal else "group_id"
    } or type(payload["version"]) is not int or payload["version"] != 1:
        raise ValueError("invalid credential evidence")
    data = persistence.committed
    if (persistence.fault or not data or data.get("model_id") != "LC0001"
            or payload["model_id"] != "LC0001" or payload["ieee_addr"] != data["ieee_addr"]
            or type(payload["generation"]) is not int or payload["generation"] != data["registry"]["generation"]
            or (not temporal and type(payload["group_id"]) is not int)
            or (payload["slot"] is not None if temporal and payload["kind"] == "dynamic" else type(payload["slot"]) is not int)
            or payload["application_confirmed"] is not True or payload["delivery"] != "confirmed"):
        raise ValueError("credential evidence binding mismatch")
    op = next((r for r in data["operations"] if r["operation_id"] == payload["operation_id"]), None)
    if (not op or op["action"] not in _ACTIONS
            or any(op[k] != payload[k] for k in ("generation","action","kind","profile" if temporal else "group_id"))):
        raise ValueError("unknown or mismatched operation")
    if temporal:
        from .temporal_profile import validate_profile
        validate_profile(payload["kind"], payload["profile"])
    if op["state"] == "confirmed":
        if op["slot"] != payload["slot"]:
            raise ValueError("conflicting duplicate evidence")
    elif op["state"] in ("reserved","uncertain"):
        await persistence.mutate_group("confirm", {k:v for k,v in payload.items() if k != "version"})
    else:
        raise ValueError("closed operation")
    return mailbox_request(persistence, payload["operation_id"], now_ms=now_ms, action="credential.ack")


def missing_mailbox_request(persistence, operation_id, *, now_ms):
    """Explicit owner-reviewed no-effect recovery with a precise predecessor.

    Missing storage is never a generic success. Only the first operation in
    a generation may expect an empty mailbox, otherwise require the exact
    previous durably reconciled credential operation.
    """
    data = persistence.committed
    if persistence.fault or not data or data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    require_reconciled(data, now_ms)
    generation = data["registry"]["generation"]
    ops = [op for op in data["operations"] if op["generation"] == generation
           and op["action"] in _ACTIONS]
    if (not ops or ops[-1]["operation_id"] != operation_id
            or ops[-1]["state"] != "reviewed_no_effect"
            or ops[-1].get("mailbox_reconciled") is True):
        raise ValueError("current durable no-effect review required")
    prior = ops[-2] if len(ops) > 1 else None
    if prior is not None and (prior.get("mailbox_reconciled") is not True
            or prior["state"] not in ("confirmed", "reviewed_no_effect", "reviewed_inactive")):
        raise ValueError("previous mailbox continuity not verified")
    return build_request(model_id="LC0001", ieee_addr=data["ieee_addr"], operation="credential.review",
        parameters={"generation": generation, "expected_operation_id": operation_id,
                    "previous_operation_id": prior["operation_id"] if prior else None,
                    "confirm": "OWNER_VERIFIED_NO_MAILBOX_EFFECT"}, now_ms=now_ms)
