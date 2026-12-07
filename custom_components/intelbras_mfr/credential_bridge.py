"""Permanent credential v1 request/evidence adapter.

Runtime must establish a trusted, non-retained subscription and admin
authorization. This module does not publish, subscribe or retransmit.
"""
from .operation_contract import build_request

_ACTIONS = {"enroll": "credential.enroll", "delete": "credential.delete", "group_delete": "group.delete"}


def reserved_request(persistence, operation_id, *, now_ms):
    """Build only from the verified committed reservation, not a UI payload."""
    data = persistence.committed
    if persistence.fault or not data or data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    op = next((r for r in data["operations"] if r["operation_id"] == operation_id), None)
    if (not op or op["state"] != "reserved" or op["action"] not in _ACTIONS
            or op["generation"] != data["registry"]["generation"]):
        raise ValueError("no current reserved operation")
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
    op = next((r for r in data["operations"] if r["operation_id"] == operation_id), None)
    if not op or op["action"] not in _ACTIONS or op["generation"] != data["registry"]["generation"]:
        raise ValueError("unknown current operation")
    if action == "credential.ack" and op["state"] != "confirmed":
        raise ValueError("durable confirmation required before acknowledgement")
    if action == "credential.result" and op["state"] not in ("reserved","uncertain","confirmed"):
        raise ValueError("no current operation evidence")
    if action not in ("credential.ack","credential.result"):
        raise ValueError("unsupported mailbox request")
    return build_request(model_id="LC0001", ieee_addr=data["ieee_addr"], operation=action,
                         parameters={"generation":op["generation"],"expected_operation_id":operation_id},
                         now_ms=now_ms)


async def commit_evidence(persistence, payload, *, trusted_live_message, now_ms):
    """Commit before building ACK. Duplicate delivery can only acknowledge the same proof."""
    if trusted_live_message is not True or type(payload) is not dict or set(payload) != {
        "version","operation_id","model_id","ieee_addr","generation","action","group_id","kind",
        "slot","application_confirmed","delivery"
    } or type(payload["version"]) is not int or payload["version"] != 1:
        raise ValueError("invalid credential evidence")
    data = persistence.committed
    if (persistence.fault or not data or data.get("model_id") != "LC0001"
            or payload["model_id"] != "LC0001" or payload["ieee_addr"] != data["ieee_addr"]
            or type(payload["generation"]) is not int or payload["generation"] != data["registry"]["generation"]
            or type(payload["group_id"]) is not int or type(payload["slot"]) is not int
            or payload["application_confirmed"] is not True or payload["delivery"] != "confirmed"):
        raise ValueError("credential evidence binding mismatch")
    op = next((r for r in data["operations"] if r["operation_id"] == payload["operation_id"]), None)
    if (not op or op["action"] not in _ACTIONS
            or any(op[k] != payload[k] for k in ("generation","action","group_id","kind"))):
        raise ValueError("unknown or mismatched operation")
    if op["state"] == "confirmed":
        if op["slot"] != payload["slot"]:
            raise ValueError("conflicting duplicate evidence")
    elif op["state"] in ("reserved","uncertain"):
        await persistence.mutate_group("confirm", {k:v for k,v in payload.items() if k != "version"})
    else:
        raise ValueError("closed operation")
    return mailbox_request(persistence, payload["operation_id"], now_ms=now_ms, action="credential.ack")
