"""Durable reset reconciliation request/evidence adapter; no RF or startup writes."""
from .operation_contract import build_request


def _latest(data):
    return next((o for o in reversed(data["operations"]) if o["action"] == "factory_reset"), None)


def require_reconciled(data, now_ms):
    if data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    if data.get("reset_preparation") is not None:
        raise ValueError("Physical factory reset preparation active")
    reset = _latest(data)
    if data["registry"]["generation"] != 0 and (not reset or
            reset["new_generation"] != data["registry"]["generation"] or
            "reconciled_at" not in reset or now_ms < reset["reconciled_at"] + 15000):
        raise ValueError("factory reset reconciliation required")


def reset_request(persistence, *, now_ms, action):
    data = persistence.committed
    if persistence.fault or not data or data.get("model_id") != "LC0001":
        raise ValueError("registry unavailable")
    reset = _latest(data)
    if (not reset or reset["new_generation"] != data["registry"]["generation"]
            or action not in ("registry.reset_reconcile", "registry.reset_result")):
        raise ValueError("no current reviewed factory reset")
    params = {"reset_id":reset["operation_id"],"old_generation":reset["generation"],
              "new_generation":reset["new_generation"]}
    if action == "registry.reset_reconcile":
        params["confirm"] = "OWNER_VERIFIED_FACTORY_RESET"
    return build_request(model_id="LC0001",ieee_addr=data["ieee_addr"],operation=action,
                         parameters=params,now_ms=now_ms)


async def commit_reset_evidence(persistence, payload, *, trusted_live_message, now_ms):
    data = persistence.committed
    if (trusted_live_message is not True or persistence.fault or not data or data.get("model_id") != "LC0001"
            or type(payload) is not dict or set(payload) != {"version","model_id","ieee_addr","reset_id",
                "old_generation","new_generation","state","applied_at"}
            or type(payload["version"]) is not int or payload["version"] != 1
            or payload["model_id"] != "LC0001" or payload["ieee_addr"] != data["ieee_addr"]
            or payload["state"] != "reconciled" or type(payload["applied_at"]) is not int
            or not 1577836800000 <= payload["applied_at"] <= now_ms
            or type(payload["old_generation"]) is not int or type(payload["new_generation"]) is not int):
        raise ValueError("invalid reset reconciliation evidence")
    reset = _latest(data)
    if (not reset or reset["operation_id"] != payload["reset_id"] or reset["generation"] != payload["old_generation"]
            or reset["new_generation"] != payload["new_generation"] or payload["applied_at"] < reset["reviewed_at"] * 1000):
        raise ValueError("reset reconciliation identity mismatch")
    return await persistence.mutate_group("confirm_reset_reconciliation", reset_id=payload["reset_id"],
        generation=payload["new_generation"], applied_at=payload["applied_at"])
