"""Passive observations, independent of credential storage and command dispatch."""
from __future__ import annotations

from datetime import datetime

DIAGNOSTIC_CHANNELS = frozenset({'clock_observation', 'security_alert', 'tamper_alarm', 'bolt_obstruction'})


def _integer(data, key, minimum, maximum):
    value = data.get(key)
    return type(value) is int and minimum <= value <= maximum


def observation(channel, data, previous=None):
    """Called only for metadata already validated by the routed MQTT bridge.

    Keep a bounded structured snapshot, never apply an application result.
    Reject malformed or older snapshots, including exact MQTT redelivery.
    """
    if channel not in DIAGNOSTIC_CHANNELS or not isinstance(data, dict):
        return None
    try:
        at = datetime.fromisoformat(data['observed_at'].replace('Z', '+00:00'))
        if at.tzinfo is None:
            return None
        if previous and at < datetime.fromisoformat(previous['observed_at'].replace('Z', '+00:00')):
            return None
    except (KeyError, AttributeError, TypeError, ValueError):
        return None
    if channel == 'clock_observation':
        if not all(_integer(data, k, 0, 0xffffffff) for k in ('clock_local_epoch', 'expected_local_epoch')):
            return None
        drift = data['clock_local_epoch'] - data['expected_local_epoch']
        if (type(data.get('drift_seconds')) is not int or drift != data['drift_seconds']
                or data.get('within_15_seconds') is not (abs(drift) <= 15)
                or type(data.get('recent_sync_request')) is not bool
                or data.get('time_zone_source') not in ('last_clock_sync', 'z2m_host_default')
                or not isinstance(data.get('time_zone'), str)
                or not _integer(data, 'timezone_offset_seconds', -86400, 86400)):
            return None
        fields = ('drift_seconds', 'clock_local_epoch', 'expected_local_epoch', 'time_zone',
                  'time_zone_source', 'timezone_offset_seconds', 'within_15_seconds', 'recent_sync_request')
    elif channel == 'security_alert':
        if (data.get('event') != 'security_alert'
                or data.get('kind') != 'repeated_access_failures'
                or data.get('method') not in ('fingerprint', 'pin')
                or type(data.get('code')) is not int
                or data['code'] != (0 if data['method'] == 'fingerprint' else 1)
                or data.get('identity_known') is not False):
            return None
        fields = ('method', 'code', 'kind', 'identity_known')
    elif channel in ('tamper_alarm', 'bolt_obstruction'):
        if (data.get('event') != channel or type(data.get('code')) is not int
                or data['code'] != (7 if channel == 'tamper_alarm' else 4)):
            return None
        if previous and (at - datetime.fromisoformat(previous['observed_at'].replace('Z', '+00:00'))).total_seconds() < 5:
            return None
        fields = ('code',)
    result = {'observed_at': data['observed_at'], **{k: data[k] for k in fields}}
    return None if result == previous else result


def managed_clock_observation(payload, previous=None):
    """LC0001 reports UTC epoch; do not apply the CBC local-epoch offset."""
    from .time_zone import require_zone
    fields = {"ieee_addr", "model_id", "observed_at", "transaction_id",
              "time_zone", "event", "application_confirmed", "clock_utc_epoch",
              "expected_utc_epoch", "drift_seconds"}
    if (type(payload) is not dict or set(payload) not in (fields, fields | {"automatic"})
            or payload["model_id"] != "LC0001" or payload["event"] != "clock_observation"
            or payload["application_confirmed"] is not False
            or ("automatic" in payload and payload["automatic"] is not True)
            or not _integer(payload, "transaction_id", 0, 255)
            or not all(_integer(payload, k, 1577836800, 4102444800)
                       for k in ("clock_utc_epoch", "expected_utc_epoch"))):
        return None
    try:
        require_zone(payload["time_zone"])
        at = datetime.fromisoformat(payload["observed_at"].replace("Z", "+00:00"))
        if (at.tzinfo is None or abs(int(at.timestamp()) - payload["expected_utc_epoch"]) > 2
                or previous and at <= datetime.fromisoformat(previous["observed_at"])):
            return None
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError):
        return None
    drift = payload["clock_utc_epoch"] - payload["expected_utc_epoch"]
    if type(payload["drift_seconds"]) is not int or payload["drift_seconds"] != drift:
        return None
    return {"observed_at": at.isoformat(), "clock_utc_epoch": payload["clock_utc_epoch"],
            "expected_utc_epoch": payload["expected_utc_epoch"], "drift_seconds": drift,
            "within_15_seconds": abs(drift) <= 15, "time_zone": payload["time_zone"],
            "reference": "utc", "automatic": payload.get("automatic", False)}


def managed_clock_delivery(payload, previous=None):
    """Confirmed APS delivery, not a measured RTC or application ACK."""
    from .time_zone import require_zone
    fields = {"ieee_addr","model_id","observed_at","transaction_id","time_zone",
              "event","application_confirmed","automatic","outcome","detail","aps_ack_requested"}
    if (type(payload) is not dict or set(payload) != fields
            or payload["model_id"] != "LC0001" or payload["event"] != "delivery_callback"
            or payload["automatic"] is not True or payload["outcome"] != "confirmed"
            or payload["aps_ack_requested"] is not True or payload["application_confirmed"] is not False
            or not _integer(payload,"transaction_id",0,255)):
        return None
    try:
        require_zone(payload["time_zone"])
        at = datetime.fromisoformat(payload["observed_at"].replace("Z","+00:00"))
        if at.tzinfo is None or previous and at <= datetime.fromisoformat(previous["observed_at"]):
            return None
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,OSError):
        return None
    return {"observed_at":at.isoformat(),"delivery":"confirmed","application_confirmed":False}


def redacted_snapshot(ctx):
    """Allowlist only: never serialize a config entry, router or registry."""
    from .model_catalog import model_profile
    router = ctx.get("router")
    if router is None:
        return {"available":False}
    profile = model_profile(router.model_id)
    route = router.snapshot()
    runtime = ctx.get("managed_runtime")
    persistence = ctx.get("persistence")
    history = ctx.get("access_history")
    diagnostics = ctx.get("diagnostics", {})
    status = route.get("status")
    bridge = route.get("bridge_state")
    data = persistence.committed if persistence and not persistence.fault else None
    registry = data.get("registry", data) if isinstance(data, dict) else {}
    def count_rows(key):
        rows = registry.get(key)
        return len(rows) if isinstance(rows, (list, dict)) else None
    operations = data.get("operations") if isinstance(data, dict) else None
    return {
        "available":True,
        "model":profile["name"] if profile else "unknown",
        "routing":{"status":status if status in ("ready","awaiting_inventory","configured_ieee_not_found",
            "no_compatible_lock","multiple_compatible_locks","invalid_inventory","configured_model_mismatch") else "unknown",
            "bridge_state":bridge if bridge in ("online","offline","unknown") else "unknown",
            "broker_connected":route.get("broker_connected") is True},
        "options":{"allow_transmit":runtime._allow_transmit() is True if runtime else ctx.get("allow_transmit") is True,
                   "automatic_authorization_renewal":bool(runtime and runtime._auto_renew and runtime._auto_renew() is True)},
        "storage":{"registry_fault":bool(persistence and persistence.fault),
                   "history_ready":bool(history and history.ready and not history.fault)},
        "counters":{"registry_people":count_rows("groups" if runtime else "users"),
                    "registry_credentials":count_rows("credentials"),
                    "registry_operations":len(operations) if isinstance(operations,list) else None},
        "observations":{"clock_drift_received":"clock_observation" in diagnostics,
                        "automatic_clock_delivery_received":"clock_delivery" in diagnostics},
    }


async def async_get_config_entry_diagnostics(hass, entry):
    """HA Download diagnostics hook. No identifiers, MQTT topics or raw data."""
    from homeassistant.const import __version__ as ha_version
    from .const import DOMAIN
    import json
    from pathlib import Path
    def version():
        return json.loads(Path(__file__).with_name("manifest.json").read_text(encoding="utf-8"))["version"]
    ctx = hass.data.get(DOMAIN, {})
    if ctx.get("entry_id") != entry.entry_id:
        ctx = {}
    return {"versions":{"home_assistant":ha_version,"integration":await hass.async_add_executor_job(version)},
            "integration":redacted_snapshot(ctx)}
