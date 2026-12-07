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
