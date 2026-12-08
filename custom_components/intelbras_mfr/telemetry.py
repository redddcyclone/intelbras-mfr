"""Validated, passive telemetry from the discovered Zigbee2MQTT lock.

The registry does not poll the physical lock. Values originate only from
published device-state MQTT snapshots. Invalid/absent fields are not evidence.
"""
from __future__ import annotations

import math
from typing import Any


def sanitize_telemetry(payload: dict[str, Any], *, model_id=None) -> dict[str, int | float | str]:
    """Take only reported, type-checked values. No optimistic defaults."""
    if not isinstance(payload, dict):
        return {}
    valid: dict[str, int | float | str] = {}
    numeric = {
        "battery": (0, 100),
        "linkquality": (0, 255),
        "mfr_last_message_rssi": (-128, 0),
        "mfr_volume_reported": (0, 5),
    }
    for key, (minimum, maximum) in numeric.items():
        value = payload.get(key)
        if (isinstance(value, (int, float)) and not isinstance(value, bool)
                and math.isfinite(value) and minimum <= value <= maximum):
            if key == "mfr_volume_reported" and not float(value).is_integer():
                continue
            valid[key] = int(value) if float(value).is_integer() else float(value)
    if model_id is not None and "mfr_volume_reported" in valid:
        from .model_catalog import valid_volume
        if not valid_volume(model_id, valid["mfr_volume_reported"]):
            valid.pop("mfr_volume_reported")
    return valid


# Managed LC0001 uses the same entity-facing state contract, but never feeds
# experimental candidates into the CBC history or security classifiers.
class ManagedTelemetry:
    def __init__(self, router, now_ms):
        self.router = router
        self.now_ms = now_ms
        self.live_since = now_ms()
        self.position_at = None
        self.volume_at = None
        self.seen_access = {}
        self.seen_failures = {}
        self.data = {"router": router, "listeners": set(), "access_event_listeners": set(),
                     "diagnostics": {}, "diagnostic_listeners": set(),
                     "telemetry": {}, "lock_state": None, "lock_state_source": None,
                     "lock_state_reported_at": None}

    def notify(self):
        import logging
        for listener in tuple(self.data["listeners"]):
            try:
                listener()
            except Exception:
                logging.getLogger(__name__).warning("MFR: native listener failed")

    def notify_diagnostics(self):
        import logging
        for listener in tuple(self.data["diagnostic_listeners"]):
            try:
                listener()
            except Exception:
                logging.getLogger(__name__).warning("MFR: diagnostic listener failed")

    def route_changed(self, *, inventory=False):
        self.data["diagnostics"].clear()
        self.notify_diagnostics()
        self.live_since = self.now_ms()
        self.position_at = None
        self.volume_at = None
        # Keep the deduplication window across MQTT reconnects.
        if inventory:
            self.data["telemetry"].clear()
            self.data.update(lock_state=None, lock_state_source=None, lock_state_reported_at=None)
        elif self.data["lock_state_source"] == "mqtt_report":
            self.data["lock_state_source"] = "stale"
        self.notify()

    def available(self):
        return self.router.available and self.router.broker_connected is True

    def snapshot(self, payload):
        if not self.router.ready or self.router.broker_connected is not True:
            return
        if not isinstance(payload, dict):
            return
        values = sanitize_telemetry(payload, model_id="LC0001")
        if self.volume_at is not None:
            values.pop("mfr_volume_reported", None)
        self.data["telemetry"].update(values)
        # Z2M may replay cached state even with retain=False. It can only
        # populate an empty position, never overwrite radio evidence.
        position = payload.get("mfr_lock_state")
        if self.data["lock_state"] is None and position in ("locked", "unlocked"):
            self.data.update(lock_state=position, lock_state_source="mqtt_cached",
                             lock_state_reported_at=None)
        self.notify()

    def _timestamp(self, payload):
        from datetime import datetime
        if not self.available() or payload.get("ieee_addr") != self.router.ieee:
            return None
        try:
            at = datetime.fromisoformat(payload["observed_at"].replace("Z", "+00:00"))
            stamp = int(at.timestamp()*1000) if at.tzinfo else None
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError):
            return None
        now = self.now_ms()
        if stamp is None or not max(self.live_since, now-30000) <= stamp <= now+2000:
            return None
        return stamp, at.isoformat()

    def publish_access(self, method):
        import logging
        for listener in tuple(self.data["access_event_listeners"]):
            try:
                listener(method)
            except Exception:
                logging.getLogger(__name__).warning("MFR: native access listener failed")

    def event(self, payload, *, emit_access=True):
        result = self._timestamp(payload)
        if result is None:
            return
        stamp, at = result
        fields = {"ieee_addr", "observed_at", "event"}
        if payload.get("event") == "lock_state":
            if set(payload) != fields | {"lock_state"} or payload["lock_state"] not in ("locked", "unlocked"):
                return
            if self.position_at is not None and stamp <= self.position_at:
                return
            self.position_at = stamp
            self.data.update(lock_state=payload["lock_state"], lock_state_source="mqtt_report",
                             lock_state_reported_at=at)
            self.notify()
        elif payload.get("event") == "access":
            method = payload.get("method")
            if method in ("inside", "administrator_pin"):
                if set(payload) != fields | {"method"}:
                    return
                ref = None
            elif method == "remote":
                import re
                ref = payload.get("remote_operation_id")
                if (set(payload) != fields | {"method", "remote_operation_id"}
                        or not isinstance(ref, str) or not re.fullmatch(r"[a-f0-9]{32}", ref)):
                    return
            elif method in ("fingerprint", "pin", "rfid", "temporary_pin", "dynamic_pin"):
                ref = payload.get("access_ref_be32")
                if (set(payload) != fields | {"method", "access_ref_be32"}
                        or type(ref) is not int or not 0 <= ref <= 0xffffffff
                        or method in ("temporary_pin", "dynamic_pin") and ref != 1):
                    return
            else:
                # Unverified methods are not accepted.
                return
            now = self.now_ms()
            self.seen_access = {k:v for k,v in self.seen_access.items() if now-v <= 32000}
            key = (method, ref) if method == "remote" else (stamp, method, ref)
            if key in self.seen_access or len(self.seen_access) >= 256:
                return
            self.seen_access[key] = now
            if emit_access:
                self.publish_access(method)
            return method

    def clock(self, payload):
        from .diagnostics import managed_clock_observation, managed_clock_delivery
        if self._timestamp(payload) is None:
            return
        if payload.get("event") == "delivery_callback":
            record = managed_clock_delivery(payload, self.data["diagnostics"].get("clock_delivery"))
            if record is not None:
                self.data["diagnostics"]["clock_delivery"] = record
                self.notify_diagnostics()
            return
        record = managed_clock_observation(payload, self.data["diagnostics"].get("clock_observation"))
        if record is not None:
            self.data["diagnostics"]["clock_observation"] = record
            self.notify_diagnostics()

    def failure(self, payload):
        """Individual wrong-credential observations, never a repeated-failure count."""
        result = self._timestamp(payload)
        fields = {"ieee_addr", "model_id", "observed_at", "event", "code"}
        if result is None or set(payload) != fields or payload["model_id"] != "LC0001":
            return None
        method = {"incorrect_fingerprint": ("fingerprint", 0), "incorrect_pin": ("pin", 1),
                  "incorrect_rfid": ("rfid", 2)}.get(payload["event"]) if isinstance(payload["event"], str) else None
        if not method or type(payload["code"]) is not int or payload["code"] != method[1]:
            return None
        stamp, _ = result
        now = self.now_ms()
        self.seen_failures = {k:v for k,v in self.seen_failures.items() if now-v <= 32000}
        key = (stamp, method[0])
        if key in self.seen_failures or len(self.seen_failures) >= 256:
            return None
        self.seen_failures[key] = now
        return method[0]

    def volume(self, payload):
        result = self._timestamp(payload)
        if result is None or set(payload) != {"ieee_addr","observed_at","volume"}:
            return
        stamp, _ = result
        value = payload["volume"]
        if type(value) is not int or not 0 <= value <= 3 or (self.volume_at is not None and stamp <= self.volume_at):
            return
        self.volume_at = stamp
        self.data["telemetry"]["mfr_volume_reported"] = value
        self.notify()
