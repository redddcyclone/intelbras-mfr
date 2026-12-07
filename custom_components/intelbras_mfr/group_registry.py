"""Offline metadata domain for group/slot locks, not a second disk store.

Caller must correlate physical evidence and commit atomically before exposing
state. No radio commands, secrets, automatic adoption or HA admission here.
"""
from copy import deepcopy
from uuid import uuid4
from datetime import datetime
import re

from .credential_identity import physical_identity
from .model_catalog import model_capabilities

MODEL = "LC0001"
KINDS = ("bio", "pin", "rfid", "temporary", "dynamic")
PERMANENT = KINDS[:3]


def _uuid(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{32}", value) is not None


def _epoch(value):
    return type(value) is int and 1577836800 <= value <= 4102444800


def _label(value):
    if (not isinstance(value, str) or not 1 <= len(value.strip()) <= 80
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or re.search(r"(?<!\d)\d{6,12}(?!\d)", value)):
        raise ValueError("invalid display label")
    return value.strip()


def _link_time(value):
    if not isinstance(value, str) or not 10 <= len(value) <= 50:
        return False
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.tzinfo is not None and _epoch(int(dt.timestamp()))
    except (ValueError, OverflowError, OSError):
        return False


class GroupRegistry:
    def __init__(self, ieee_addr, data=None):
        if not isinstance(ieee_addr, str) or not re.fullmatch(r"0x[0-9a-f]{16}", ieee_addr):
            raise ValueError("invalid IEEE")
        self._data = deepcopy(data) if data is not None else {
            "schema": 1, "model_id": MODEL, "ieee_addr": ieee_addr,
            "generation": 0, "groups": [], "credentials": [],
        }
        self._validate(ieee_addr)

    @property
    def data(self):
        return deepcopy(self._data)

    def _validate(self, ieee):
        d = self._data
        if (type(d) is not dict or set(d) != {"schema","model_id","ieee_addr","generation","groups","credentials"}
                or type(d["schema"]) is not int or d["schema"] != 1 or d["model_id"] != MODEL
                or d["ieee_addr"] != ieee or type(d["generation"]) is not int or d["generation"] < 0
                or type(d["groups"]) is not list or type(d["credentials"]) is not list):
            raise ValueError("invalid group registry")
        groups, active_groups, ids = {}, set(), set()
        for g in d["groups"]:
            if (type(g) is not dict or set(g) not in ({"profile_id","group_id","label","generation","state"},
                        {"profile_id","group_id","label","generation","state","ha_account_link"})
                    or not _uuid(g["profile_id"]) or g["profile_id"] in ids
                    or type(g["group_id"]) is not int or not 1 <= g["group_id"] <= 998
                    or type(g["generation"]) is not int or not 0 <= g["generation"] <= d["generation"]
                    or g["state"] not in ("local","retired") or _label(g["label"]) != g["label"]):
                raise ValueError("invalid group record")
            if "ha_account_link" in g:
                link = g["ha_account_link"]
                if (type(link) is not dict or set(link) != {"profile_id","generation","account_id","since"}
                        or g["state"] != "local" or link["profile_id"] != g["profile_id"]
                        or type(link["generation"]) is not int or link["generation"] != g["generation"]
                        or not _uuid(link["account_id"]) or not _link_time(link["since"])):
                    raise ValueError("invalid HA account link")
            ids.add(g["profile_id"])
            groups[g["profile_id"]] = g
            if g["state"] == "local":
                if g["generation"] != d["generation"] or g["group_id"] in active_groups:
                    raise ValueError("duplicate active group")
                active_groups.add(g["group_id"])
        keys, operations = set(), set()
        fields = {"record_id","operation_id","profile_id","kind","slot","category","reference","label","generation","state","start","end"}
        for r in d["credentials"]:
            if (type(r) is not dict or set(r) not in (fields, fields | {"emergency_since"})
                    or not _uuid(r["record_id"]) or r["record_id"] in ids
                    or not _uuid(r["operation_id"]) or r["operation_id"] in operations
                    or type(r["generation"]) is not int or not 0 <= r["generation"] <= d["generation"]
                    or r["kind"] not in KINDS or r["state"] not in ("confirmed","retired","consumed","expired")
                    or _label(r["label"]) != r["label"]):
                raise ValueError("invalid credential record")
            if "emergency_since" in r and (r["kind"] not in PERMANENT
                    or r["state"] != "confirmed" or not _link_time(r["emergency_since"])):
                raise ValueError("invalid emergency credential metadata")
            ids.add(r["record_id"])
            operations.add(r["operation_id"])
            group = groups.get(r["profile_id"])
            if r["kind"] in PERMANENT:
                if not group or group["generation"] != r["generation"] or r["start"] is not None or r["end"] is not None or r["state"] not in ("confirmed","retired"):
                    raise ValueError("invalid permanent credential")
            elif r["profile_id"] is not None or not _epoch(r["start"]) or not _epoch(r["end"]) or r["end"] <= r["start"]:
                raise ValueError("invalid validity")
            if r["kind"] == "dynamic" and (r["end"] - r["start"] != 300 or r["state"] == "consumed"):
                raise ValueError("invalid dynamic record")
            if r["kind"] == "temporary" and r["category"] != 0 and r["state"] == "consumed":
                raise ValueError("scheduled credential cannot be consumed")
            key = physical_identity(MODEL,r["kind"],owner_id=group["group_id"] if group else None,
                                    slot=r["slot"],category=r["category"],reference=r["reference"])
            # Temporary reference and slot may be reused after retirement.
            # While active, reserve both independently within each category.
            reservations = [key]
            if r["kind"] == "temporary":
                reservations += [(MODEL,"temporary_reference",r["category"],r["reference"]),
                                 (MODEL,"temporary_slot",r["category"],r["slot"])]
            if r["state"] == "confirmed":
                if r["generation"] != d["generation"] or (group and group["state"] != "local") or any(k in keys for k in reservations):
                    raise ValueError("duplicate or stale credential")
                keys.update(reservations)

    def create_group(self, group_id, label):
        if type(group_id) is not int or not 1 <= group_id <= 998 or any(g["group_id"] == group_id and g["state"] == "local" for g in self._data["groups"]):
            raise ValueError("invalid or existing group")
        row = dict(profile_id=uuid4().hex,group_id=group_id,label=_label(label),generation=self._data["generation"],state="local")
        self._data["groups"].append(row)
        return deepcopy(row)

    def _group(self, profile_id):
        row = next((g for g in self._data["groups"] if g["profile_id"] == profile_id and g["state"] == "local"),None)
        if row is None:
            raise ValueError("unknown current group")
        return row

    def rename_group(self, profile_id, label):
        group = self._group(profile_id)
        group["label"] = _label(label)
        return deepcopy(group)

    def set_account_link(self, profile_id, *, account_id, since):
        group = self._group(profile_id)
        if not isinstance(account_id, str) or (account_id and not _uuid(account_id)) or not _link_time(since):
            raise ValueError("invalid HA account link")
        if account_id:
            group["ha_account_link"] = dict(profile_id=profile_id, generation=group["generation"],
                                           account_id=account_id, since=since)
        else:
            group.pop("ha_account_link", None)
        return deepcopy(group)

    def capacity(self, kind):
        if kind not in KINDS:
            raise ValueError("unsupported kind")
        return {"used":sum(r["kind"] == kind and r["state"] == "confirmed" for r in self._data["credentials"]),
                "limit":model_capabilities(MODEL)["credential_limits"][kind],"physical_inventory_known":False}

    def record_confirmed(self, *, operation_id, kind, label, profile_id=None, slot=None, category=None, reference=None, start=None, end=None):
        """Record independently correlated successful application evidence."""
        if not _uuid(operation_id) or any(r["operation_id"] == operation_id for r in self._data["credentials"]):
            raise ValueError("invalid or duplicate operation")
        group = self._group(profile_id) if profile_id is not None else None
        physical_identity(MODEL,kind,owner_id=group["group_id"] if group else None,slot=slot,category=category,reference=reference)
        cap = self.capacity(kind)
        if cap["limit"] is not None and cap["used"] >= cap["limit"]:
            raise ValueError("documented local credential limit reached")
        row = dict(record_id=uuid4().hex,operation_id=operation_id,profile_id=profile_id,kind=kind,slot=slot,
                   category=category,reference=reference,label=_label(label),generation=self._data["generation"],
                   state="confirmed",start=start,end=end)
        self._data["credentials"].append(row)
        try:
            self._validate(self._data["ieee_addr"])
        except Exception:
            self._data["credentials"].pop()
            raise
        return deepcopy(row)

    def _credential(self, record_id):
        row = next((r for r in self._data["credentials"] if r["record_id"] == record_id and r["state"] == "confirmed"),None)
        if row is None:
            raise ValueError("unknown current credential")
        return row

    def rename_credential(self, record_id, label):
        """Change local permanent metadata, never the physical credential."""
        row = self._credential(record_id)
        if row["kind"] not in PERMANENT:
            raise ValueError("permanent credential required")
        row["label"] = _label(label)
        return deepcopy(row)

    def set_credential_emergency(self, record_id, *, enabled, since):
        row = self._credential(record_id)
        if row["kind"] not in PERMANENT or type(enabled) is not bool or not _link_time(since):
            raise ValueError("invalid emergency credential")
        if enabled:
            row.setdefault("emergency_since", since)
        else:
            row.pop("emergency_since", None)
        return deepcopy(row)

    def edit_temporal_validity(self, record_id, *, start, end):
        """Change scheduled validity after independently correlated edit evidence."""
        row = self._credential(record_id)
        if row["kind"] != "temporary" or row["category"] != 32 or start != row["start"] or not _epoch(end) or end <= start:
            raise ValueError("invalid temporal edit")
        old = row["end"]
        row["end"] = end
        try:
            self._validate(self._data["ieee_addr"])
        except BaseException:
            row["end"] = old
            raise
        return deepcopy(row)

    def retire_confirmed(self, record_id, *, owner_verified):
        if owner_verified is not True:
            raise ValueError("confirmed removal required")
        row = self._credential(record_id)
        row["state"] = "retired"
        row.pop("emergency_since", None)
        return deepcopy(row)

    def mark_inactive(self, record_id, *, owner_verified, at):
        row = self._credential(record_id)
        if owner_verified is not True or not _epoch(at) or row["kind"] not in ("temporary","dynamic") or at < row["start"]:
            raise ValueError("verified inactivity required")
        if at >= row["end"]:
            row["state"] = "expired"
        elif row["kind"] == "temporary" and row["category"] == 0:
            row["state"] = "consumed"
        else:
            raise ValueError("not expired")
        return deepcopy(row)

    def mark_factory_reset(self):
        """Retire the old generation without destroying historical identities."""
        old = self._data["generation"]
        for group in self._data["groups"]:
            if group["state"] == "local":
                group["state"] = "retired"
                group.pop("ha_account_link", None)
        for row in self._data["credentials"]:
            if row["state"] == "confirmed":
                row["state"] = "retired"
                row.pop("emergency_since", None)
        self._data["generation"] = old + 1
        self._validate(self._data["ieee_addr"])
        return self._data["generation"]

    def retire_empty_group(self, profile_id, *, owner_verified):
        group = self._group(profile_id)
        if owner_verified is not True or any(r["profile_id"] == profile_id and r["state"] == "confirmed" for r in self._data["credentials"]):
            raise ValueError("verified empty group required")
        group["state"] = "retired"
        group.pop("ha_account_link", None)
        return deepcopy(group)
