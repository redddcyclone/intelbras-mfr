"""Durable model-bound group registry aggregate.

The first durable operation slice covers permanent credential enrollment and
deletion. It is not yet wired to HA services or MQTT. The caller must obtain
independently correlated application evidence; transport delivery alone is
not sufficient. Never dispatch from load or recovery.
"""
from copy import deepcopy
from uuid import uuid4
import re

from .group_registry import GroupRegistry, MODEL, PERMANENT, _label, _uuid
from .credential_identity import physical_identity

ACTIVE = ("reserved", "uncertain")
TERMINAL = ("confirmed", "reviewed_no_effect")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


class GroupRegistryState:
    """An isolated candidate snapshot, committed by RegistryPersistence."""

    def __init__(self, ieee_addr, data=None):
        if data is None:
            data = {"schema": 2, "model_id": MODEL, "ieee_addr": ieee_addr,
                    "registry": GroupRegistry(ieee_addr).data, "operations": []}
        _require(type(data) is dict and set(data) == {
            "schema", "model_id", "ieee_addr", "registry", "operations"
        } and type(data["schema"]) is int and data["schema"] == 2
            and data["model_id"] == MODEL and data["ieee_addr"] == ieee_addr
            and type(data["operations"]) is list, "incompatible registry binding")
        self.registry = GroupRegistry(ieee_addr, data["registry"])
        self.ieee_addr = ieee_addr
        self._operations = deepcopy(data["operations"])
        self._validate()

    @property
    def data(self):
        return {"schema": 2, "model_id": MODEL, "ieee_addr": self.ieee_addr,
                "registry": self.registry.data, "operations": deepcopy(self._operations)}

    @property
    def pending(self):
        return next((deepcopy(o) for o in self._operations if o["state"] in ACTIVE), None)

    def _validate(self):
        data = self.registry.data
        groups = {g["profile_id"]: g for g in data["groups"]}
        credentials = {r["record_id"]: r for r in data["credentials"]}
        ids = set()
        active_count = 0
        for op in self._operations:
            _require(type(op) is dict and set(op) == {
                "operation_id", "action", "state", "generation", "profile_id",
                "group_id", "kind", "label", "record_id", "slot"
            }, "invalid operation fields")
            _require(_uuid(op["operation_id"]) and op["operation_id"] not in ids
                     and op["action"] in ("enroll", "delete")
                     and op["state"] in ACTIVE + TERMINAL
                     and type(op["generation"]) is int
                     and 0 <= op["generation"] <= data["generation"]
                     and _uuid(op["profile_id"]) and op["kind"] in PERMANENT
                     and type(op["group_id"]) is int and 1 <= op["group_id"] <= 998
                     and _label(op["label"]) == op["label"], "invalid operation identity")
            ids.add(op["operation_id"])
            group = groups.get(op["profile_id"])
            _require(group is not None and group["group_id"] == op["group_id"]
                     and group["generation"] == op["generation"], "operation group mismatch")
            if op["state"] in ACTIVE:
                active_count += 1
                _require(op["generation"] == data["generation"] and group["state"] == "local",
                         "stale active reservation")
            if op["action"] == "enroll" and op["state"] != "confirmed":
                _require(op["record_id"] is None and op["slot"] is None
                         and not any(r["operation_id"] == op["operation_id"] for r in credentials.values()),
                         "unconfirmed enrollment has a credential")
                if op["state"] in ACTIVE:
                    cap = self.registry.capacity(op["kind"])
                    _require(cap["limit"] is None or cap["used"] < cap["limit"],
                             "reservation exceeds documented local capacity")
                continue
            _require(_uuid(op["record_id"]), "missing credential record")
            physical_identity(MODEL, op["kind"], owner_id=op["group_id"], slot=op["slot"])
            record = credentials.get(op["record_id"])
            _require(record is not None and all(record[k] == op[k] for k in
                     ("profile_id", "kind", "slot", "generation")), "operation credential mismatch")
            if op["action"] == "enroll":
                _require(record["operation_id"] == op["operation_id"], "enrollment proof mismatch")
            elif op["state"] in ACTIVE:
                _require(record["state"] == "confirmed", "pending delete lost its reservation")
            elif op["state"] == "confirmed":
                _require(record["state"] == "retired", "confirmed delete not retired")
        _require(active_count <= 1, "multiple active administrative operations")

    def _idle(self):
        _require(self.pending is None, "pending operation requires review")

    def create_group(self, group_id, label):
        self._idle()
        return self.registry.create_group(group_id, label)

    def rename_group(self, profile_id, label):
        self._idle()
        return self.registry.rename_group(profile_id, label)

    def _new(self, action, profile_id, kind, label, record_id=None, slot=None):
        self._idle()
        group = self.registry._group(profile_id)
        _require(kind in PERMANENT, "unsupported durable credential operation")
        row = dict(operation_id=uuid4().hex, action=action, state="reserved",
                   generation=group["generation"], profile_id=profile_id,
                   group_id=group["group_id"], kind=kind, label=_label(label),
                   record_id=record_id, slot=slot)
        self._operations.append(row)
        try:
            self._validate()
        except BaseException:
            self._operations.pop()
            raise
        return deepcopy(row)

    def reserve_enroll(self, profile_id, kind, label):
        """Reserve one local capacity unit before any radio dispatch."""
        return self._new("enroll", profile_id, kind, label)

    def reserve_delete(self, record_id):
        """Keep the old slot occupied until confirmed deletion."""
        row = self.registry._credential(record_id)
        return self._new("delete", row["profile_id"], row["kind"], row["label"],
                         row["record_id"], row["slot"])

    def capacity(self, kind):
        result = self.registry.capacity(kind)
        result["reserved"] = sum(o["state"] in ACTIVE and o["action"] == "enroll"
                                 and o["kind"] == kind for o in self._operations)
        return result

    def _active(self, operation_id):
        op = next((o for o in self._operations if o["operation_id"] == operation_id
                   and o["state"] in ACTIVE), None)
        _require(op is not None, "unknown or closed operation")
        return op

    def mark_uncertain(self, operation_id):
        op = self._active(operation_id)
        op["state"] = "uncertain"
        return deepcopy(op)

    def confirm(self, evidence):
        """Consume normalized correlated evidence, not raw MQTT or RF frames.

        A future runtime adapter must authenticate the source and establish
        the correlation before invoking this method.
        """
        _require(type(evidence) is dict and set(evidence) == {
            "operation_id", "model_id", "ieee_addr", "generation", "action",
            "group_id", "kind", "slot", "application_confirmed", "delivery"
        } and evidence["model_id"] == MODEL and evidence["ieee_addr"] == self.ieee_addr
            and evidence["application_confirmed"] is True and evidence["delivery"] == "confirmed"
            and type(evidence["generation"]) is int and type(evidence["group_id"]) is int,
            "application evidence required")
        op = self._active(evidence["operation_id"])
        _require(all(evidence[k] == op[k] for k in ("generation", "action", "group_id", "kind")),
                 "operation evidence mismatch")
        slot = evidence["slot"]
        physical_identity(MODEL, op["kind"], owner_id=op["group_id"], slot=slot)
        if op["action"] == "enroll":
            row = self.registry.record_confirmed(operation_id=op["operation_id"],
                    kind=op["kind"], label=op["label"], profile_id=op["profile_id"], slot=slot)
            op["record_id"], op["slot"] = row["record_id"], slot
        else:
            _require(slot == op["slot"], "deletion slot mismatch")
            self.registry.retire_confirmed(op["record_id"], owner_verified=True)
        op["state"] = "confirmed"
        self._validate()
        return deepcopy(op)

    def review_no_effect(self, operation_id, *, owner_verified):
        """Local-only review: owner verified no enrollment or deletion occurred."""
        _require(owner_verified is True, "explicit owner verification required")
        op = self._active(operation_id)
        op["state"] = "reviewed_no_effect"
        self._validate()
        return deepcopy(op)
