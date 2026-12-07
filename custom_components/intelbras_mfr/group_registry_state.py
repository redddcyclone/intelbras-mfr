"""Durable model-bound group registry aggregate.

Durable operations cover permanent enrollment/deletion and temporal credentials. It is not yet wired to HA services or MQTT. The caller must obtain
independently correlated application evidence; transport delivery alone is
not sufficient. Never dispatch from load or recovery.
"""
from copy import deepcopy
from uuid import uuid4

from .group_registry import GroupRegistry, MODEL, PERMANENT, _label, _uuid, _epoch
from .temporal_profile import validate_profile
from .credential_identity import physical_identity

ACTIVE = ("reserved", "uncertain")
TERMINAL = ("confirmed", "reviewed_no_effect", "superseded_reset")
TEMPORAL = ("temporary", "dynamic")
TEMPORAL_ACTIONS = ("temporal_create", "temporal_edit", "temporal_delete", "temporal_inactive")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


class GroupRegistryState:
    """An isolated candidate snapshot, committed by RegistryPersistence."""

    def __init__(self, ieee_addr, data=None):
        if data is None:
            data = {"schema": 2, "model_id": MODEL, "ieee_addr": ieee_addr,
                    "registry": GroupRegistry(ieee_addr).data, "operations": []}
        fields = {"schema", "model_id", "ieee_addr", "registry", "operations"}
        _require(type(data) is dict and fields <= set(data) <= fields | {"reset_preparation", "inactive_review", "authorization_renewal_attempt"}
            and type(data["schema"]) is int and data["schema"] == 2
            and data["model_id"] == MODEL and data["ieee_addr"] == ieee_addr
            and type(data["operations"]) is list, "incompatible registry binding")
        self.registry = GroupRegistry(ieee_addr, data["registry"])
        self.ieee_addr = ieee_addr
        self._operations = deepcopy(data["operations"])
        self._reset_preparation = deepcopy(data.get("reset_preparation"))
        if "reset_preparation" in data:
            prep = self._reset_preparation
            _require(type(prep) is dict and set(prep) == {"preparation_id", "generation", "prepared_at"}
                     and _uuid(prep["preparation_id"]) and type(prep["generation"]) is int
                     and prep["generation"] == self.registry.data["generation"]
                     and _epoch(prep["prepared_at"]), "invalid reset preparation")
        self._inactive_review = deepcopy(data.get("inactive_review"))
        self._renewal_attempt = deepcopy(data.get("authorization_renewal_attempt"))
        if "authorization_renewal_attempt" in data:
            r = self._renewal_attempt
            _require(type(r) is dict and set(r) == {"registration_id", "operation_id", "at"}
                     and _uuid(r["registration_id"]) and _uuid(r["operation_id"])
                     and r["registration_id"] != r["operation_id"] and _epoch(r["at"]),
                     "invalid authorization renewal attempt")
        self._validate()
        if "inactive_review" in data:
            pending = self._inactive_review
            _require(type(pending) is dict and set(pending) == {"review_id", "record_id", "reviewed_at"}
                     and _uuid(pending["review_id"]) and _uuid(pending["record_id"])
                     and _epoch(pending["reviewed_at"]), "invalid inactivity review")
            self._inactive_identity(pending["record_id"], pending["reviewed_at"])

    @property
    def data(self):
        data = {"schema": 2, "model_id": MODEL, "ieee_addr": self.ieee_addr,
                "registry": self.registry.data, "operations": deepcopy(self._operations)}
        if self._reset_preparation is not None:
            data["reset_preparation"] = deepcopy(self._reset_preparation)
        if self._inactive_review is not None:
            data["inactive_review"] = deepcopy(self._inactive_review)
        if self._renewal_attempt is not None:
            data["authorization_renewal_attempt"] = deepcopy(self._renewal_attempt)
        return data

    def reserve_authorization_renewal(self, registration_id, operation_id, *, at):
        self._idle()
        _require(_uuid(registration_id) and _uuid(operation_id)
                 and registration_id != operation_id and _epoch(at)
                 and (self._renewal_attempt is None or
                      self._renewal_attempt["registration_id"] != registration_id),
                 "automatic renewal already attempted")
        self._renewal_attempt = dict(registration_id=registration_id, operation_id=operation_id, at=at)
        return deepcopy(self._renewal_attempt)

    @property
    def pending(self):
        return next((deepcopy(o) for o in self._operations if o["state"] in ACTIVE), None)

    def _validate(self):
        data = self.registry.data
        groups = {g["profile_id"]: g for g in data["groups"]}
        credentials = {r["record_id"]: r for r in data["credentials"]}
        ids = set()
        active_count = 0
        # Track the effective profile and original identity through immutable
        # create/edit history, in journal order. No implicit migration of
        # offline-only temporal rows into the durable aggregate.
        profiles = {}
        generation = 0
        retired_groups = set()
        superseded = None
        for stored_op in self._operations:
            # Optional runtime evidence on old and new schema-2 journal rows.
            # Domain validation below still checks the original exact shapes.
            op = dict(stored_op) if type(stored_op) is dict else stored_op
            if type(op) is dict and "mailbox_reconciled" in op:
                _require(op.pop("mailbox_reconciled") is True
                         and op.get("action") not in ("factory_reset", "temporal_inactive")
                         and op.get("state") in ("confirmed", "reviewed_no_effect", "reviewed_inactive"),
                         "invalid mailbox reconciliation marker")
            if type(op) is dict and "dispatch_at" in op:
                _require(_epoch(op.pop("dispatch_at")) and op.get("action") not in
                         ("factory_reset", "temporal_inactive"), "invalid dispatch timestamp")
            if type(op) is dict and ("cancel_id" in op or "cancel_at" in op):
                _require(_uuid(op.pop("cancel_id", None)) and _epoch(op.pop("cancel_at", None))
                         and op.get("action") == "enroll" and op.get("state") != "reserved"
                         and _epoch(stored_op.get("dispatch_at"))
                         and stored_op["cancel_at"] >= stored_op["dispatch_at"],
                         "invalid enrollment cancel reservation")
            _require(type(op) is dict and type(op.get("generation")) is int
                     and op["generation"] == generation, "operation generation out of order")
            if op.get("action") == "factory_reset":
                reset_fields = {"operation_id", "action", "state", "generation",
                                "new_generation", "reviewed_at", "superseded_operation_id"}
                _require(set(op) in (reset_fields, reset_fields | {"reconciled_at"})
                         and ("reconciled_at" not in op or (type(op["reconciled_at"]) is int
                              and op["reconciled_at"] >= 1577836800000))
                         and _uuid(op["operation_id"]) and op["operation_id"] not in ids
                         and op["state"] == "owner_verified_reset"
                         and type(op["new_generation"]) is int and op["new_generation"] == generation + 1
                         and _epoch(op["reviewed_at"]) and op["superseded_operation_id"] == superseded,
                         "invalid factory reset journal")
                ids.add(op["operation_id"])
                for record_id, current in profiles.items():
                    if credentials[record_id]["generation"] == generation and current["state"] == "confirmed":
                        current["state"] = "retired"
                generation += 1
                superseded = None
                continue
            _require(superseded is None, "superseded operation must precede reset")
            if op.get("state") == "superseded_reset":
                superseded = op.get("operation_id")
            if op.get("action") == "group_delete":
                self._validate_group_delete(op, data, groups, credentials, ids, retired_groups)
                active_count += op["state"] in ACTIVE
                continue
            if op.get("action") in TEMPORAL_ACTIONS:
                self._validate_temporal(op, data, credentials, ids, profiles)
                active_count += op["state"] in ACTIVE
                continue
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
        _require(generation == data["generation"] and superseded is None,
                 "registry generation missing reset evidence")
        _require(active_count <= 1, "multiple active administrative operations")
        for group in groups.values():
            if group["generation"] == generation and group["state"] == "retired":
                _require(group["profile_id"] in retired_groups, "group retirement missing evidence")
        for record in credentials.values():
            if record["kind"] not in TEMPORAL:
                continue
            current = profiles.get(record["record_id"])
            _require(current is not None and current["kind"] == record["kind"]
                     and current["creation_id"] == record["operation_id"]
                     and current["profile"]["start"] == record["start"]
                     and current["profile"]["end"] == record["end"]
                     and current["state"] == record["state"], "temporal journal/record mismatch")

    def _validate_group_delete(self, op, data, groups, credentials, ids, retired_groups):
        _require(set(op) == {"operation_id", "action", "state", "generation",
                            "profile_id", "group_id", "kind", "label", "record_id", "slot"}
                 and _uuid(op["operation_id"]) and op["operation_id"] not in ids
                 and op["state"] in ACTIVE + TERMINAL
                 and _uuid(op["profile_id"]) and type(op["group_id"]) is int
                 and 1 <= op["group_id"] <= 998 and op["kind"] == "group"
                 and type(op["slot"]) is int and op["slot"] == 999
                 and op["record_id"] is None and _label(op["label"]) == op["label"],
                 "invalid group deletion reservation")
        ids.add(op["operation_id"])
        group = groups.get(op["profile_id"])
        _require(group is not None and group["group_id"] == op["group_id"]
                 and group["generation"] == op["generation"]
                 and op["profile_id"] not in retired_groups, "group deletion identity mismatch")
        if op["state"] in ACTIVE:
            _require(group["state"] == "local" and op["generation"] == data["generation"]
                     and not any(r["profile_id"] == op["profile_id"] and r["state"] == "confirmed"
                                 for r in credentials.values()), "group deletion requires empty current group")
        elif op["state"] == "confirmed":
            _require(group["state"] == "retired", "confirmed group deletion not retired")
            retired_groups.add(op["profile_id"])

    def reserve_group_delete(self, profile_id, *, owner_verified_empty):
        """Local inventory is incomplete: explicit physical emptiness is required."""
        self._idle()
        group = self.registry._group(profile_id)
        _require(owner_verified_empty is True and not any(
            r["profile_id"] == profile_id and r["state"] == "confirmed"
            for r in self.registry.data["credentials"]), "verified empty group required")
        op = dict(operation_id=uuid4().hex, action="group_delete", state="reserved",
                  generation=group["generation"], profile_id=profile_id, group_id=group["group_id"],
                  kind="group", label=group["label"], record_id=None, slot=999)
        self._operations.append(op)
        try:
            self._validate()
        except BaseException:
            self._operations.pop()
            raise
        return deepcopy(op)

    def prepare_factory_reset(self, *, ieee_addr, expected_generation, confirmation, at):
        """Persist an explicit fence BEFORE the owner performs the physical reset."""
        _require(self._reset_preparation is None and ieee_addr == self.ieee_addr
                 and type(expected_generation) is int
                 and expected_generation == self.registry.data["generation"]
                 and confirmation == "OWNER_APPROVED_PREPARE_FACTORY_RESET" and _epoch(at),
                 "explicit reset preparation required")
        self._reset_preparation = dict(preparation_id=uuid4().hex,
                                       generation=expected_generation, prepared_at=at)
        return deepcopy(self._reset_preparation)

    def review_factory_reset(self, *, ieee_addr, expected_generation, confirmation, at,
                             preparation_id=None):
        """Record an independently verified factory reset, never send one.

        Caller must have stopped administrative dispatch and verified the exact
        physical lock was erased. Pending operations are superseded, not
        reclassified as successful or as having had no effect.
        """
        prior = self.registry.data
        _require(ieee_addr == self.ieee_addr and type(expected_generation) is int
                 and expected_generation == prior["generation"]
                 and confirmation == "OWNER_VERIFIED_FACTORY_RESET" and _epoch(at),
                 "explicit factory reset verification required")
        prep = self._reset_preparation
        if prep is not None:
            _require(preparation_id == prep["preparation_id"] and at >= prep["prepared_at"],
                     "reset preparation mismatch")
        else:
            _require(preparation_id is None, "no reset preparation")
        prior_ops = deepcopy(self._operations)
        pending = self.pending
        op = dict(operation_id=uuid4().hex, action="factory_reset", state="owner_verified_reset",
                  generation=expected_generation, new_generation=expected_generation + 1, reviewed_at=at,
                  superseded_operation_id=pending["operation_id"] if pending else None)
        try:
            if pending:
                self._active(pending["operation_id"])["state"] = "superseded_reset"
            self.registry.mark_factory_reset()
            self._operations.append(op)
            self._reset_preparation = None
            self._validate()
            self._inactive_review = None
        except BaseException:
            self.registry = GroupRegistry(self.ieee_addr, prior)
            self._operations = prior_ops
            self._reset_preparation = prep
            raise
        return deepcopy(op)

    def confirm_reset_reconciliation(self, *, reset_id, generation, applied_at):
        """Persist only matching local Z2M reconciliation evidence."""
        op = next((o for o in reversed(self._operations) if o["action"] == "factory_reset"), None)
        _require(op is not None and op["operation_id"] == reset_id
                 and type(generation) is int and generation == op["new_generation"] == self.registry.data["generation"]
                 and type(applied_at) is int and applied_at >= 1577836800000,
                 "reset reconciliation mismatch")
        _require("reconciled_at" not in op or op["reconciled_at"] == applied_at,
                 "conflicting reset reconciliation evidence")
        op["reconciled_at"] = applied_at
        self._validate()
        return deepcopy(op)

    def _validate_temporal(self, op, data, credentials, ids, profiles):
        _require(set(op) == {"operation_id", "action", "state", "generation", "kind",
                            "label", "record_id", "slot", "profile", "reviewed_at"},
                 "invalid temporal operation fields")
        action, state, kind = op["action"], op["state"], op["kind"]
        _require(_uuid(op["operation_id"]) and op["operation_id"] not in ids
                 and kind in TEMPORAL and state in ACTIVE + TERMINAL + ("reviewed_inactive",)
                 and type(op["generation"]) is int and 0 <= op["generation"] <= data["generation"]
                 and _label(op["label"]) == op["label"], "invalid temporal operation identity")
        ids.add(op["operation_id"])
        profile = validate_profile(kind, op["profile"])
        reviewed = op["reviewed_at"]
        _require((_epoch(reviewed) if state == "reviewed_inactive" else reviewed is None),
                 "invalid temporal review timestamp")
        if state in ACTIVE:
            _require(op["generation"] == data["generation"], "stale temporal reservation")
        if action == "temporal_create":
            if state != "confirmed":
                _require(op["record_id"] is None and op["slot"] is None
                         and not any(r["operation_id"] == op["operation_id"] for r in credentials.values()),
                         "unconfirmed temporal creation has a record")
                if state == "reviewed_inactive":
                    _require(reviewed >= profile["end"] + 60, "uncertain creation not safely expired")
                if state in ACTIVE:
                    _require(not any(r["kind"] == kind and r["state"] == "confirmed"
                        and (kind == "dynamic" or (r["category"], r["reference"]) ==
                             (profile["category"], profile["reference"])) for r in credentials.values()),
                        "temporal identity already occupied")
                    cap = self.registry.capacity(kind)
                    _require(cap["limit"] is None or cap["used"] < cap["limit"], "local capacity reserved")
                return
            _require(_uuid(op["record_id"]) and op["record_id"] not in profiles,
                     "duplicate temporal creation")
        else:
            _require(_uuid(op["record_id"]) and op["record_id"] in profiles,
                     "missing temporal creation")
        record = credentials.get(op["record_id"])
        _require(record is not None and record["kind"] == kind
                 and record["generation"] == op["generation"]
                 and record["slot"] == op["slot"]
                 and record["category"] == profile["category"]
                 and record["reference"] == profile["reference"],
                 "temporal credential identity mismatch")
        physical_identity(MODEL, kind, slot=op["slot"], category=profile["category"],
                          reference=profile["reference"])
        if action == "temporal_create":
            _require(record["operation_id"] == op["operation_id"], "temporal creation proof mismatch")
            profiles[op["record_id"]] = {"kind": kind, "creation_id": op["operation_id"],
                                          "profile": profile, "state": "confirmed"}
            return
        current = profiles[op["record_id"]]
        old = current["profile"]
        _require(current["state"] == "confirmed", "temporal credential already inactive")
        if action == "temporal_edit":
            _require(kind == "temporary" and profile["category"] == 32
                     and old["start"] == profile["start"], "only scheduled validity may be edited")
        else:
            _require(profile == old, "temporal operation profile mismatch")
            if action == "temporal_delete":
                _require(kind == "temporary", "dynamic revocation unsupported")
        if action == "temporal_inactive":
            _require(state == "reviewed_inactive" and reviewed >= old["start"], "invalid local inactivity")
            if kind == "temporary" and old["category"] == 0 and reviewed < old["end"]:
                current["state"] = "consumed"
            else:
                _require(reviewed >= old["end"] + 60, "inactivity not safely expired")
                current["state"] = "expired"
        elif state == "confirmed":
            if action == "temporal_edit":
                current["profile"] = profile
            else:
                current["state"] = "retired"
        elif state == "reviewed_inactive":
            _require(reviewed >= max(old["end"], profile["end"]) + 60,
                     "uncertain temporal outcome not safely expired")
            current["state"] = "expired"
        elif state in ACTIVE:
            _require(record["state"] == "confirmed", "pending temporal operation lost reservation")

    def _effective_profile(self, record_id):
        for op in reversed(self._operations):
            if (op.get("record_id") == record_id and op["action"] in ("temporal_create", "temporal_edit")
                    and op["state"] == "confirmed"):
                return deepcopy(op["profile"])
        raise ValueError("no confirmed temporal profile")

    def _new_temporal(self, action, kind, label, profile, record=None, reviewed_at=None):
        self._idle()
        profile = deepcopy(validate_profile(kind, profile))
        op = dict(operation_id=uuid4().hex, action=action, state="reserved",
                  generation=self.registry.data["generation"], kind=kind, label=_label(label),
                  record_id=record["record_id"] if record else None,
                  slot=record["slot"] if record else None, profile=profile, reviewed_at=reviewed_at)
        if reviewed_at is not None:
            op["state"] = "reviewed_inactive"
        self._operations.append(op)
        try:
            self._validate()
        except BaseException:
            self._operations.pop()
            raise
        return deepcopy(op)

    def reserve_temporal_create(self, kind, label, profile):
        """Reserve exact non-secret wire profile; actual dispatch must honor it."""
        return self._new_temporal("temporal_create", kind, label, profile)

    def reserve_temporal_edit(self, record_id, profile, *, at):
        row = self.registry._credential(record_id)
        old = self._effective_profile(record_id)
        validate_profile(row["kind"], profile)
        _require(_epoch(at) and old["end"] > at and profile["end"] > at
                 and row["kind"] == "temporary" and old["category"] == 32
                 and all(old[k] == profile[k] for k in ("start", "category", "reference")),
                 "invalid scheduled edit")
        return self._new_temporal("temporal_edit", row["kind"], row["label"], profile, row)

    def reserve_temporal_delete(self, record_id):
        row = self.registry._credential(record_id)
        _require(row["kind"] == "temporary", "dynamic revocation unsupported")
        return self._new_temporal("temporal_delete", row["kind"], row["label"],
                                  self._effective_profile(record_id), row)

    def _inactive_identity(self, record_id, at):
        self._idle()
        row = self.registry._credential(record_id)
        profile = self._effective_profile(record_id)
        _require(row["kind"] in TEMPORAL and _epoch(at) and at >= profile["start"]
                 and ((row["kind"] == "temporary" and profile["category"] == 0 and at < profile["end"])
                      or at >= profile["end"] + 60), "physical inactivity review required")
        return row, profile

    def prepare_inactive_review(self, record_id, *, owner_verified, at):
        """Keep the confirmed credential occupied until private cleanup is verified."""
        _require(owner_verified is True and self._inactive_review is None,
                 "explicit inactivity review required")
        self._inactive_identity(record_id, at)
        self._inactive_review = dict(review_id=uuid4().hex, record_id=record_id, reviewed_at=at)
        return deepcopy(self._inactive_review)

    def inactive_parameters(self):
        pending = self._inactive_review
        _require(pending is not None, "no pending inactivity review")
        row, profile = self._inactive_identity(pending["record_id"], pending["reviewed_at"])
        return dict(confirm="OWNER_VERIFIED_INACTIVE_CREDENTIAL", generation=row["generation"],
                    kind=row["kind"], profile=profile, slot=row["slot"],
                    creation_id=row["operation_id"], review_id=pending["review_id"])

    def complete_inactive_review(self, review_id):
        pending = self._inactive_review
        _require(pending is not None and pending["review_id"] == review_id,
                 "inactivity review identity mismatch")
        result = self.review_temporal_inactive(pending["record_id"], owner_verified=True,
                                               at=pending["reviewed_at"])
        self._inactive_review = None
        return result

    def review_temporal_inactive(self, record_id, *, owner_verified, at):
        """Local-only owner review. A clock deadline alone never releases a slot."""
        self._idle()
        row = self.registry._credential(record_id)
        profile = self._effective_profile(record_id)
        _require(owner_verified is True and _epoch(at) and at >= profile["start"]
                 and ((row["kind"] == "temporary" and profile["category"] == 0 and at < profile["end"])
                      or at >= profile["end"] + 60), "physical inactivity review required")
        # Work on a candidate so a rejected mutation cannot leave changed state.
        prior = self.registry.data
        self.registry.mark_inactive(record_id, owner_verified=True, at=at)
        try:
            return self._new_temporal("temporal_inactive", row["kind"], row["label"], profile, row, reviewed_at=at)
        except BaseException:
            self.registry = GroupRegistry(self.ieee_addr, prior)
            raise

    def review_pending_temporal_inactive(self, operation_id, *, owner_verified, at):
        """Close uncertain operation only after verified permanent inactivity.

        A pending creation has no confirmed slot and never manufactures a
        credential row. An uncertain edit waits for both possible end times.
        """
        op = self._active(operation_id)
        _require(op["action"] in TEMPORAL_ACTIONS and owner_verified is True and _epoch(at),
                 "explicit temporal review required")
        latest_end = op["profile"]["end"]
        if op["record_id"] is not None:
            latest_end = max(latest_end, self._effective_profile(op["record_id"])["end"])
        _require(at >= latest_end + 60, "wait for both possible validity windows")
        prior, old_op = self.registry.data, deepcopy(op)
        try:
            if op["record_id"] is not None:
                self.registry.mark_inactive(op["record_id"], owner_verified=True, at=at)
            op["state"], op["reviewed_at"] = "reviewed_inactive", at
            self._validate()
        except BaseException:
            self.registry = GroupRegistry(self.ieee_addr, prior)
            op.clear()
            op.update(old_op)
            raise
        return deepcopy(op)

    def _confirm_temporal(self, evidence, op):
        _require(set(evidence) == {"operation_id", "model_id", "ieee_addr", "generation", "action",
                  "kind", "slot", "profile", "application_confirmed", "delivery"}
                 and evidence["kind"] == op["kind"] and evidence["action"] == op["action"]
                 and evidence["generation"] == op["generation"]
                 and validate_profile(op["kind"], evidence["profile"]) == op["profile"],
                 "temporal application evidence mismatch")
        kind, profile, slot = op["kind"], op["profile"], evidence["slot"]
        physical_identity(MODEL, kind, slot=slot, category=profile["category"], reference=profile["reference"])
        if op["action"] != "temporal_create":
            _require(slot == op["slot"] and type(slot) is type(op["slot"]), "temporal slot mismatch")
        prior, old_op = self.registry.data, deepcopy(op)
        try:
            if op["action"] == "temporal_create":
                row = self.registry.record_confirmed(operation_id=op["operation_id"], kind=kind,
                      label=op["label"], slot=slot, category=profile["category"], reference=profile["reference"],
                      start=profile["start"], end=profile["end"])
                op["record_id"], op["slot"] = row["record_id"], slot
            elif op["action"] == "temporal_edit":
                self.registry.edit_temporal_validity(op["record_id"], start=profile["start"], end=profile["end"])
            elif op["action"] == "temporal_delete":
                self.registry.retire_confirmed(op["record_id"], owner_verified=True)
            else:
                raise ValueError("not a transmitted temporal operation")
            op["state"] = "confirmed"
            self._validate()
        except BaseException:
            self.registry = GroupRegistry(self.ieee_addr, prior)
            op.clear()
            op.update(old_op)
            raise
        return deepcopy(op)

    def _idle(self):
        _require(self.pending is None, "pending operation requires review")

    def create_group(self, group_id, label):
        self._idle()
        return self.registry.create_group(group_id, label)

    def create_linked_group(self, group_id, label, *, account_id, since):
        self._idle()
        row = self.registry.create_group(group_id, label)
        if account_id:
            row = self.registry.set_account_link(row["profile_id"], account_id=account_id, since=since)
        return row

    def rename_group(self, profile_id, label):
        self._idle()
        return self.registry.rename_group(profile_id, label)

    def rename_credential(self, record_id, label):
        self._idle()
        return self.registry.rename_credential(record_id, label)

    def set_credential_emergency(self, record_id, *, enabled, since):
        self._idle()
        return self.registry.set_credential_emergency(record_id, enabled=enabled, since=since)

    def set_account_link(self, profile_id, *, account_id, since):
        self._idle()
        return self.registry.set_account_link(profile_id, account_id=account_id, since=since)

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
        result["reserved"] = sum(o["state"] in ACTIVE and o["action"] in ("enroll", "temporal_create")
                                 and o["kind"] == kind for o in self._operations)
        return result

    def _active(self, operation_id):
        op = next((o for o in self._operations if o["operation_id"] == operation_id
                   and o["state"] in ACTIVE), None)
        _require(op is not None, "unknown or closed operation")
        return op

    def mark_uncertain(self, operation_id, *, dispatch_at=None):
        op = self._active(operation_id)
        if dispatch_at is not None:
            _require(_epoch(dispatch_at) and "dispatch_at" not in op, "invalid dispatch timestamp")
            op["dispatch_at"] = dispatch_at
        op["state"] = "uncertain"
        return deepcopy(op)

    def reserve_enrollment_cancel(self, operation_id, *, cancel_id, at):
        op = self._active(operation_id)
        _require(op["action"] == "enroll" and op["state"] == "uncertain"
                 and "cancel_id" not in op and _uuid(cancel_id) and _epoch(at)
                 and _epoch(op.get("dispatch_at")) and at >= op["dispatch_at"],
                 "current uncancelled enrollment required")
        op["cancel_id"], op["cancel_at"] = cancel_id, at
        self._validate()
        return deepcopy(op)

    def confirm_mailbox_reconciliation(self, operation_id, *, generation):
        op = next((row for row in self._operations if row["operation_id"] == operation_id), None)
        _require(op is not None and type(generation) is int
                 and op["generation"] == generation == self.registry.data["generation"]
                 and op["action"] not in ("factory_reset", "temporal_inactive")
                 and op["state"] in ("confirmed", "reviewed_no_effect", "reviewed_inactive"),
                 "mailbox reconciliation mismatch")
        op["mailbox_reconciled"] = True
        self._validate()
        return deepcopy(op)

    def confirm(self, evidence):
        """Consume normalized correlated evidence, not raw MQTT or RF frames.

        A future runtime adapter must authenticate the source and establish
        the correlation before invoking this method.
        """
        _require(type(evidence) is dict and evidence.get("model_id") == MODEL
                 and evidence.get("ieee_addr") == self.ieee_addr
                 and evidence.get("application_confirmed") is True and evidence.get("delivery") == "confirmed"
                 and type(evidence.get("generation")) is int and _uuid(evidence.get("operation_id")),
                 "application evidence required")
        op = self._active(evidence["operation_id"])
        if op["action"] in TEMPORAL_ACTIONS:
            return self._confirm_temporal(evidence, op)
        _require(set(evidence) == {"operation_id", "model_id", "ieee_addr", "generation", "action",
                   "group_id", "kind", "slot", "application_confirmed", "delivery"}
                 and type(evidence["group_id"]) is int, "invalid permanent evidence")
        _require(all(evidence[k] == op[k] for k in ("generation", "action", "group_id", "kind")),
                 "operation evidence mismatch")
        slot = evidence["slot"]
        if op["action"] == "group_delete":
            _require(type(slot) is int and slot == 999, "group deletion slot mismatch")
            prior = self.registry.data
            old_op = deepcopy(op)
            try:
                self.registry.retire_empty_group(op["profile_id"], owner_verified=True)
                op["state"] = "confirmed"
                self._validate()
            except BaseException:
                self.registry = GroupRegistry(self.ieee_addr, prior)
                op.clear()
                op.update(old_op)
                raise
            return deepcopy(op)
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
