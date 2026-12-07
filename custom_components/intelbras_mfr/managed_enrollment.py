"""Bounded live enrollment observations; never credential application evidence."""
from copy import deepcopy

READINGS = {"bio": 3, "pin": 2, "rfid": 1}
_COMMON = {"version", "operation_id", "model_id", "ieee_addr", "generation",
           "group_id", "kind", "event", "application_confirmed"}
_CANCEL_PHASES = {"cancel_submitting": 1, "cancel_transport_accepted": 2,
                  "cancel_reply_correlated": 3}


class EnrollmentObservation:
    """One process-local enrollment, bound to its original MQTT route ticket."""

    def __init__(self, op, ticket, now_ms):
        self.operation_id = op["operation_id"]
        self.ticket = deepcopy(ticket)
        self.until = now_ms + 120000
        self.kind = op["kind"]
        self.expected = READINGS[self.kind]
        self.slot = None
        self.readings = 0
        self.last_reading = None
        self.terminal = None
        self.detail = None
        self.cancel_phase = 0

    def matches(self, op, ticket, now_ms):
        return (op is not None and op["operation_id"] == self.operation_id
                and op["action"] == "enroll" and op["state"] == "uncertain"
                and ticket == self.ticket and now_ms < self.until)

    def observe(self, payload, op, ieee):
        if (type(payload.get("version")) is not int or payload["version"] != 1
                or payload.get("model_id") != "LC0001" or payload.get("ieee_addr") != ieee
                or type(payload.get("generation")) is not int
                or type(payload.get("group_id")) is not int
                or any(payload.get(k) != op[k] for k in ("operation_id", "generation", "group_id", "kind"))
                or payload.get("application_confirmed") is not False):
            return False
        event = payload.get("event")
        if event == "enrollment_observed":
            if set(payload) != _COMMON | {"stage", "slot_ref", "progress", "detail"}:
                return False
            stage, slot, progress, detail = (payload[k] for k in ("stage", "slot_ref", "progress", "detail"))
            if (any(type(v) is not int for v in (stage, slot, progress, detail))
                    or not 1 <= slot <= 998 or not 0 <= progress <= 255 or not 0 <= detail <= 255):
                return False
            if stage == 0:
                if detail != 0 or progress != self.expected or self.terminal is not None:
                    return False
                if self.slot is None:
                    self.slot = slot
                return self.slot == slot
            if self.slot != slot or self.terminal is not None:
                return False
            if stage == 0xfc and detail in (0, 1) and 0 <= progress <= self.expected:
                if progress < self.readings:
                    return False
                self.last_reading = "accepted" if detail == 0 else "rejected"
                if detail == 0:
                    self.readings = max(self.readings, progress)
                return True
            if stage == 0xfd:
                self.terminal, self.detail = "terminated_requires_review", detail
                return True
            if stage == 0xff and detail == 0:
                self.terminal = "awaiting_application_evidence"
                return True
            return False
        if event == "enrollment_terminated_requires_review":
            if (set(payload) != _COMMON | {"stage", "detail"}
                    or type(payload["stage"]) is not int or payload["stage"] != 0xfd
                    or type(payload["detail"]) is not int or not 0 <= payload["detail"] <= 255
                    or self.slot is None or self.terminal == "awaiting_application_evidence"):
                return False
            self.terminal, self.detail = "terminated_requires_review", payload["detail"]
            return True
        if isinstance(event, str) and event in _CANCEL_PHASES:
            extra = {"cancel_id", "requires_review"} if event == "cancel_reply_correlated" else {"cancel_id"}
            if (set(payload) != _COMMON | extra or not op.get("cancel_id")
                    or payload["cancel_id"] != op["cancel_id"]
                    or (event == "cancel_reply_correlated" and payload["requires_review"] is not True)):
                return False
            self.cancel_phase = max(self.cancel_phase, _CANCEL_PHASES[event])
            return True
        return False

    def can_cancel(self, op):
        return (self.slot is not None and self.terminal is None
                and not op.get("cancel_id"))

    def snapshot(self, op):
        phase = self.terminal
        if phase is None:
            if self.cancel_phase == 3:
                phase = "cancel_reply_requires_review"
            elif op.get("cancel_id"):
                phase = "cancel_requested"
            else:
                phase = "reading" if self.slot is not None else "awaiting_start"
        return {"operation_id": self.operation_id, "kind": self.kind, "state": phase,
                "expected_readings": self.expected, "observed_readings": self.readings,
                "last_reading": self.last_reading, "detail": self.detail,
                "cancel_available": self.can_cancel(op), "application_confirmed": False}
