"""HA-side metadata correlation for managed LC0001 controls.

Z2M owns the durable authorization and secret. This projection is volatile,
not a cache of permission to bypass the driver's checks or proof of bolt state.
"""
from datetime import datetime
import re

from .operation_contract import matches_result

AUTH_OPERATIONS = frozenset({"authorization.inspect", "authorization.register",
    "authorization.adopt", "authorization.renew", "authorization.recover",
    "authorization.resume", "remote.lock", "remote.unlock"})
CONTROL_OPERATIONS = AUTH_OPERATIONS | {"volume.set", "clock.sync"}
_LOCAL = {"authorization.inspect", "authorization.adopt", "authorization.resume"}
_COMMON = {"version","model_id","ieee_addr","operation_id","operation","event","observed_at"}
_STATUS = {"state","expires_at","registration_operation_id","control_operation_id"}
_STATUS_EVENTS = {
    "authorization.inspect": {"status"},
    "authorization.adopt": {"legacy_authorization_adopted"},
    "authorization.resume": {"owner_reviewed_control_no_tx"},
    "authorization.register": {"registration_confirmed","registration_requires_review"},
    "authorization.renew": {"registration_confirmed","registration_requires_review"},
    "authorization.recover": {"registration_confirmed","registration_requires_review"},
    "remote.lock": {"remote_refused_requires_review"},
    "remote.unlock": {"remote_refused_requires_review"},
}


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{32}", value) is not None


def _valid_status(row):
    state, end, reg, control = (row[k] for k in ("state","expires_at","registration_operation_id","control_operation_id"))
    if state == "unregistered":
        return end is None and reg is None and control is None
    return (state in ("registered","expired","pending","control_pending","review_required")
            and type(end) is int and 1577836800 <= end <= 4102444800
            and _id(reg) and (control is None or _id(control))
            and (state != "control_pending" or control is not None))


class ManagedControls:
    def __init__(self):
        self.job = None
        self.status = None
        self.status_ticket = None
        self.status_until = 0
        self.quiet_until = 0

    def invalidate(self):
        self.status = None
        self.status_ticket = None
        self.status_until = 0
        # Keep the quiet period even if MQTT changes mid-flight.
        self.job = None

    def idle(self, now):
        return now >= self.quiet_until

    def current_status(self, ticket, now):
        if self.status_ticket != ticket or now >= self.status_until or self.status is None:
            return None
        row = dict(self.status)
        if row["state"] == "registered" and now >= row["expires_at"] * 1000:
            row["state"] = "expired"
        return row

    def require_operation(self, request, ticket, now):
        operation = request["operation"]
        if operation not in CONTROL_OPERATIONS or not self.idle(now):
            raise ValueError("Control operation unavailable")
        if operation == "authorization.inspect" or operation not in AUTH_OPERATIONS:
            return
        row = self.current_status(ticket, now)
        if row is None:
            raise ValueError("Inspect current authorization first")
        state = row["state"]
        if operation in ("authorization.register", "authorization.adopt"):
            valid = state == "unregistered"
        elif operation in ("authorization.renew", "remote.lock", "remote.unlock"):
            valid = state == "registered"
            if operation == "authorization.renew" and "expected_operation_id" in request["parameters"]:
                valid = valid and row["registration_operation_id"] == request["parameters"]["expected_operation_id"]
        elif operation == "authorization.resume":
            valid = (state == "control_pending" and row["expires_at"] * 1000 > now
                     and request["parameters"]["expected_operation_id"] == row["control_operation_id"])
        else:
            valid = (state in ("expired","pending","control_pending","review_required")
                     and request["parameters"]["expected_operation_id"] == row["registration_operation_id"])
        if not valid:
            raise ValueError("Authorization state requires explicit review")

    def start(self, request, ticket, now):
        self.require_operation(request, ticket, now)
        # Local operations also need a bounded reply window. All RF commands
        # leave a conservative quiet period (15s envelope + 45s Z2M guard).
        self.quiet_until = now + (15000 if request["operation"] in _LOCAL else 60000)
        self.status = None
        self.status_ticket = None
        self.job = {"request": request, "ticket": ticket, "sent_at": now,
                    "state":"submitted_unconfirmed","delivery":None,"terminal":False}

    def _matches(self, ticket, now):
        job = self.job
        return job if job and ticket == job["ticket"] and job["sent_at"] <= now < self.quiet_until else None

    def result(self, payload, ticket, now):
        job = self._matches(ticket, now)
        if not job or not matches_result(payload, job["request"]):
            return
        if payload["delivery"] is not None:
            job["delivery"] = payload["delivery"]
        if not job["terminal"] and payload["submission"] == "unknown":
            job["state"] = "uncertain"

    def authorization(self, payload, ticket, now):
        job = self._matches(ticket, now)
        if not job or job["terminal"]:
            return
        req = job["request"]
        op, event = req["operation"], payload.get("event")
        if (op not in AUTH_OPERATIONS or type(payload.get("version")) is not int or payload["version"] != 1
                or payload.get("model_id") != "LC0001" or payload.get("ieee_addr") != ticket["ieee"]
                or payload.get("operation_id") != req["operation_id"] or payload.get("operation") != op
                or not isinstance(event, str)):
            return
        try:
            at = datetime.fromisoformat(payload["observed_at"].replace("Z","+00:00"))
            stamp = int(at.timestamp()*1000) if at.tzinfo else 0
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            return
        if not job["sent_at"]-2000 <= stamp <= now+2000:
            return
        if event in _STATUS_EVENTS.get(op, ()) and set(payload) == _COMMON | _STATUS:
            row = {k:payload[k] for k in _STATUS}
            if not _valid_status(row):
                return
            if event == "registration_confirmed" and (row["state"] != "registered"
                    or row["registration_operation_id"] != req["operation_id"]):
                return
            if event == "registration_requires_review" and (row["state"] != "review_required"
                    or row["registration_operation_id"] != req["operation_id"]):
                return
            if event == "remote_refused_requires_review" and (row["state"] != "review_required"
                    or row["control_operation_id"] != req["operation_id"]):
                return
            if event == "legacy_authorization_adopted" and (row["state"] != "registered"
                    or row["registration_operation_id"] != req["operation_id"]):
                return
            if event == "owner_reviewed_control_no_tx" and (row["state"] != "registered"
                    or row["control_operation_id"] != req["parameters"]["expected_operation_id"]):
                return
            self.status, self.status_ticket, self.status_until = row, ticket, now+120000
            job["state"], job["terminal"] = event, True
            # A matched read-only status is terminal: no RF was submitted.
            # Missing/invalid replies retain the original bounded quiet window.
            if op == "authorization.inspect":
                self.quiet_until = now
        elif (op in ("remote.lock","remote.unlock") and event == "remote_application_accepted"
              and set(payload) == _COMMON | {"physical_confirmed"} and payload["physical_confirmed"] is False):
            job["state"], job["terminal"] = event, True
            # Control completion is not a new inspect result. Require a fresh
            # inspect before another remote action, and never infer position.
        elif event == "storage_requires_review" and set(payload) == _COMMON:
            job["state"], job["terminal"] = "storage_requires_review", True

    def snapshot(self, ticket, now):
        row = self.current_status(ticket, now)
        job = self.job
        result = {"authorization": row, "busy": not self.idle(now), "operation": None}
        if job and ticket == job["ticket"]:
            req = job["request"]
            state = job["state"]
            if not job["terminal"] and self.idle(now):
                state = "requires_review"
            result["operation"] = {"operation_id":req["operation_id"],"operation":req["operation"],
                "state":state,"delivery":job["delivery"],"physical_confirmed":False}
        return result
