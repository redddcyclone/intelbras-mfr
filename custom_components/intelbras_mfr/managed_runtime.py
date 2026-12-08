"""LC0001 HA runtime composition and serialized credential MQTT I/O.

Internal entry runtime, not a public service or a second integration.
MQTT ACLs must restrict administrative writers and evidence publishers.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time

from .credential_bridge import commit_evidence, mailbox_request, reserved_request, missing_mailbox_request
from .operation_contract import mqtt_payload, matches_result, build_request
from .managed_controls import ManagedControls, CONTROL_OPERATIONS
from .telemetry import ManagedTelemetry
from .managed_enrollment import EnrollmentObservation, READINGS
from .reset_bridge import commit_reset_evidence, require_reconciled, reset_request

_LOGGER = logging.getLogger(__name__)
_RESERVATIONS = frozenset({
    "reserve_enroll", "reserve_delete", "reserve_group_delete",
    "reserve_temporal_create", "reserve_temporal_edit", "reserve_temporal_delete",
})
_EVIDENCE = "credential_evidence_v1"
_RESET_EVIDENCE = "registry_reset_evidence_v1"
_RESULT = "operation_result_v1"
_PROGRESS = "credential_progress_v1"
_PIN_SEALED = "pin_sealed_v1"
_AUTH_STATUS = "remote_authorization_status"
_LOCAL_ACTION = {"confirmed": "credential.ack", "reviewed_no_effect": "credential.review",
                 "reviewed_inactive": "credential.review_expired"}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


class ManagedCredentialRuntime:
    """Bind one verified registry to a live MQTT route.

    All methods are called on the HA event loop. No startup publish, no RF
    retry, no user-provided evidence or arbitrary v1 command service.
    """
    def __init__(self, hass, persistence, router, *, subscribe, publish,
                 allow_transmit, now_ms=None, native_authorize=None, auto_renew=None):
        if (persistence.model_id != "LC0001" or router.model_id != "LC0001"
                or router.bound_ieee != persistence.ieee_addr or persistence.fault
                or persistence.committed is None):
            raise ValueError("Managed runtime binding mismatch")
        self.hass = hass
        self.persistence = persistence
        self.router = router
        self._subscribe = subscribe
        self._publish = publish
        self._allow_transmit = allow_transmit
        self._native_authorize = native_authorize
        self._now = now_ms or (lambda: time.time_ns() // 1_000_000)
        self._lock = asyncio.Lock()
        self._started_at = self._now() // 1000
        self._local_requests = {}
        self._enrollment = None
        self._pin_job = None
        self.controls = ManagedControls()
        self._auto_renew = auto_renew
        self._renewal_task = None
        self._inspect_after = self._now() + 30000
        import secrets
        self._control_form_secret = secrets.token_bytes(32)
        self.native = ManagedTelemetry(router, lambda: self._now())
        self.native.data.update(lock=self._lock, managed_runtime=self)
        from .account_link import AccountLinkForm
        self.account_form = AccountLinkForm(hass, self.native.data, None)
        self._identity_snapshot = persistence.committed
        self._identity_since = self._now()
        self._identity_listeners = getattr(persistence, "group_commit_listeners", None)
        if self._identity_listeners is not None:
            self._identity_listeners.add(self._identity_changed)
        self._alert_lock = asyncio.Lock()
        self._inventory_lock = asyncio.Lock()
        self._state_unsub = None
        self._state_topic = None
        self._state_token = None
        self._native_pending = None
        self._unsubs = []
        self._started = False
        self._closed = False

    def _identity_changed(self):
        self._identity_snapshot = self.persistence.committed
        self._identity_since = self._now()
        # Same local refresh event as the CBC cards; no inventory in the bus.
        if self._started and not self._closed:
            try:
                self.hass.bus.async_fire("intelbras_mfr_projection_changed")
            except Exception:
                _LOGGER.warning("MFR: managed projection refresh unavailable")

    def _identity_inventory(self, observed_at, now):
        # No attribution across uncertain registry mutations, reset, or a
        # delayed event older than the current committed snapshot.
        from .access_classifier import parse_time
        data = self.persistence.committed
        if data is not self._identity_snapshot:
            # Also fail closed if the listener was absent or failed.
            self._identity_changed()
            return None
        at = parse_time(observed_at)
        if (self.persistence.fault or at is None
                or int(at.timestamp()*1000) <= max(self._identity_since, self.native.live_since) + 2000):
            return None
        try:
            require_reconciled(data, now)
        except ValueError:
            return None
        op = self._latest_operation()
        if (data.get("inactive_review") is not None or
                op and (op["state"] not in _LOCAL_ACTION or op.get("mailbox_reconciled") is not True)):
            return None
        return data

    def topic(self, channel):
        return f"{self.router.base_topic}/intelbras_mfr/{channel}"

    async def start(self):
        if self._closed or self._started or self._unsubs:
            raise ValueError("Runtime already started or closed")
        try:
            for channel, handler in (
                (self.router.bridge_devices_topic, self._inventory),
                (self.router.bridge_state_topic, self._bridge_state),
                (self.topic(_EVIDENCE), self._credential_evidence),
                (self.topic(_RESET_EVIDENCE), self._reset_evidence),
                (self.topic(_RESULT), self._operation_result),
                (self.topic(_PROGRESS), self._enrollment_progress),
                (self.topic(_PIN_SEALED), self._pin_response),
                (self.topic(_AUTH_STATUS), self._authorization_status),
                (self.topic("events"), self._native_event),
                (self.topic("access_recovery"), self._recover_access),
                (self.topic("volume_reported"), self._native_volume),
                (self.topic("mfr7000_clock_trial"), self._native_clock),
                (self.topic("mfr7000_observation"), self._native_failure),
            ):
                self._unsubs.append(await self._subscribe(channel, handler, qos=1))
            self._started = True
            if self._auto_renew is not None:
                self._renewal_task = asyncio.create_task(self._renewal_loop())
        except BaseException:
            await self.close()
            raise

    async def close(self):
        self._closed = True
        self._started = False
        task, self._renewal_task = self._renewal_task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if self._identity_listeners is not None:
            self._identity_listeners.discard(self._identity_changed)
        for unsubscribe in self._unsubs:
            unsubscribe()
        self._unsubs.clear()
        self._local_requests.clear()
        self.native.data.pop("remote_access_intents", None)
        self._enrollment = None
        self._drop_pin_job()
        self.native.notify()
        async with self._inventory_lock:
            self._remove_state_subscription()
        async with self._alert_lock:
            for key in ("alert_preferences", "notification_audit"):
                component = self.native.data.get(key)
                if component is not None:
                    await component.close()
        # Drain any mutation already in progress before the entry can reload.
        async with self._lock:
            pass

    def _reset_alert_baseline(self):
        security = self.native.data.get("security")
        if security is not None:
            security.disconnected()

    def _remove_state_subscription(self):
        self._state_token = None
        self._state_topic = None
        if self._state_unsub is not None:
            self._state_unsub()
            self._state_unsub = None

    async def _inventory(self, msg):
        async with self._inventory_lock:
            if self._closed or msg.topic != self.router.bridge_devices_topic:
                return
            before = self.router.transport_generation
            self.router.update(msg.payload)
            if before != self.router.transport_generation:
                self.controls.invalidate()
                self.native.route_changed(inventory=True)
                self._reset_alert_baseline()
            self._invalidate_pin_route()
            topic = (f"{self.router.base_topic}/{self.router.friendly_name}"
                     if self.router.ready else None)
            if topic == self._state_topic and self._state_unsub is not None:
                return
            self._remove_state_subscription()
            if topic is None:
                return
            token = object()
            self._state_topic, self._state_token = topic, token

            async def on_state(message):
                if (self._closed or self._state_token is not token
                        or message.topic != topic or not self.router.ready):
                    return
                try:
                    raw = message.payload
                    if isinstance(raw, str) and len(raw) <= 64000:
                        payload = json.loads(raw, object_pairs_hook=_unique_object)
                        self.native.snapshot(payload)
                        # Native Z2M device snapshots, not proprietary battery candidates.
                        # Retained snapshots never establish an alert baseline.
                        from .telemetry import sanitize_telemetry
                        battery = sanitize_telemetry(payload, model_id="LC0001").get("battery")
                        if battery is not None and getattr(message, "retain", None) is False:
                            async with self._alert_lock:
                                security = self.native.data.get("security")
                                if (not self._closed and self.native_available()
                                        and self._state_token is token and security is not None):
                                    await security.battery_reading(self.router.ieee, battery)
                except (ValueError, TypeError, RecursionError):
                    return

            try:
                self._state_unsub = await self._subscribe(topic, on_state, qos=1)
            except Exception:
                self._remove_state_subscription()
                _LOGGER.warning("MFR: native device-state subscription unavailable")

    async def _bridge_state(self, msg):
        if not self._closed and msg.topic == self.router.bridge_state_topic:
            if self.router.update_bridge_state(msg.payload):
                self.controls.invalidate()
                self.native.route_changed()
                self._reset_alert_baseline()
            self._invalidate_pin_route()

    def broker_state(self, connected):
        if not self._closed:
            if self.router.update_broker_state(connected):
                self.controls.invalidate()
                self.native.route_changed()
                self._reset_alert_baseline()
            self._invalidate_pin_route()

    async def _native_event(self, msg):
        if not self._started or self._closed:
            return
        try:
            payload = self._decode(msg, "events")
            method = self.native.event(payload, emit_access=False)
            if method is not None:
                from datetime import datetime, timezone
                from .access_classifier import managed_access_projection
                generation = self.router.transport_generation
                now = self._now()
                received = datetime.fromtimestamp(now/1000, timezone.utc)
                async with self._lock:
                    if not self.native_available() or self.router.transport_generation != generation:
                        return
                    inventory = self._identity_inventory(payload["observed_at"], now)
                    key, event = managed_access_projection(payload, self.router.ieee, now=received,
                                                           inventory=inventory)
                    from .access_history import assignment_context
                    assignment_snapshot = assignment_context(self.native.data) if inventory is not None else None
                    from .account_link import managed_linked_account, eligible
                    from .remote_access import actor_for
                    account_id = (actor_for(self.native.data, payload, now=received)
                                  if method == "remote" else managed_linked_account(inventory, event))
                    account_name = ""
                    if account_id:
                        try:
                            user = await self.hass.auth.async_get_user(account_id)
                            if eligible(user) and user.id == account_id:
                                account_name = user.name or "Sem nome"
                        except Exception:
                            _LOGGER.warning("MFR: managed access account lookup unavailable")
                async with self._alert_lock:
                    if not self.native_available() or self.router.transport_generation != generation:
                        return
                    history = self.native.data.get("access_history")
                    if history is not None:
                        inserted = await history.append_once(event, key, account_name=account_name,
                                                             assignment_snapshot=assignment_snapshot)
                        if inserted is False:
                            return
                    if not self.native_available() or self.router.transport_generation != generation:
                        return
                    # As with CBC, a journal fault must not suppress live
                    # access automations. Persistent dedup is then unavailable.
                    self.native.publish_access(method)
                    audit = self.native.data.get("notification_audit")
                    if audit is not None:
                        if event["emergency_credential"]:
                            await audit.managed_access(self.router.ieee, method, payload["observed_at"],
                                                       emergency_event=event, event_key=key)
                        else:
                            await audit.managed_access(self.router.ieee, method, payload["observed_at"])
        except (ValueError, TypeError, KeyError, RecursionError):
            return

    async def _recover_access(self, msg):
        """Recover history only. No live notifications or registry mutations."""
        from datetime import datetime, timezone
        from .access_classifier import managed_access_projection
        if not self.native_available() or not self.hass.is_running:
            return
        try:
            envelope = self._decode(msg, "access_recovery")
            if set(envelope) != {"model_id", "event"} or envelope["model_id"] != "LC0001":
                return
            raw = envelope["event"]
            ieee = self.router.ieee
            generation = self.router.transport_generation
            key, event = managed_access_projection(raw, ieee,
                now=datetime.fromtimestamp(self._now()/1000, timezone.utc), recovery=True)
            async with self._alert_lock:
                def current():
                    return (self.native_available() and self.hass.is_running
                            and self.router.ieee == ieee
                            and self.router.transport_generation == generation)
                history = self.native.data.get("access_history")
                if not current() or history is None:
                    return
                # A duplicate is also durable evidence. None is a storage
                # failure or unavailable journal, never an ACK.
                inserted = await history.append_once(event, key)
                if inserted is None or not current():
                    return
                # Read-only acknowledgement, not a device /set command.
                # Intentionally independent of the radio transmission opt-in.
                await asyncio.wait_for(self._publish(self.topic("access_ack"),
                    json.dumps(envelope, separators=(",", ":")), qos=1, retain=False), timeout=3)
        except (ValueError, TypeError, KeyError, RecursionError):
            return
        except Exception:
            _LOGGER.warning("MFR: managed access recovery or receipt unavailable")

    async def _native_volume(self, msg):
        if not self._started or self._closed:
            return
        try:
            self.native.volume(self._decode(msg, "volume_reported"))
        except (ValueError, TypeError, KeyError, RecursionError):
            return

    async def _native_clock(self, msg):
        if not self.native_available():
            return
        try:
            require_reconciled(self.persistence.committed, self._now())
            self.native.clock(self._decode(msg, "mfr7000_clock_trial"))
        except (ValueError, TypeError, KeyError, RecursionError):
            return

    async def _native_failure(self, msg):
        if not self.native_available():
            return
        try:
            method = self.native.failure(self._decode(msg, "mfr7000_observation"))
            generation = self.router.transport_generation
            if method is not None:
                async with self._alert_lock:
                    security = self.native.data.get("security")
                    if (self.native_available() and self.router.transport_generation == generation
                            and security is not None):
                        await security.incorrect_credential(self.router.ieee, method)
        except (ValueError, TypeError, KeyError, RecursionError):
            return

    def native_available(self):
        return self._started and not self._closed and self.native.available()

    def _ticket(self, *, transmit):
        if (not self._started or self._closed or self.persistence.fault
                or self.router.model_id != "LC0001"
                or self.router.broker_connected is not True):
            raise ValueError("Managed runtime unavailable")
        ticket = self.router.require_ticket()
        if ticket["ieee"] != self.persistence.ieee_addr:
            raise ValueError("Managed runtime target changed")
        if transmit and (not self.hass.is_running or self._allow_transmit() is not True):
            raise ValueError("Transmission disabled")
        return ticket

    async def _admin(self, user_id):
        user = await self.hass.auth.async_get_user(user_id) if user_id else None
        if user is None or not user.is_active or not user.is_admin:
            raise ValueError("Identified active administrator required")

    async def _send(self, request, ticket):
        if request["operation"] not in ("registry.reset_reconcile", "registry.reset_result"):
            require_reconciled(self.persistence.committed, self._now())
            if self.persistence.committed.get("inactive_review") and request["operation"] != "credential.inactive":
                raise ValueError("Inactivity cleanup requires reconciliation")
        if self._ticket(transmit=True) != ticket:
            raise ValueError("MQTT route changed")
        if request["expires_at"] <= self._now():
            raise ValueError("Request expired before publish")
        if request["target"] != {"ieee_addr": ticket["ieee"], "model_id": "LC0001"}:
            raise ValueError("Request target mismatch")
        await asyncio.wait_for(self._publish(
            ticket["topic"], json.dumps(mqtt_payload(request), separators=(",", ":")),
            qos=1, retain=False), timeout=3)

    def _drop_pin_job(self):
        job = self._pin_job
        self._pin_job = None
        if job:
            job["challenge"].close()
            if not job["reply"].done():
                job["reply"].cancel()

    def _invalidate_pin_route(self):
        if self._pin_job:
            try:
                valid = self._ticket(transmit=True) == self._pin_job["ticket"]
            except ValueError:
                valid = False
            if not valid:
                self._drop_pin_job()

    async def _pin_response(self, msg):
        # Store only ciphertext. Decrypt in the original private request task,
        # after rechecking its principal and registry; never in an MQTT event.
        try:
            job = self._pin_job
            if not job or job["reply"].done() or self._ticket(transmit=True) != job["ticket"]:
                return
            parsed = self._decode(msg, _PIN_SEALED)
            req = job["challenge"].request
            if (set(parsed) != {"version", "operation_id", "target", "expires_at", "ciphertext"}
                    or type(parsed["version"]) is not int or parsed["version"] != 1
                    or any(parsed[k] != req[k] for k in ("operation_id", "target", "expires_at"))
                    or self._now() >= req["expires_at"]):
                return
            job["reply"].set_result(parsed)
        except (ValueError, KeyError, TypeError, RecursionError):
            return

    async def reveal_pin_for_browser(self, user_id, record_id, public_key):
        """One private websocket challenge; never return a plaintext PIN."""
        from functools import partial
        from .pin_reveal import PendingPinReveal, browser_public_key, seal_for_browser

        job = None
        challenge = None
        try:
            async with asyncio.timeout(10):
                async with self._lock:
                    await self._admin(user_id)
                    ticket = self._ticket(transmit=True)
                    self._require_idle_mailbox()
                    if self._pin_job is not None:
                        raise ValueError("Another PIN request is active")
                    key = browser_public_key(public_key)
                    # RSA generation is blocking; use the HA executor.
                    challenge = await self.hass.async_add_executor_job(partial(
                        PendingPinReveal, self.persistence, record_id,
                        principal_id=user_id, authorized_admin=True, now_ms=self._now()))
                    await self._admin(user_id)
                    if self._ticket(transmit=True) != ticket:
                        raise ValueError("MQTT route changed")
                    request = challenge.request
                    job = {"challenge": challenge, "ticket": ticket,
                           "reply": asyncio.get_running_loop().create_future()}
                    self._pin_job = job
                    await self._send(request, ticket)
                payload = await job["reply"]
                async with self._lock:
                    await self._admin(user_id)
                    if self._pin_job is not job or self._ticket(transmit=True) != ticket:
                        raise ValueError("PIN request invalidated")
                    self._require_idle_mailbox()
                    pin = challenge.consume(self.persistence, payload, principal_id=user_id,
                        authorized_admin=True, trusted_live_message=True, now_ms=self._now())
                    try:
                        return seal_for_browser(key, pin, record_id=record_id,
                                                request_id=request["operation_id"])
                    finally:
                        del pin
        finally:
            if job is not None and self._pin_job is job:
                self._drop_pin_job()
            if challenge is not None:
                challenge.close()

    async def reserve_and_send(self, user_id, method, *args, owner_confirmed=False, expected_owner=None, expected_generation=None,
                               expected_schedule_zone=None, expected_temporal_profile=None,
                               expected_credential=None, **kwargs):
        """Only a new durable reservation can originate a radio operation.

        Mark uncertain BEFORE publishing, including if HA dies before publish.
        Existing reservations can only be inspected/reviewed, never dispatched.
        """
        if method not in _RESERVATIONS or owner_confirmed is not True:
            raise ValueError("Explicit administrative operation required")
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            self._require_idle_mailbox()
            if expected_generation is not None and (type(expected_generation) is not int or
                    expected_generation != self.persistence.committed["registry"]["generation"]):
                raise ValueError("Generation changed")
            if expected_schedule_zone is not None:
                if method not in ("reserve_temporal_create", "reserve_temporal_edit"):
                    raise ValueError("Unexpected schedule")
                if self._temporal_schedule_zone() != expected_schedule_zone:
                    raise ValueError("Clock zone unavailable or changed")
                if method == "reserve_temporal_create":
                    start = args[2]["start"]
                    if not 30 <= start - self._now()//1000 <= 600:
                        raise ValueError("Schedule start outside validated window")
            if expected_temporal_profile is not None:
                from .group_registry_state import GroupRegistryState
                if method != "reserve_temporal_edit" or not args:
                    raise ValueError("Unexpected schedule edit")
                state = GroupRegistryState(self.persistence.ieee_addr, self.persistence.committed)
                if state._effective_profile(args[0]) != expected_temporal_profile:
                    raise ValueError("Schedule changed")
            if expected_owner is not None:
                if method not in ("reserve_enroll", "reserve_group_delete") or not args:
                    raise ValueError("Unexpected person target")
                self._bound_person(args[0], *expected_owner)
            if expected_credential is not None:
                if method != "reserve_delete" or not args:
                    raise ValueError("Unexpected credential target")
                self._bound_credential(args[0], *expected_credential)
            self._drop_pin_job()
            op = await self.persistence.mutate_group(method, *args, **kwargs)
            request = reserved_request(self.persistence, op["operation_id"], now_ms=self._now())
            await self.persistence.mutate_group("mark_uncertain", op["operation_id"],
                                                dispatch_at=self._now() // 1000)
            await self._admin(user_id)
            if op["action"] == "enroll":
                self._enrollment = EnrollmentObservation(op, ticket, self._now())
            await self._send(request, ticket)
            return op["operation_id"]

    def _live_enrollment(self, op, ticket):
        observation = self._enrollment
        return observation if observation and observation.matches(op, ticket, self._now()) else None

    async def _enrollment_progress(self, msg):
        async with self._lock:
            try:
                ticket = self._ticket(transmit=False)
                op = self._latest_operation()
                observation = self._live_enrollment(op, ticket)
                if observation:
                    observation.observe(self._decode(msg, _PROGRESS), op, ticket["ieee"])
            except (ValueError, TypeError, KeyError, RecursionError):
                return

    async def enrollment_status(self, user_id, operation_id):
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault:
                raise ValueError("Managed registry unavailable")
            op = self._latest_operation()
            if not op or op["action"] != "enroll" or op["operation_id"] != operation_id:
                raise ValueError("Unknown current enrollment")
            return self._enrollment_snapshot(op)

    def _enrollment_snapshot(self, op):
        operation_id = op["operation_id"]
        try:
            ticket = self._ticket(transmit=False)
            observation = self._live_enrollment(op, ticket)
        except ValueError:
            observation = None
        if observation:
            result = observation.snapshot(op)
            result["cancel_available"] = (result["cancel_available"] and self.hass.is_running
                                          and self._allow_transmit() is True)
            return result
        return {"operation_id": operation_id, "kind": op["kind"],
                "state": op["state"] if op["state"] not in ("reserved", "uncertain") else "requires_review",
                "expected_readings": READINGS[op["kind"]], "observed_readings": None,
                "last_reading": None, "detail": None, "cancel_available": False,
                "application_confirmed": op["state"] == "confirmed"}

    async def cancel_enrollment(self, user_id, operation_id):
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            require_reconciled(self.persistence.committed, self._now())
            op = self._latest_operation()
            observation = self._live_enrollment(op, ticket)
            if (not observation or op["operation_id"] != operation_id
                    or not observation.can_cancel(op)):
                raise ValueError("Current observed enrollment required")
            request = mailbox_request(self.persistence, operation_id, now_ms=self._now(),
                                      action="credential.cancel")
            # Durable one-shot intent before sending CLOSE. A lost result or
            # restart requires owner review; never generate a replacement CLOSE.
            await self.persistence.mutate_group("reserve_enrollment_cancel", operation_id,
                cancel_id=request["operation_id"], at=self._now() // 1000)
            await self._admin(user_id)
            await self._send(request, ticket)
            return {"operation_id": operation_id, "state": "cancel_requested",
                    "application_confirmed": False}

    def _latest_operation(self):
        data = self.persistence.committed
        generation = data["registry"]["generation"]
        return next((op for op in reversed(data["operations"])
                     if op["generation"] == generation and op["action"] not in
                     ("factory_reset", "temporal_inactive")), None)

    def _require_idle_mailbox(self):
        require_reconciled(self.persistence.committed, self._now())
        if self.persistence.committed.get("inactive_review"):
            raise ValueError("Inactivity cleanup requires reconciliation")
        if not self.controls.idle(self._now()):
            raise ValueError("Control operation still in correlation window")
        op = self._latest_operation()
        if op and (op["state"] not in _LOCAL_ACTION or op.get("mailbox_reconciled") is not True):
            raise ValueError("Previous administrative operation requires reconciliation")

    def _write_readiness(self):
        """Read-only projection of the existing transmission/mailbox gates.

        Do not use this projection to authorize a write: actions revalidate
        their own tickets and interlocks. Never expose raw exception text.
        """
        try:
            self._ticket(transmit=True)
        except ValueError:
            if self._allow_transmit() is not True:
                return "transmission_disabled"
            return "communication_unavailable"
        try:
            self._require_idle_mailbox()
        except ValueError:
            return "operation_pending"
        return "ready"

    async def _renewal_loop(self):
        # Delay startup; never transmit merely from discovery or setup.
        while not self._closed:
            await asyncio.sleep(15)
            try:
                await self._renewal_tick()
            except Exception:
                # A failed publish is not a reason to retry a renewal.
                _LOGGER.warning("MFR: automatic authorization maintenance deferred")

    async def _renewal_tick(self):
        if self._auto_renew is None or self._auto_renew() is not True:
            return
        async with self._lock:
            now = self._now()
            if self._native_pending is not None or self._pin_job is not None:
                return
            try:
                ticket = self._ticket(transmit=True)
                self._require_idle_mailbox()
            except ValueError:
                return
            if any(r[0]["expires_at"] > now for r in self._local_requests.values()):
                return
            row = self.controls.current_status(ticket, now)
            if row is None:
                # Only inspection is rate-limited; a fresh correlated status
                # must be usable immediately for the renewal decision.
                if now < self._inspect_after:
                    return
                self._inspect_after = now + 30000
                request = build_request(model_id="LC0001", ieee_addr=ticket["ieee"],
                    operation="authorization.inspect", parameters={}, now_ms=now)
                self.controls.start(request, ticket, now)
                await self._send(request, ticket)
                return
            if row["state"] != "registered":
                self._inspect_after = max(self._inspect_after, now + 300000)
                return
            remaining = row["expires_at"] * 1000 - now
            # Match the hub's observed annual validity. Existing short
            # experimental records can be upgraded at the next opted-in cycle.
            if remaining > 7 * 86400000:
                # Far from expiry, avoid refreshing solely for maintenance.
                # Native commands obtain their own fresh status on demand.
                self._inspect_after = max(self._inspect_after, min(now + 6 * 3600000,
                    row["expires_at"] * 1000 - 7 * 86400000))
                return
            if remaining <= 60000:
                return
            registration = row["registration_operation_id"]
            attempt = self.persistence.committed.get("authorization_renewal_attempt")
            if attempt and attempt["registration_id"] == registration:
                return
            request = build_request(model_id="LC0001", ieee_addr=ticket["ieee"],
                operation="authorization.renew", parameters={"expected_operation_id":registration},
                now_ms=now)
            self.controls.require_operation(request, ticket, now)
            # Commit the attempt before any publish, even across HA restart.
            await self.persistence.mutate_group("reserve_authorization_renewal", registration,
                                               request["operation_id"], at=now//1000)
            current = self._now()
            if (self._auto_renew() is not True or self._ticket(transmit=True) != ticket
                    or request["expires_at"] <= current or self._native_pending is not None
                    or self._pin_job is not None):
                return
            self.controls.start(request, ticket, current)
            await self._send(request, ticket)

    async def control_request(self, user_id, operation, parameters, *, expected_ticket=None):
        """Administrative service boundary remains administrator-only."""
        return await self._control_request(operation, parameters, lambda: self._admin(user_id),
                                           expected_ticket=expected_ticket, account_id=user_id)

    async def _control_request(self, operation, parameters, authorize, *, expected_ticket=None, account_id=None, form_binding=None):
        if operation not in CONTROL_OPERATIONS:
            raise ValueError("Unsupported control operation")
        async with self._lock:
            await authorize()
            ticket = self._ticket(transmit=True)
            self._require_idle_mailbox()
            if expected_ticket is not None and expected_ticket != ticket:
                raise ValueError("MQTT route changed")
            if form_binding is not None:
                import hmac
                form = self._control_form(account_id, ticket)
                if (not isinstance(form_binding, str) or not hmac.compare_digest(form_binding, form["binding"])
                        or operation not in form["actions"]):
                    raise ValueError("Control form changed")
            request = build_request(model_id="LC0001", ieee_addr=ticket["ieee"],
                operation=operation, parameters=parameters, now_ms=self._now())
            self.controls.start(request, ticket, self._now())
            if operation == "remote.unlock":
                from datetime import datetime, timezone
                from .remote_access import remember
                remember(self.native.data, ticket, account_id,
                         datetime.fromtimestamp(self.controls.job["sent_at"]/1000, timezone.utc),
                         operation_id=request["operation_id"])
            self._drop_pin_job()
            await self._send(request, ticket)
            return {"operation_id":request["operation_id"],"state":"submitted_unconfirmed",
                    "physical_confirmed":False}

    async def _ensure_native_authorization(self, ticket, authorize):
        """Read local Z2M status on demand, never infer or retry RF."""
        if self.controls.current_status(ticket, self._now()) is not None:
            return
        # Only an already authorized native caller may initiate this read.
        # The eventual RF command rechecks authorization under its own lock.
        async with self._lock:
            await authorize()
            if self._ticket(transmit=True) != ticket:
                raise ValueError("MQTT route changed")
            now = self._now()
            if self.controls.current_status(ticket, now) is not None:
                return
            self._require_idle_mailbox()
            request = build_request(model_id="LC0001", ieee_addr=ticket["ieee"],
                operation="authorization.inspect", parameters={}, now_ms=now)
            self.controls.start(request, ticket, now)
            reply = asyncio.get_running_loop().create_future()
            def observe_status():
                if reply.done():
                    return
                try:
                    if self._ticket(transmit=True) != ticket:
                        raise ValueError()
                    job = self.controls.job
                    if not job or job["request"]["operation_id"] != request["operation_id"]:
                        raise ValueError()
                    if job["terminal"]:
                        row = self.controls.current_status(ticket, self._now())
                        reply.set_result(bool(row and row["state"] == "registered"))
                except ValueError:
                    reply.set_result(False)
            self.native.data["listeners"].add(observe_status)
            try:
                await self._send(request, ticket)
            except BaseException:
                self.native.data["listeners"].discard(observe_status)
                reply.cancel()
                raise
        try:
            observe_status()
            if not await asyncio.wait_for(reply, 5):
                raise ValueError("Remote authorization requires review")
        finally:
            self.native.data["listeners"].discard(observe_status)
            if not reply.done():
                reply.cancel()

    async def native_position_request(self, user_id, expected):
        """The shared LockEntity waits for application AND fresh position evidence."""
        if expected not in ("locked", "unlocked") or self._native_pending is not None:
            raise ValueError("Native lock unavailable or busy")
        ticket = self._ticket(transmit=True)
        previous = self.native.position_at
        pending = asyncio.get_running_loop().create_future()
        self._native_pending = pending
        operation = "remote.lock" if expected == "locked" else "remote.unlock"
        request_id = None

        def observe():
            if pending.done():
                return
            try:
                if self._ticket(transmit=True) != ticket:
                    raise ValueError()
            except ValueError:
                pending.set_result("unavailable")
                return
            job = self.controls.job
            if not request_id or not job or job["request"]["operation_id"] != request_id:
                return
            if job["state"] in ("remote_refused_requires_review","storage_requires_review"):
                pending.set_result("refused")
                return
            stamp = self.native.position_at
            if (job["state"] == "remote_application_accepted" and stamp is not None
                    and (previous is None or stamp > previous) and stamp >= job["sent_at"]
                    and self.native.data["lock_state_source"] == "mqtt_report"
                    and self.native.data["lock_state"] == expected):
                pending.set_result(expected)

        self.native.data["listeners"].add(observe)
        try:
            authorize = (lambda: self._native_authorize(user_id)) if self._native_authorize is not None else (lambda: self._admin(user_id))
            await self._ensure_native_authorization(ticket, authorize)
            result = await self._control_request(operation, {}, authorize, expected_ticket=ticket,
                account_id=getattr(user_id, "user_id", user_id if isinstance(user_id, str) else None))
            request_id = result["operation_id"]
            observe()
            result = await asyncio.wait_for(pending, 15)
            if result != expected:
                raise ValueError("Native lock position unconfirmed")
        finally:
            self.native.data["listeners"].discard(observe)
            if not pending.done():
                pending.cancel()
            self._native_pending = None

    def _control_form(self, user_id, ticket):
        import hashlib
        import hmac
        now = self._now()
        state = self.controls.snapshot(ticket, now)
        readiness = self._write_readiness()
        ready = readiness == "ready"
        if ready:
            try:
                ready = self._ticket(transmit=True) == ticket
            except ValueError:
                ready = False
            if not ready:
                readiness = "communication_unavailable"
        auth = state["authorization"]
        actions = []
        if ready:
            actions = ["volume.set", "authorization.inspect"]
            if auth:
                status = auth["state"]
                if status == "unregistered":
                    actions += ["authorization.register", "authorization.adopt"]
                elif status == "registered":
                    actions += ["authorization.renew"]
                elif status in ("expired", "pending", "control_pending", "review_required"):
                    actions += ["authorization.recover"]
                    if (status == "control_pending" and auth["expires_at"]*1000 > now
                            and auth["control_operation_id"]):
                        actions += ["authorization.resume"]
        level = self.native.data["telemetry"].get("mfr_volume_reported")
        if type(level) is not int or not 0 <= level <= 3:
            level = None
        job = self.controls.job
        operation = state["operation"]
        volume_confirmed = bool(operation and job and operation["operation"] == "volume.set"
            and operation["delivery"] == "confirmed" and self.native.volume_at is not None
            and job["sent_at"] <= self.native.volume_at < self.controls.quiet_until
            and level == job["request"]["parameters"]["level"])
        body = {"model_id":"LC0001","reported_volume":level,"volume_at":self.native.volume_at,
                "volume_confirmed":volume_confirmed,"authorization":auth,"operation":operation,
                "automatic_renewal": self._auto_renew is not None and self._auto_renew() is True,
                "actions":actions,"busy":state["busy"],"readiness":readiness,"transmitted":False}
        binding = hmac.new(self._control_form_secret,
            json.dumps([user_id,ticket,self.persistence.committed["registry"]["generation"],body],
                       sort_keys=True,separators=(",",":")).encode(),hashlib.sha256).hexdigest()
        return body | {"binding":binding}

    async def control_form(self, user_id):
        async with self._lock:
            await self._admin(user_id)
            return self._control_form(user_id,self._ticket(transmit=False))

    async def apply_control_form(self, user_id, operation, parameters, binding):
        if operation not in ("volume.set","authorization.inspect","authorization.register",
                "authorization.adopt","authorization.renew","authorization.recover","authorization.resume"):
            raise ValueError("Unsupported settings action")
        return await self._control_request(operation, parameters, lambda: self._admin(user_id),
                                           account_id=user_id, form_binding=binding)

    async def control_status(self, user_id):
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=False)
            return self.controls.snapshot(ticket, self._now())

    async def _authorization_status(self, msg):
        async with self._lock:
            try:
                ticket = self._ticket(transmit=False)
                self.controls.authorization(self._decode(msg, _AUTH_STATUS), ticket, self._now())
                self.native.notify()
            except (ValueError,TypeError,KeyError,RecursionError):
                return

    async def _send_local(self, request, ticket, op):
        # Correlate only local completion results from our own fresh request.
        # Keep bounded volatile IDs; after restart repeat only the local action.
        now = self._now()
        self._local_requests = {k:v for k,v in self._local_requests.items() if v[0]["expires_at"] > now}
        if len(self._local_requests) >= 32:
            raise ValueError("Too many outstanding local requests")
        self._local_requests[request["operation_id"]] = (request, op["operation_id"], op["generation"], ticket)
        await self._send(request, ticket)

    async def _operation_result(self, msg):
        async with self._lock:
            try:
                ticket = self._ticket(transmit=False)
                result = self._decode(msg, _RESULT)
                self.controls.result(result, ticket, self._now())
                self.native.notify()
                oid = result.get("operation_id")
                pending = self._local_requests.get(oid)
                if not pending:
                    return
                req, original, generation, original_ticket = pending
                if (ticket != original_ticket or self._now() > req["expires_at"]
                        or not matches_result(result, req)
                        or result["stage"] != "submission" or result["submission"] != "not_sent"
                        or result["delivery"] is not None or result["reason"] != "local_operation_completed"):
                    return
                if req["operation"] == "credential.inactive":
                    pending = self.persistence.committed.get("inactive_review")
                    if (pending and pending["review_id"] == original
                            and generation == self.persistence.committed["registry"]["generation"]):
                        await self.persistence.mutate_group("complete_inactive_review", original)
                    self._local_requests.pop(oid, None)
                    return
                op = self._latest_operation()
                if (not op or op["operation_id"] != original or op["generation"] != generation
                        or _LOCAL_ACTION.get(op["state"]) != req["operation"]):
                    return
                await self.persistence.mutate_group("confirm_mailbox_reconciliation", original,
                                                    generation=generation)
                self._local_requests.pop(oid, None)
            except (ValueError, TypeError, KeyError, RecursionError):
                return
            except Exception:
                _LOGGER.error("MFR: managed mailbox reconciliation persistence failed")

    async def user_metadata(self, user_id, method, *args):
        if method not in ("create_group", "rename_group"):
            raise ValueError("Unsupported local user operation")
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Managed registry unavailable")
            self._require_idle_mailbox()
            return await self.persistence.mutate_group(method, *args)

    async def review_operation(self, user_id, operation_id, *, confirmation):
        """Commit owner review, then reconcile the SAME mailbox; no radio retry."""
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            require_reconciled(self.persistence.committed, self._now())
            op = self._latest_operation()
            if not op or op["operation_id"] != operation_id or op["state"] not in ("reserved", "uncertain"):
                raise ValueError("Current uncertain operation required")
            now = self._now() // 1000
            if now < max(op.get("dispatch_at", self._started_at), op.get("cancel_at", 0)) + 135:
                raise ValueError("Wait for the correlation window to elapse")
            if confirmation == "OWNER_VERIFIED_NO_EFFECT":
                op = await self.persistence.mutate_group("review_no_effect", operation_id, owner_verified=True)
            elif confirmation == "OWNER_VERIFIED_INACTIVE_CREDENTIAL":
                op = await self.persistence.mutate_group("review_pending_temporal_inactive", operation_id,
                                                         owner_verified=True, at=now)
            else:
                raise ValueError("Explicit owner verification required")
            await self._admin(user_id)
            request = mailbox_request(self.persistence, operation_id, now_ms=self._now(),
                                      action=_LOCAL_ACTION[op["state"]])
            await self._send_local(request, ticket, op)

    def _bound_person(self, profile_id, generation, group_id, expected_name):
        data = self.persistence.committed["registry"]
        if type(generation) is not int or generation != data["generation"] or type(group_id) is not int:
            raise ValueError("Person changed")
        rows = [g for g in data["groups"] if g["profile_id"] == profile_id
                and g["generation"] == generation and g["group_id"] == group_id
                and g["label"] == expected_name and g["state"] == "local"]
        if len(rows) != 1:
            raise ValueError("Person changed")
        return rows[0]

    async def person_create_form(self, user_id):
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Registry unavailable")
            data = self.persistence.committed["registry"]
            used = {g["group_id"] for g in data["groups"] if g["state"] == "local"}
            # Do not recycle lower group numbers merely because a local
            # group was retired; external physical inventory is unknown.
            suggested = max((g["group_id"] for g in data["groups"]
                             if g["generation"] == data["generation"]), default=0) + 1
            if suggested > 998:
                suggested = next((n for n in range(1,999) if n not in used), None)
            ready = True
            try:
                self._require_idle_mailbox()
            except ValueError:
                ready = False
            return {"generation": data["generation"], "suggested_group_id": suggested,
                    "available": ready and suggested is not None, "transmitted": False}

    async def create_person(self, user_id, generation, group_id, label, account_id, confirmation):
        from datetime import datetime, timezone
        from .account_link import eligible
        if confirmation != "OWNER_VERIFIED_UNUSED_GROUP":
            raise ValueError("Verify unused physical group")
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Registry unavailable")
            self._require_idle_mailbox()
            if type(generation) is not int or self.persistence.committed["registry"]["generation"] != generation:
                raise ValueError("Generation changed")
            if account_id and not eligible(await self.hass.auth.async_get_user(account_id)):
                raise ValueError("Account unavailable")
            await self._admin(user_id)
            row = await self.persistence.mutate_group("create_linked_group", group_id, label,
                account_id=account_id, since=datetime.fromtimestamp(self._now()/1000, timezone.utc).isoformat())
            return {"user": row, "transmitted": False}

    async def enrollment_form(self, user_id, profile_id, generation, group_id, expected_name):
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault:
                raise ValueError("Registry unavailable")
            group = self._bound_person(profile_id, generation, group_id, expected_name)
            readiness = self._write_readiness()
            can_start = readiness == "ready"
            op = self._latest_operation()
            status = None
            if op and op["action"] == "enroll" and op["profile_id"] == profile_id:
                status = self._enrollment_snapshot(op)
                status["record_id"] = op["record_id"] if op["state"] == "confirmed" else None
            return {"profile_id": profile_id, "generation": generation, "group_id": group_id,
                    "name": group["label"], "can_start": can_start, "readiness": readiness, "enrollment": status,
                    "transmitted": False}

    def _temporal_schedule_zone(self):
        """Require recent matching RTC evidence; not proof of current device configuration."""
        from datetime import datetime
        from .time_zone import require_zone
        zone = getattr(getattr(self.hass, "config", None), "time_zone", None)
        observation = self.native.data.get("diagnostics", {}).get("clock_observation")
        try:
            require_zone(zone)
            if (not observation or observation["time_zone"] != zone
                    or observation["reference"] != "utc"
                    or observation["within_15_seconds"] is not True):
                return None
            stamp = datetime.fromisoformat(observation["observed_at"]).timestamp()
            if not -2 <= self._now()/1000-stamp <= 900:
                return None
            return zone
        except (ValueError, TypeError, KeyError, OverflowError, OSError):
            return None

    async def temporal_dashboard_snapshot(self, user_id):
        """Secret-free current temporal inventory, including unresolved operations."""
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault:
                raise ValueError("Registry unavailable")
            from .group_registry_state import GroupRegistryState
            data = self.persistence.committed
            registry = data["registry"]
            gen = registry["generation"]
            state = GroupRegistryState(self.persistence.ieee_addr, data)
            now = self._now() // 1000
            readiness = self._write_readiness()
            ready = readiness == "ready"
            zone = self._temporal_schedule_zone()
            rows = []
            for row in registry["credentials"]:
                if row["generation"] != gen or row["kind"] not in ("temporary", "dynamic"):
                    continue
                profile = state._effective_profile(row["record_id"])
                active = row["state"] == "confirmed"
                rows.append({"record_id": row["record_id"], "kind": row["kind"],
                    "label": row["label"], "state": row["state"], "profile": profile,
                    "can_reveal": ready and active and now < profile["end"],
                    "can_revoke": ready and active and row["kind"] == "temporary",
                    "can_edit": ready and bool(zone) and active and row["kind"] == "temporary"
                        and profile["category"] == 32 and now < profile["end"],
                    "can_review": ready and active and now >= profile["start"] and
                        ((row["kind"] == "temporary" and profile["category"] == 0 and now < profile["end"])
                         or now >= profile["end"] + 60)})
            rows.sort(key=lambda row: row["profile"]["start"], reverse=True)
            used = {row["profile"]["reference"] for row in rows if row["state"] == "confirmed"
                    and row["kind"] == "temporary" and row["profile"]["category"] == 0}
            scheduled_used = {row["profile"]["reference"] for row in rows if row["state"] == "confirmed"
                    and row["kind"] == "temporary" and row["profile"]["category"] == 32}
            op = self._latest_operation()
            operation = None
            if op and op["action"] in ("temporal_create", "temporal_edit", "temporal_delete"):
                operation = {k: op[k] for k in ("operation_id", "action", "state", "kind", "label", "record_id")}
                operation["mailbox_reconciled"] = op.get("mailbox_reconciled") is True
            return {"model_id": "LC0001", "generation": gen, "now": now, "ready": ready, "readiness": readiness,
                    "suggested_reference": next((n for n in range(1,256) if n not in used), None),
                    "suggested_schedule_reference": next((n for n in range(1,256) if n not in scheduled_used), None),
                    "schedule_time_zone": zone,
                    "dynamic_available": not any(row["kind"] == "dynamic" and row["state"] == "confirmed" for row in rows),
                    "rows": rows, "operation": operation,
                    "inactive_review": data.get("inactive_review") is not None, "transmitted": False}

    async def create_generated_temporal(self, user_id, generation, kind, label, reference, confirmation):
        if confirmation != "OWNER_VERIFIED_UNUSED_TEMPORAL_IDENTITY":
            raise ValueError("Owner verification required")
        if type(generation) is not int or generation < 0:
            raise ValueError("Generation required")
        now = self._now() // 1000
        if kind == "dynamic" and reference is None:
            profile = dict(category=None, reference=None, start=now, end=now+300,
                           days=None, **{"from": None, "to": None})
        elif kind == "temporary" and type(reference) is int and 1 <= reference <= 255:
            profile = dict(category=0, reference=reference, start=now, end=now+86400,
                           days=0, **{"from": 0, "to": 0})
        else:
            raise ValueError("Unsupported generated credential")
        oid = await self.reserve_and_send(user_id, "reserve_temporal_create", kind, label, profile,
            owner_confirmed=True, expected_generation=generation)
        return {"operation_id": oid, "state": "awaiting_application_evidence"}

    async def save_scheduled_temporal(self, user_id, *, generation, label, reference, mode,
                                      time_zone, start_local, end_local, days, first, last,
                                      record_id=None, expected_profile=None, confirmation):
        from .time_zone import require_zone, local_epoch
        from .temporal_profile import validate_profile
        if (confirmation != "OWNER_VERIFIED_SCHEDULE" or type(generation) is not int
                or generation < 0 or self._temporal_schedule_zone() != time_zone
                or mode not in ("period", "routine")
                or not isinstance(end_local, str) or len(end_local) != 16):
            raise ValueError("Explicit verified schedule required")
        zone = require_zone(time_zone)
        end = local_epoch(end_local, zone)
        if record_id is None:
            if expected_profile is not None or not isinstance(start_local, str) or len(start_local) != 16:
                raise ValueError("Invalid schedule start")
            start = local_epoch(start_local, zone)
        else:
            validate_profile("temporary", expected_profile)
            if (expected_profile["category"] != 32 or start_local is not None
                    or reference != expected_profile["reference"]):
                raise ValueError("Edit must preserve start and reference")
            start = expected_profile["start"]
        if mode == "period":
            if (days, first, last) != (127, 0, 1439):
                raise ValueError("Period must cover every day")
        profile = dict(category=32, reference=reference, start=start, end=end,
                       days=days, **{"from": first, "to": last})
        validate_profile("temporary", profile)
        guards = dict(owner_confirmed=True, expected_generation=generation,
                      expected_schedule_zone=time_zone)
        if record_id is None:
            oid = await self.reserve_and_send(user_id, "reserve_temporal_create",
                                              "temporary", label, profile, **guards)
        else:
            oid = await self.reserve_and_send(user_id, "reserve_temporal_edit", record_id, profile,
                at=self._now()//1000, expected_temporal_profile=expected_profile, **guards)
        return {"operation_id": oid, "state": "awaiting_application_evidence"}

    async def people_snapshot(self, user_id, include_local=False):
        from .presentation import managed_people_projection
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault:
                raise ValueError("Registry unavailable")
            result = managed_people_projection(self.persistence.committed)
            history = self.native.data.get("access_history")
            return await history.merge_people(result) if include_local and history else result

    async def rename_person(self, user_id, profile_id, generation, expected_name, label):
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Registry unavailable")
            self._require_idle_mailbox()
            data = self.persistence.committed["registry"]
            if (type(generation) is not int or data["generation"] != generation
                    or not any(g["profile_id"] == profile_id and g["generation"] == generation
                               and g["state"] == "local" and g["label"] == expected_name for g in data["groups"])):
                raise ValueError("Person changed")
            row = await self.persistence.mutate_group("rename_group", profile_id, label)
            return {"profile_id": row["profile_id"], "name": row["label"], "transmitted": False}

    def _bound_credential(self, record_id, profile_id, generation, kind, slot, expected_label):
        data = self.persistence.committed["registry"]
        if (type(generation) is not int or generation != data["generation"]
                or type(slot) is not int or kind not in ("bio", "pin", "rfid")):
            raise ValueError("Credential changed")
        rows = [r for r in data["credentials"] if r["record_id"] == record_id
                and r["profile_id"] == profile_id and r["generation"] == generation
                and r["kind"] == kind and r["slot"] == slot
                and r["state"] == "confirmed" and r["label"] == expected_label]
        if len(rows) != 1:
            raise ValueError("Credential changed")
        return rows[0]

    async def rename_credential(self, user_id, record_id, profile_id, generation, kind, slot,
                                expected_label, label):
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Registry unavailable")
            self._require_idle_mailbox()
            self._bound_credential(record_id, profile_id, generation, kind, slot, expected_label)
            row = await self.persistence.mutate_group("rename_credential", record_id, label)
            return {"record_id": row["record_id"], "label": row["label"], "transmitted": False}

    async def set_credential_emergency(self, user_id, record_id, profile_id, generation, kind, slot,
                                       expected_label, expected_enabled, enabled):
        from datetime import datetime, timezone
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault or not self.hass.is_running:
                raise ValueError("Registry unavailable")
            self._require_idle_mailbox()
            row = self._bound_credential(record_id, profile_id, generation, kind, slot, expected_label)
            if (type(enabled) is not bool or type(expected_enabled) is not bool
                    or ("emergency_since" in row) != expected_enabled):
                raise ValueError("Emergency preference changed")
            if enabled != expected_enabled:
                row = await self.persistence.mutate_group("set_credential_emergency", record_id,
                    enabled=enabled, since=datetime.fromtimestamp(self._now()/1000, timezone.utc).isoformat())
            return {"record_id": record_id, "emergency": "emergency_since" in row, "transmitted": False}

    async def history_snapshot(self, user_id, before_id=None):
        await self._admin(user_id)
        history = self.native.data.get("access_history")
        if self._closed or history is None:
            raise ValueError("History unavailable")
        return await history.snapshot(before_id)

    async def history_assignment(self, user_id, **data):
        async with self._lock:
            await self._admin(user_id)
            history = self.native.data.get("access_history")
            if self._closed or history is None:
                raise ValueError("History unavailable")
            self._require_idle_mailbox()
            return await history.change_assignment(**data)

    async def history_clear(self, user_id):
        async with self._alert_lock:
            await self._admin(user_id)
            history = self.native.data.get("access_history")
            if self._closed or history is None:
                raise ValueError("History unavailable")
            return {"cleared": await history.clear(), "transmitted": False}

    async def recovery_dashboard_snapshot(self, user_id):
        """Local read-only projection of durable recovery gates, never a PIN or proof."""
        from .group_registry_state import GroupRegistryState
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault:
                raise ValueError("Registry unavailable")
            data = self.persistence.committed
            gen = data["registry"]["generation"]
            now = self._now()//1000
            can_submit = False
            try:
                self._ticket(transmit=True)
                can_submit = self.controls.idle(self._now()) and self._native_pending is None
            except ValueError:
                pass
            preparation = data.get("reset_preparation")
            reset = next((o for o in reversed(data["operations"]) if o["action"]=="factory_reset"),None)
            inactive = data.get("inactive_review")
            op = self._latest_operation()
            phase, actions, target, wait = "idle", [], None, None
            if preparation:
                phase = "reset_prepared"
                target = {"id":preparation["preparation_id"],"label":""}
                actions = ["reset_verify"]
            elif reset and reset["new_generation"] == gen and "reconciled_at" not in reset:
                phase = "reset_pending"
                target = {"id":reset["operation_id"],"label":""}
                actions = ["reset_result","reset_reconcile"]
            elif reset and reset["new_generation"] == gen and self._now() < reset.get("reconciled_at",0)+15000:
                phase = "settling"
                wait = (reset["reconciled_at"]+15999)//1000
            elif inactive:
                phase = "inactive_pending"
                row = next((x for x in data["registry"]["credentials"] if x["record_id"]==inactive["record_id"]),None)
                target = {"id":inactive["review_id"],"label":row["label"] if row else ""}
                actions = ["inactive_reconcile"]
            elif op and (op["state"] not in _LOCAL_ACTION or op.get("mailbox_reconciled") is not True):
                target = {"id":op["operation_id"],"label":op["label"],"kind":op["kind"],
                          "action":op["action"],"state":op["state"]}
                quiet = max(op.get("dispatch_at",self._started_at),op.get("cancel_at",0))+135
                if op["state"] in ("reserved","uncertain"):
                    phase = "uncertain"
                    actions = ["replay"]
                    if op["action"]=="enroll":
                        status = self._enrollment_snapshot(op)
                        if status.get("cancel_available") is True:
                            actions.append("cancel")
                    if now >= quiet:
                        actions.append("review_no_effect")
                        if op["action"].startswith("temporal_"):
                            state = GroupRegistryState(self.persistence.ieee_addr,data)
                            end = op["profile"]["end"]
                            if op["record_id"] is not None:
                                end = max(end,state._effective_profile(op["record_id"])["end"])
                            if now >= end+60:
                                actions.append("review_inactive")
                    else:
                        wait = quiet
                elif op["state"] in _LOCAL_ACTION:
                    phase = "mailbox_pending"
                    actions = ["reconcile"]
                    if op["state"]=="reviewed_no_effect" and now>=quiet:
                        try:
                            missing_mailbox_request(self.persistence,op["operation_id"],now_ms=self._now())
                        except ValueError:
                            pass
                        else:
                            actions.append("missing_mailbox")
            latest = max(self._started_at,op.get("dispatch_at",0) if op else 0,
                         op.get("cancel_at",0) if op else 0,(inactive or {}).get("reviewed_at",0))
            if phase not in ("reset_prepared","reset_pending","settling") and now >= latest+135:
                actions.append("reset_prepare")
            # Prevent repeated local requests from the UI while their result
            # window is live. Backend still checks exact durable identity.
            outstanding = any(req[0]["expires_at"]>self._now() for req in self._local_requests.values())
            if not can_submit or outstanding:
                actions = []
            return {"model_id":"LC0001","generation":gen,"ieee_addr":self.persistence.ieee_addr,
                    "phase":phase,"target":target,"actions":actions,"wait_until":wait,
                    "transmitted":False}

    async def inactive_status(self, user_id):
        async with self._lock:
            await self._admin(user_id)
            if not self._started or self._closed or self.persistence.fault:
                raise ValueError("Registry unavailable")
            pending = self.persistence.committed.get("inactive_review")
            return {"pending": dict(pending) if pending else None}

    async def _send_inactive(self, ticket):
        from .group_registry_state import GroupRegistryState
        require_reconciled(self.persistence.committed, self._now())
        state = GroupRegistryState(self.persistence.ieee_addr, self.persistence.committed)
        params = state.inactive_parameters()
        request = build_request(model_id="LC0001", ieee_addr=ticket["ieee"],
            operation="credential.inactive", parameters=params, now_ms=self._now())
        await self._send_local(request, ticket,
            {"operation_id":params["review_id"], "generation":params["generation"]})
        return {"review_id":params["review_id"], "state":"cleanup_requested"}

    async def prepare_inactive(self, user_id, record_id, *, confirmation):
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            self._require_idle_mailbox()
            if confirmation != "OWNER_VERIFIED_INACTIVE_CREDENTIAL":
                raise ValueError("Explicit physical inactivity verification required")
            await self.persistence.mutate_group("prepare_inactive_review", record_id,
                owner_verified=True, at=self._now()//1000)
            self._drop_pin_job()
            await self._admin(user_id)
            return await self._send_inactive(ticket)

    async def recover_inactive(self, user_id, review_id):
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            pending = self.persistence.committed.get("inactive_review")
            if not pending or pending["review_id"] != review_id:
                raise ValueError("Current inactivity review required")
            return await self._send_inactive(ticket)

    async def reset_status(self, user_id):
        async with self._lock:
            await self._admin(user_id)
            if self._closed or not self._started or self.persistence.fault:
                raise ValueError("Registry unavailable")
            data = self.persistence.committed
            reset = next((o for o in reversed(data["operations"]) if o["action"] == "factory_reset"), None)
            return {"generation": data["registry"]["generation"],
                    "preparation": dict(data["reset_preparation"]) if data.get("reset_preparation") else None,
                    "reset": dict(reset) if reset else None}

    async def prepare_reset(self, user_id, *, ieee_addr, expected_generation, confirmation):
        """No RF and no MQTT: establish the persistent local administrative fence."""
        async with self._lock:
            await self._admin(user_id)
            self._ticket(transmit=True)
            require_reconciled(self.persistence.committed, self._now())
            op = self._latest_operation()
            latest = max(self._started_at, op.get("dispatch_at", 0) if op else 0,
                         op.get("cancel_at", 0) if op else 0,
                         (self.persistence.committed.get("inactive_review") or {}).get("reviewed_at", 0))
            if (not self.controls.idle(self._now()) or self._native_pending is not None
                    or self._now() // 1000 < latest + 135):
                raise ValueError("Wait for outstanding operation correlation before reset")
            prepared = await self.persistence.mutate_group("prepare_factory_reset",
                ieee_addr=ieee_addr, expected_generation=expected_generation,
                confirmation=confirmation, at=self._now() // 1000)
            self._drop_pin_job()
            self._enrollment = None
            self.controls.invalidate()
            self.native.data["diagnostics"].clear()
            self.native.notify_diagnostics()
            return prepared

    async def verify_reset(self, user_id, *, ieee_addr, expected_generation, preparation_id, confirmation):
        """Owner attests physical erasure, then reconcile the same durable generation."""
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            prep = self.persistence.committed.get("reset_preparation")
            if not prep or prep["preparation_id"] != preparation_id:
                raise ValueError("Current reset preparation required")
            op = await self.persistence.mutate_group("review_factory_reset",
                ieee_addr=ieee_addr, expected_generation=expected_generation, confirmation=confirmation,
                preparation_id=preparation_id, at=self._now() // 1000)
            await self._admin(user_id)
            request = reset_request(self.persistence, now_ms=self._now(), action="registry.reset_reconcile")
            await self._send(request, ticket)
            return {"reset_id": op["operation_id"], "state": "reconciliation_requested"}

    async def recover_reset(self, user_id, reset_id, *, replay_only):
        """Repeat only local Z2M reconciliation, not a physical reset."""
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            if self.persistence.committed.get("reset_preparation"):
                raise ValueError("Physical reset verification required")
            request = reset_request(self.persistence, now_ms=self._now(),
                action="registry.reset_result" if replay_only else "registry.reset_reconcile")
            if request["parameters"]["reset_id"] != reset_id:
                raise ValueError("Current reset identity required")
            await self._send(request, ticket)
            return {"reset_id": reset_id, "state": "reconciliation_requested"}

    async def recover_missing_mailbox(self, user_id, operation_id, *, confirmation):
        if confirmation != "OWNER_VERIFIED_NO_MAILBOX_EFFECT":
            raise ValueError("Explicit no-effect verification required")
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            op = self._latest_operation()
            if not op or op["operation_id"] != operation_id:
                raise ValueError("Current operation required")
            if self._now() // 1000 < max(op.get("dispatch_at", self._started_at),
                                         op.get("cancel_at", 0)) + 135:
                raise ValueError("Wait for outstanding correlation")
            request = missing_mailbox_request(self.persistence, operation_id, now_ms=self._now())
            await self._send_local(request, ticket, op)

    async def reconcile_mailbox(self, user_id, operation_id):
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            op = self._latest_operation()
            if not op or op["operation_id"] != operation_id or op["state"] not in _LOCAL_ACTION:
                raise ValueError("Current closed operation required")
            request = mailbox_request(self.persistence, operation_id, now_ms=self._now(),
                                      action=_LOCAL_ACTION[op["state"]])
            await self._send_local(request, ticket, op)

    async def replay_evidence(self, user_id, operation_id):
        """Explicit local Z2M evidence replay, never a credential retransmission."""
        async with self._lock:
            await self._admin(user_id)
            ticket = self._ticket(transmit=True)
            request = mailbox_request(self.persistence, operation_id, now_ms=self._now(),
                                      action="credential.result")
            await self._send(request, ticket)

    def _decode(self, msg, channel):
        if (getattr(msg, "topic", None) != self.topic(channel)
                or getattr(msg, "retain", None) is not False):
            raise ValueError("Not a live evidence message")
        raw = getattr(msg, "payload", None)
        if not isinstance(raw, str) or len(raw) > 8192:
            raise ValueError("Invalid evidence payload")
        parsed = json.loads(raw, object_pairs_hook=_unique_object)
        if type(parsed) is not dict:
            raise ValueError("Invalid evidence object")
        return parsed

    async def _credential_evidence(self, msg):
        async with self._lock:
            try:
                ticket = self._ticket(transmit=False)
                parsed = self._decode(msg, _EVIDENCE)
                require_reconciled(self.persistence.committed, self._now())
                ack = await commit_evidence(self.persistence, parsed,
                    trusted_live_message=True, now_ms=self._now())
            except (ValueError, TypeError, KeyError, RecursionError):
                return
            except Exception:
                _LOGGER.error("MFR: managed credential evidence persistence failed")
                return
            if self._enrollment and self._enrollment.operation_id == parsed["operation_id"]:
                self._enrollment = None
            # MQTT publication is not proof that Z2M persisted the ACK. If it
            # fails, explicit replay of this evidence can reattempt the ACK.
            try:
                op = self._latest_operation()
                if op and op["operation_id"] == parsed["operation_id"] and not op.get("mailbox_reconciled"):
                    await self._send_local(ack, ticket, op)
            except Exception:
                _LOGGER.warning("MFR: managed credential acknowledgement unavailable")

    async def _reset_evidence(self, msg):
        async with self._lock:
            try:
                self._ticket(transmit=False)
                parsed = self._decode(msg, _RESET_EVIDENCE)
                await commit_reset_evidence(self.persistence, parsed,
                    trusted_live_message=True, now_ms=self._now())
            except (ValueError, TypeError, KeyError, RecursionError):
                return
            except Exception:
                _LOGGER.error("MFR: reset reconciliation evidence persistence failed")


async def async_setup_managed_entry(hass, entry, cfg):
    """HA composition root for the managed model (admission remains gated).

    Shared lock, telemetry, clock diagnostic, access and supported preference
    platforms and the shared access journal are composed here. Model
    admission, access identity resolution, recovery and dashboard adaptation
    remain separate release gates.
    """
    from homeassistant.components import mqtt
    from homeassistant.core import callback
    from homeassistant.components.mqtt.const import MQTT_CONNECTION_STATE
    from homeassistant.helpers.dispatcher import async_dispatcher_connect
    from homeassistant.helpers.storage import Store
    from .const import DOMAIN, STORAGE_KEY, STORAGE_VERSION
    from .persistence import RegistryPersistence
    from .router import MFRDeviceRouter, initial_broker_state, mqtt_base, normalize_ieee

    from .model_catalog import entry_model_allowed
    if DOMAIN in hass.data or cfg.get("model_id") != "LC0001" or not entry_model_allowed(cfg):
        return False
    runtime = None
    remove_broker = None
    platforms_started = False
    try:
        ieee = normalize_ieee(cfg.get("ieee_addr"))
        router = MFRDeviceRouter(mqtt_base(cfg.get("base_topic"), cfg.get("mqtt_topic")),
                                 ieee, "LC0001", managed_model=True)
        store = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True)
        persistence = RegistryPersistence(hass, store, model_id="LC0001", ieee_addr=ieee)
        # A fresh entry must start without permission to transmit.
        from .fresh_install import fresh_disk
        fresh = await hass.async_add_executor_job(fresh_disk, hass.config.path())
        if (fresh and cfg.get("allow_transmit") is True
                or not fresh and not await hass.async_add_executor_job(persistence.path.exists)):
            raise ValueError("Managed registry startup refused")
        await persistence.load()
        from .access_permissions import require, operator_ids
        async def authorize_native(context):
            await require(hass, ctx, context, system=True)
        runtime = ManagedCredentialRuntime(hass, persistence, router,
            native_authorize=authorize_native,
            subscribe=lambda *a, **kw: mqtt.async_subscribe(hass, *a, **kw),
            publish=lambda *a, **kw: mqtt.async_publish(hass, *a, **kw),
            allow_transmit=lambda: hass.data.get(DOMAIN) is ctx and cfg.get("allow_transmit") is True,
            auto_renew=lambda: cfg.get("automatic_authorization_renewal") is True)
        ctx = runtime.native.data
        ctx.update(entry_id=entry.entry_id, persistence=persistence, managed_runtime=runtime,
                   operator_user_ids=operator_ids(cfg.get("operator_user_ids")))
        from .alert_preferences import AlertPreferences, VerifiedPreferenceStore, DEFAULTS as ALERT_DEFAULTS
        from .notification_audit import NotificationAudit, valid_audit, DEFAULTS as AUDIT_DEFAULTS
        from .security import SecurityAlerts
        active = lambda: hass.data.get(DOMAIN) is ctx and not runtime._closed
        alert_key = f"{DOMAIN}_alert_preferences"
        audit_key = f"{DOMAIN}_notification_audit"
        alert_store = VerifiedPreferenceStore(hass, Store(hass, 1, alert_key,
                                              private=True, atomic_writes=True), alert_key)
        audit_store = VerifiedPreferenceStore(hass, Store(hass, 1, audit_key,
                                              private=True, atomic_writes=True), audit_key, valid_audit)
        # Seed only a demonstrably fresh installation, never overwrite a missing
        # file from an existing installation or replace corrupted preferences.
        if fresh:
            if await alert_store.async_load() is not None or await audit_store.async_load() is not None:
                raise ValueError("Unexpected preference storage")
            await alert_store.async_save(dict(ALERT_DEFAULTS))
            await audit_store.async_save(dict(AUDIT_DEFAULTS))
        preferences = AlertPreferences(hass, alert_store, active)
        audit = NotificationAudit(hass, audit_store, active, router)
        await preferences.load()
        await audit.load()
        security = SecurityAlerts(hass, router, active, preferences, entry_id=lambda: entry.entry_id)
        security.audit = audit
        ctx.update(alert_preferences=preferences, notification_audit=audit, security=security)
        from .access_history import AccessHistory
        history = AccessHistory(hass, ctx, hass.config.path(".storage", f"{DOMAIN}_access_history.sqlite3"))
        await history.load()
        ctx["access_history"] = history
        @callback
        def on_broker_state(connected):
            runtime.broker_state(connected)
        remove_broker = async_dispatcher_connect(hass, MQTT_CONNECTION_STATE, on_broker_state)
        runtime.broker_state(initial_broker_state(hass))
        await runtime.start()
        hass.data[DOMAIN] = ctx
        from .managed_services import register_managed_services
        ctx["remove_managed_services"] = register_managed_services(hass, runtime)
        from .managed_pin_websocket import register_pin_websocket
        register_pin_websocket(hass)
        platforms_started = True
        await hass.config_entries.async_forward_entry_setups(entry, ["lock", "sensor", "event", "switch", "number"])
        from .dashboard_presentation import DashboardPresentation
        dashboard = DashboardPresentation(hass, entry.entry_id, model_id="LC0001")
        ctx["dashboard_presentation"] = dashboard
        await dashboard.ensure()
        if not hass.is_running:
            from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
            @callback
            def ensure_dashboard(_event):
                hass.async_create_task(dashboard.ensure())
            entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, ensure_dashboard))
        entry.async_on_unload(remove_broker)
        async def reload_entry(hass, entry):
            await hass.config_entries.async_reload(entry.entry_id)
        entry.async_on_unload(entry.add_update_listener(reload_entry))
        return True
    except BaseException as ex:
        if runtime is not None:
            dashboard = runtime.native.data.get("dashboard_presentation")
            if dashboard is not None:
                await dashboard.close()
        if platforms_started:
            try:
                await hass.config_entries.async_unload_platforms(entry, ["lock", "sensor", "event", "switch", "number"])
            except Exception:
                _LOGGER.warning("MFR: managed platform rollback incomplete")
        if remove_broker is not None:
            remove_broker()
        if runtime is not None:
            await runtime.close()
        if runtime is not None and hass.data.get(DOMAIN, {}).get("managed_runtime") is runtime:
            ctx = hass.data.pop(DOMAIN)
            if ctx.get("remove_managed_services"):
                ctx["remove_managed_services"]()
        if not isinstance(ex, Exception):
            raise
        _LOGGER.error("MFR: managed runtime setup refused (%s)", type(ex).__name__)
        return False
