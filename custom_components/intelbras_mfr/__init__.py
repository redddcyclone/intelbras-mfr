"""Intelbras lock integration. Does not store PINs or biometrics."""
from __future__ import annotations

import asyncio
from copy import deepcopy
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import voluptuous as vol

from homeassistant.components import mqtt
from homeassistant.components.mqtt.const import MQTT_CONNECTION_STATE
from homeassistant.core import Context, HomeAssistant, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.storage import Store
from homeassistant.helpers.typing import ConfigType

from .const import DOMAIN, SENSOR_ID, STORAGE_KEY, STORAGE_VERSION
from .registry import Registry
from .persistence import RegistryPersistence, RegistryStorageError
from .router import MFRDeviceRouter, mqtt_base, normalize_ieee
from .services import async_setup_services
from .internal_actions import register_internal
from .telemetry import sanitize_telemetry
from .diagnostics import DIAGNOSTIC_CHANNELS, observation
from .security import SecurityAlerts
from .alert_preferences import AlertPreferences, VerifiedPreferenceStore
from .alert_presentation import async_setup_alert_presentation
from .notification_audit import NotificationAudit, valid_audit
from .selection import SelectionPresentation, NativeSelectionEvents

_LOGGER = logging.getLogger(__name__)

# Isolated from the credential/user registry. No secret credentials or PINs.
LOCK_STATE_STORAGE_KEY = f"{DOMAIN}_last_lock_state"
LOCK_STATE_STORAGE_VERSION = 1
LOCK_STATES = ("locked", "unlocked", "jammed")
LOCK_CACHE_REFRESH = timedelta(minutes=15)
ALERT_PREFERENCES_STORAGE_KEY = f"{DOMAIN}_alert_preferences"

# Forward only validated live application notifications from the configured MQTT base.
MFR_PACKAGE_CHANNELS = frozenset({
    "user_policy_diagnostic", "registry_confirmed",
    "credential_delete_non_success", "credential_delete_confirmed",
    "events", "enroll_status", "user_delete_confirmed",
    "security_alert", "clock_observation", "tamper_alarm", "bolt_obstruction",
})
MFR_PACKAGE_EVENT = "intelbras_mfr_mqtt_event"

# Explicit metadata contract of the installed driver. Reject unexpected fields
# rather than forward arbitrary MQTT JSON into HA events, traces and Recorder.
# This is data minimization, not authentication of a malicious MQTT publisher.
_EVENT_COMMON = frozenset({"ieee_addr", "observed_at"})
_EVENT_FIELDS = {
    "events": "event method lock_state credential_id access_ref_be32 remote_operation_id",
    "registry_confirmed": "event application_confirmed operation_id user_id credential_id kind reference_id profile recovered_evidence",
    "enroll_status": "event method operation_id user_id credential_id state progress detail",
    "credential_delete_confirmed": "event user_id credential_id kind application_confirmed",
    "credential_delete_non_success": "event user_id credential_id kind state application_confirmed",
    "user_delete_confirmed": "event user_id application_confirmed",
    "user_policy_diagnostic": "event user_id status echo_matches",
    "security_alert": "event method code kind identity_known",
    "tamper_alarm": "event code",
    "bolt_obstruction": "event code",
    "clock_observation": "clock_local_epoch expected_local_epoch time_zone time_zone_source timezone_offset_seconds drift_seconds within_15_seconds recent_sync_request",
}
_EVENT_ENUMS = {
    "event": frozenset("access lock_state user_created credential_created user_policy_updated temporary_created temporary_deleted temporary_edited enrollment credential_deleted credential_delete_non_success user_deleted policy_response_not_confirmed security_alert tamper_alarm bolt_obstruction registry_change temporary_pin_result_observed".split()),
    "method": frozenset("inside fingerprint pin temporary_pin administrator_pin remote bio".split()),
    "lock_state": frozenset(LOCK_STATES),
    "kind": frozenset({"bio", "pin", "repeated_access_failures"}),
    "credential_kind": frozenset("personal_pin fingerprint temporary_pin user unknown".split()),
    "change": frozenset("added removed edited unknown".split()),
    "time_zone_source": frozenset({"last_clock_sync", "z2m_host_default"}),
}
_EVENT_BOOLEANS = frozenset("recovered_evidence application_confirmed echo_matches identity_known canonical_credential_id within_15_seconds recent_sync_request reported_success correlated_to_local_tx".split())
_POLICY_PROFILE_FIELDS = frozenset("mode start_epoch end_epoch from_hh from_mm to_hh to_mm days_mask".split())


def _metadata_only(channel, parsed):
    allowed = _EVENT_COMMON | set(_EVENT_FIELDS[channel].split())
    if not set(parsed) <= allowed:
        return False
    if "remote_operation_id" in parsed and (channel != "events"
            or parsed.get("event") != "access" or parsed.get("method") != "remote"):
        return False
    if "recovered_evidence" in parsed and (channel != "registry_confirmed"
            or parsed["recovered_evidence"] is not True
            or parsed.get("event") not in ("temporary_created", "temporary_deleted", "temporary_edited")
            or set(parsed) != {"event", "ieee_addr", "observed_at", "application_confirmed",
                               "operation_id", "reference_id", "credential_id", "recovered_evidence"}):
        return False
    for key, value in parsed.items():
        if key == "ieee_addr":
            continue  # validated against the selected route by the caller
        if key == "observed_at":
            if not isinstance(value, str) or len(value) > 40:
                return False
            try:
                if datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is None:
                    return False
            except ValueError:
                return False
        elif key in _EVENT_ENUMS:
            if not isinstance(value, str) or value not in _EVENT_ENUMS[key]:
                return False
        elif key in _EVENT_BOOLEANS:
            if type(value) is not bool:
                return False
        elif key in ("operation_id", "remote_operation_id"):
            if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
                return False
        elif key == "state":
            if not isinstance(value, str) or not re.fullmatch(r"[0-9A-Fa-f]{2}", value):
                return False
        elif key == "time_zone":
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+./-]{0,63}", value):
                return False
        elif key == "profile":
            if (not isinstance(value, dict) or set(value) != _POLICY_PROFILE_FIELDS
                    or value.get("mode") not in ("permanent", "period")
                    or any(type(v) is not int for k, v in value.items() if k != "mode")):
                return False
        elif type(value) is not int:
            return False
    return True


def package_event_data(router, msg, channel: str):
    """Validate a *live* routed application message before exposing it to HA.

    This is notification data, NOT transport or physical confirmation. The
    Registry still independently validates operations and their correlation.
    """
    if (channel not in MFR_PACKAGE_CHANNELS or not router.ready
            or getattr(msg, "retain", False)
            or getattr(msg, "topic", None) != f"{router.base_topic}/intelbras_mfr/{channel}"):
        return None
    raw = getattr(msg, "payload", None)
    if not isinstance(raw, str) or len(raw) > 8192:
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if (not isinstance(parsed, dict)
            or not isinstance(parsed.get("ieee_addr"), str)
            or parsed["ieee_addr"].lower() != router.ieee
            or not _metadata_only(channel, parsed)):
        return None
    # Re-encode validated data: even duplicate JSON keys in the original
    # text must not smuggle discarded values into a trace.
    return {"channel": channel, "payload": json.dumps(parsed, separators=(",", ":")), "payload_json": parsed,
            "topic": msg.topic, "ieee_addr": router.ieee}


def _validated_lock_cache(raw: object) -> dict | None:
    """Trust a saved state only when it is explicitly tied to a valid IEEE.

    The saved state is always *last known*, never proof of current position.
    """
    if not isinstance(raw, dict):
        return None
    try:
        ieee = normalize_ieee(raw.get("ieee_address"))
    except (ValueError, TypeError):
        return None
    state = raw.get("state")
    at = raw.get("reported_at")
    if state not in LOCK_STATES or not isinstance(at, str):
        return None
    try:
        timestamp = datetime.fromisoformat(at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        return None
    # Do not accept a corrupted/future-dated cache.
    if timestamp > datetime.now(timezone.utc) + timedelta(minutes=5):
        return None
    return {"ieee_address": ieee, "state": state, "reported_at": timestamp.isoformat()}


CONFIG_SCHEMA = vol.Schema({
    vol.Optional(DOMAIN): vol.Schema({
        # Legacy mqtt_topic is only used to determine the base prefix.
        # Device destination is ALWAYS resolved from bridge/devices.
        vol.Optional("mqtt_topic"): str,
        vol.Optional("base_topic"): str,
        vol.Optional("allow_transmit", default=False): bool,
        # An explicit IEEE binds the runtime to one physical lock.
        vol.Optional("ieee_addr"): str,
    }),
}, extra=vol.ALLOW_EXTRA)


def refresh_sensor(hass: HomeAssistant) -> None:
    from .registry_projection import EVENT
    ctx = hass.data[DOMAIN]
    # Reconcile synchronously, before publishing the notification. In
    # particular, a transient storage fault must invalidate selections
    # even if it recovers before an asynchronous bus listener runs.
    events = ctx.get("selection_events")
    if events is not None:
        try:
            events.projection_changed()
        except Exception:
            _LOGGER.exception("MFR Registry: falha ao atualizar seleção nativa")
    # No inventory, names or credential IDs in the bus event.
    hass.bus.async_fire(EVENT)


async def save_registry(hass: HomeAssistant) -> None:
    ctx = hass.data[DOMAIN]
    persistence = ctx["persistence"]
    try:
        await persistence.save(ctx["registry"].data)
    except (Exception, asyncio.CancelledError) as ex:
        # Last verified metadata is historical until disk is inspected. Never
        # publish an unverified operation as successful or allow further edits.
        ctx["registry"].data = Registry(deepcopy(persistence.committed)).data
        _LOGGER.error("MFR Registry: falha de armazenamento; alteracoes bloqueadas; confira .storage/intelbras_mfr e .backup")
        refresh_sensor(hass)
        if isinstance(ex, asyncio.CancelledError):
            raise
        raise HomeAssistantError("Registry bloqueado: gravacao nao verificada. Nao repita operacoes; confira o armazenamento") from ex
    refresh_sensor(hass)


async def _async_start_runtime(hass: HomeAssistant, cfg: dict, origin: str) -> bool:
    """Load the shared Registry for a UI entry only."""
    if origin != "entry":
        _LOGGER.error("MFR Registry: execução legada via YAML desativada; configure pela interface.")
        return False
    if DOMAIN in hass.data:
        _LOGGER.error("MFR Registry: refusing a duplicate runtime (%s)", origin)
        return False
    try:
        router = MFRDeviceRouter(
            base_topic=mqtt_base(cfg.get("base_topic"), cfg.get("mqtt_topic")),
            preferred_ieee=cfg.get("ieee_addr") or None,
            configured_model_id=cfg.get("model_id"),
        )
    except ValueError as ex:
        _LOGGER.error("MFR Registry: invalid configuration: %s", ex)
        return False

    store = Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True)
    persistence = RegistryPersistence(hass, store)
    try:
        # Only the genuinely new, UI-created instance may seed defaults.
        # Never repair a missing store on an existing Registry.
        from .fresh_install import fresh_disk, legacy_ids, seed
        fresh = await hass.async_add_executor_job(fresh_disk, hass.config.path())
        if not fresh and not await hass.async_add_executor_job(persistence.path.exists):
            raise RegistryStorageError('Registry principal ausente com evidência de armazenamento anterior; restauração manual obrigatória.')
        if fresh:
            from homeassistant.helpers import entity_registry as er
            entities = set(er.async_get(hass).entities) | {s.entity_id for s in hass.states.async_all()}
            if cfg.get("allow_transmit") is True or legacy_ids(entities):
                raise RegistryStorageError('Instalação nova com transmissão autorizada ou helpers antigos; inicialização recusada.')
        if fresh:
            from zoneinfo import ZoneInfo
            today = datetime.now(ZoneInfo(hass.config.time_zone)).date()
            await seed(hass, Store, today)
        registry = await persistence.load()
    except Exception as ex:
        _LOGGER.error("MFR Registry: inicializacao recusada para preservar os dados (%s). Confira .storage/intelbras_mfr e .backup; nao apague nem restaure automaticamente.", str(ex) if isinstance(ex, RegistryStorageError) else type(ex).__name__)
        return False
    lock_state_store = Store(hass, LOCK_STATE_STORAGE_VERSION, LOCK_STATE_STORAGE_KEY)
    try:
        cached_state = _validated_lock_cache(await lock_state_store.async_load())
    except Exception:
        # Cache damage must not prevent access control or Registry startup.
        _LOGGER.exception("MFR: failed to read last known position; ignoring cache")
        cached_state = None
    # Registry survives removal of the config entry. Reinstallation must not
    # attach those profiles to another physical lock, even with TX disabled.
    from .registry_binding import KEY as BINDING_KEY, binding_target
    try:
        bound = binding_target(registry.data, router.preferred_ieee, cached_state)
        if registry.data.get(BINDING_KEY) != bound:
            registry.data[BINDING_KEY] = bound
            await persistence.save(registry.data)
        router.bound_ieee = bound
    except Exception as ex:
        _LOGGER.error("MFR Registry: vínculo físico não verificado; inicialização recusada (%s)",
                      str(ex) if isinstance(ex, (ValueError, RegistryStorageError)) else type(ex).__name__)
        return False
    ctx = {
        "registry": registry, "store": store, "persistence": persistence,
        "lock_state_store": lock_state_store,
        "cached_lock_state": cached_state,
        "lock_state_io_lock": asyncio.Lock(),
        "lock": asyncio.Lock(), "router": router,
        "allow_transmit": cfg.get("allow_transmit") is True,
        # A UI options update should not reset the live device state unless
        # the MQTT base or selected physical device actually changes.
        "runtime_routing_config": (router.base_topic, router.preferred_ieee),
        "origin": origin,
        "lock_state": None,
        "lock_state_source": None,  # mqtt_report, mqtt_cached, restored or stale
        "lock_state_reported_at": None,
        "lock_live_since": datetime.now(timezone.utc),
        "telemetry": {},
        "listeners": set(),
        "access_event_listeners": set(),
        "diagnostics": {},
        "diagnostic_listeners": set(),
        "unsubs": [],
        "state_unsub": None,
        "state_topic": None,
        "state_ieee": None,   # Bind cached readings to the physical IEEE.
        "active_ieee": None,  # Keep state during a friendly_name-only rename.
    }
    preference_store = Store(hass, 1, ALERT_PREFERENCES_STORAGE_KEY,
                             private=True, atomic_writes=True)
    preferences = AlertPreferences(hass, VerifiedPreferenceStore(hass, preference_store,
                                                                  ALERT_PREFERENCES_STORAGE_KEY),
                                   lambda: hass.data.get(DOMAIN) is ctx)
    await preferences.load()
    ctx["alert_preferences"] = preferences
    hass.data[DOMAIN] = ctx
    security = SecurityAlerts(hass, router, lambda: hass.data.get(DOMAIN) is ctx,
                              preferences=preferences, entry_id=lambda: ctx.get("entry_id"))

    ctx["security"] = security

    def notify_native_lock() -> None:
        for listener in tuple(ctx["listeners"]):
            listener()

    def notify_diagnostics() -> None:
        for listener in tuple(ctx["diagnostic_listeners"]):
            listener()
        from .access_alert_presentation import notify as notify_access_alert_presentation
        notify_access_alert_presentation(hass, ctx)

    def transport_changed() -> None:
        if not router.available:
            security.disconnected()
            ctx["lock_live_since"] = datetime.now(timezone.utc)
            if ctx["lock_state_source"] == "mqtt_report":
                ctx["lock_state_source"] = "stale"
        refresh_sensor(hass)
        notify_native_lock()
        notify_diagnostics()

    async def on_bridge_state(msg):
        if router.update_bridge_state(msg.payload):
            transport_changed()

    @callback
    def on_broker_state(connected: bool):
        if hass.data.get(DOMAIN) is ctx and router.update_broker_state(connected):
            transport_changed()

    async def on_lock_state(msg):
        # Z2M republishes its cached device state (even non-retained). This
        # topic is for telemetry and last-known fallback only, never proof
        # of a fresh bolt position.
        if (not router.ready or msg.topic != ctx["state_topic"]
                or router.ieee != ctx["state_ieee"]):
            return
        if not isinstance(msg.payload, str) or len(msg.payload) > 64_000:
            return
        try:
            payload = json.loads(msg.payload)
        except (ValueError, TypeError):
            return
        if not isinstance(payload, dict):
            return
        valid_values = sanitize_telemetry(payload)
        changed = False
        # An initial Z2M snapshot can fill an empty local position, but must
        # never overwrite a known radio observation or acquire a fake timestamp.
        observed = payload.get("mfr_lock_state")
        if ctx["lock_state"] is None and observed in LOCK_STATES:
            ctx["lock_state"] = observed
            ctx["lock_state_source"] = "mqtt_cached"
            ctx["lock_state_reported_at"] = None
            refresh_sensor(hass)
            changed = True
        for key, value in valid_values.items():
            if ctx["telemetry"].get(key) != value:
                ctx["telemetry"][key] = value
                changed = True
        if changed:
            notify_native_lock()
        if not getattr(msg, "retain", False) and "battery" in valid_values:
            await security.battery_reading(ctx["state_ieee"], valid_values["battery"])

    async def on_live_position(event):
        # Called only after package_event_data validates the non-retained
        # dedicated radio event topic and its IEEE. Do not treat cached Z2M
        # device-state publications, access, battery or transport ACK as proof.
        if event.get("event") != "lock_state":
            return
        observed = event.get("lock_state")
        if observed not in LOCK_STATES:
            return
        try:
            at = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
        except (KeyError, TypeError, AttributeError, ValueError):
            return
        if at.tzinfo is None or at > datetime.now(timezone.utc) + timedelta(minutes=5):
            return
        async with ctx["lock_state_io_lock"]:
            if (not router.available or event.get("ieee_addr", "").lower() != router.ieee
                    or ctx["active_ieee"] != router.ieee or at < ctx["lock_live_since"]):
                return
            # Reject an older observation delivered out of order in this session.
            if ctx["lock_state_source"] == "mqtt_report" and ctx["lock_state_reported_at"]:
                if at < datetime.fromisoformat(ctx["lock_state_reported_at"]):
                    return
            ctx["lock_state"] = observed
            ctx["lock_state_source"] = "mqtt_report"
            ctx["lock_state_reported_at"] = at.isoformat()
            refresh_sensor(hass)
            notify_native_lock()
            previous = ctx["cached_lock_state"]
            needs_save = (previous is None or previous["ieee_address"] != router.ieee
                          or previous["state"] != observed)
            if not needs_save:
                last_saved = datetime.fromisoformat(previous["reported_at"])
                needs_save = at - last_saved >= LOCK_CACHE_REFRESH or at < last_saved
            if needs_save:
                snapshot = {"ieee_address": router.ieee, "state": observed,
                            "reported_at": at.isoformat()}
                try:
                    await lock_state_store.async_save(snapshot)
                except Exception:
                    _LOGGER.exception("MFR: failed to save last known lock position")
                else:
                    ctx["cached_lock_state"] = snapshot
            await security.live_position(event["ieee_addr"].lower(), observed)

    inventory_lock = asyncio.Lock()

    async def on_inventory(msg):
        async with inventory_lock:
            if hass.data.get(DOMAIN) is ctx:
                await apply_inventory(msg)

    async def apply_inventory(msg):
        # bridge/devices is a retained INVENTORY, not an operation ACK.
        before = router.snapshot()
        router.update(msg.payload if isinstance(msg.payload, (str, bytes)) else None)
        if before["ieee_address"] != router.ieee:
            ctx["diagnostics"].clear()
            security.reset_identity()
            if ctx.get("notification_audit") is not None:
                ctx["notification_audit"].reset_identity()
        next_state_topic = (f"{router.base_topic}/{router.friendly_name}"
                            if router.ready else None)
        next_state_ieee = router.ieee if router.ready else None
        if ((next_state_topic, next_state_ieee)
                != (ctx["state_topic"], ctx["state_ieee"])):
            if ctx["state_unsub"] is not None:
                ctx["state_unsub"]()
                ctx["state_unsub"] = None
            ctx["state_topic"] = None
            ctx["state_ieee"] = None
            if next_state_ieee != ctx["active_ieee"]:
                ctx["lock_live_since"] = datetime.now(timezone.utc)
                # A new physical IEEE must NEVER inherit old state or
                # telemetry, even when the friendly_name is identical.
                ctx["lock_state"] = None
                ctx["lock_state_source"] = None
                ctx["lock_state_reported_at"] = None
                ctx["telemetry"].clear()
                last = ctx["cached_lock_state"]
                if (next_state_ieee is not None and last is not None
                        and last["ieee_address"] == next_state_ieee):
                    ctx["lock_state"] = last["state"]
                    ctx["lock_state_source"] = "restored"
                    ctx["lock_state_reported_at"] = last["reported_at"]
                ctx["active_ieee"] = next_state_ieee
            notify_native_lock()
            if next_state_topic is not None:
                # Avoid accepting a stale callback during a rename.
                ctx["state_topic"] = next_state_topic
                ctx["state_ieee"] = next_state_ieee
                try:
                    ctx["state_unsub"] = await mqtt.async_subscribe(
                        hass, next_state_topic, on_lock_state, qos=1)
                except Exception:
                    ctx["state_topic"] = None
                    ctx["state_ieee"] = None
                    raise
        if router.snapshot() != before:
            _LOGGER.info("MFR routing: %s, compatible devices=%s",
                         router.status, router.snapshot()["compatible_devices"])
            refresh_sensor(hass)
            notify_native_lock()
            notify_diagnostics()

    async def on_application_event(msg):
        # Only physically correlated, non-retained application events may commit.
        if not isinstance(msg.payload, str) or len(msg.payload) > 4096:
            return
        data = package_event_data(router, msg, "registry_confirmed")
        if data is None:
            return
        event = data["payload_json"]
        temporary = event.get("event") in ("temporary_created", "temporary_deleted", "temporary_edited")
        continuation = ctx.get("profile_continuation")
        ticket = None
        acknowledge = False
        async with ctx["lock"]:
            if persistence.fault:
                return
            applied = (registry.apply_temporary_event(event, router.ieee) if temporary else
                       registry.apply_application_event(event, router.ieee))
            if temporary and not applied:
                return  # Repeated or rejected evidence must not emit a commit event.
            if applied:
                from .enrollment_pending import latch_late_confirmation
                latch_late_confirmation(registry.data, event)
                await save_registry(hass)
                if temporary:
                    op = registry.operation_for_id(event.get("operation_id"))
                    acknowledge = (event["event"] in ("temporary_deleted", "temporary_edited")
                                   or (event["event"] == "temporary_created" and op is not None
                                       and op["profile"].get("mode") == "scheduled"))
                try:
                    from .enrollment_commit_feedback import present_credential_commit
                    await present_credential_commit(hass, ctx, event)
                except Exception:
                    _LOGGER.exception("MFR: credential commit feedback unavailable")
                try:
                    from .enrollment_commit_feedback import present_profile_commit
                    await present_profile_commit(hass, ctx, event)
                except Exception:
                    _LOGGER.exception("MFR: profile commit feedback unavailable")
                if continuation is not None:
                    try:
                        ticket = await continuation.claim(event)
                    except Exception:
                        _LOGGER.exception("MFR: conclusão do perfil não verificada; coleta bloqueada")
        if continuation is not None:
            continuation.launch(ticket)
        policy_edit = ctx.get("policy_edit")
        if policy_edit is not None and event.get("event") == "user_policy_updated":
            policy_edit.spawn(policy_edit.reflect(Context()))
        await fire_package_event(msg, "registry_confirmed")
        if acknowledge:
            # Acknowledge only after the verified save; redelivery must not apply twice.
            ack = {key: event[key] for key in ("event", "ieee_addr", "observed_at",
                   "application_confirmed", "operation_id", "reference_id", "credential_id")}
            try:
                await asyncio.wait_for(mqtt.async_publish(hass,
                    f"{router.base_topic}/intelbras_mfr/confirmation_ack",
                    json.dumps(ack, separators=(",", ":")), qos=1, retain=False), timeout=3)
            except Exception:
                _LOGGER.warning("MFR: confirmation receipt unavailable")

    # Broadcast only after applying any Registry update. This avoids a
    # registry_confirmed automation observing state from before the commit.
    async def fire_package_event(msg, channel):
        data = package_event_data(router, msg, channel)
        if data is not None:
            if channel == "bolt_obstruction":
                if not router.available:
                    return
                record = observation(channel, data['payload_json'], ctx['diagnostics'].get(channel))
                if record is None:
                    return
                at = datetime.fromisoformat(record['observed_at'].replace('Z', '+00:00'))
                if not -2 <= (datetime.now(timezone.utc) - at).total_seconds() <= 60:
                    return
                ctx['diagnostics'][channel] = record
                hass.bus.async_fire(MFR_PACKAGE_EVENT, data)
                await security.bolt_obstruction(data['ieee_addr'], record)
                return
            if channel == "tamper_alarm":
                if not router.available or router.model_id != "4UYLTLTE":
                    return
                payload = data["payload_json"]
                record = observation(channel, payload, ctx["diagnostics"].get(channel))
                if record is None:
                    return
                at = datetime.fromisoformat(record["observed_at"].replace("Z", "+00:00"))
                if not -2 <= (datetime.now(timezone.utc) - at).total_seconds() <= 60:
                    return
                ctx["diagnostics"][channel] = record
                hass.bus.async_fire("intelbras_mfr_tamper_alarm", {
                    "ieee_addr": router.ieee, "observed_at": record["observed_at"],
                })
                hass.bus.async_fire(MFR_PACKAGE_EVENT, data)
                await security.tamper_alarm(data["ieee_addr"], record)
                return
            security_record = None
            if channel in DIAGNOSTIC_CHANNELS and (channel != "security_alert" or router.available):
                payload = data["payload_json"]
                record = observation(channel, payload, ctx["diagnostics"].get(channel))
                if record is not None:
                    ctx["diagnostics"][channel] = record
                    notify_diagnostics()
                    if channel == "security_alert":
                        security_record = record
                        hass.bus.async_fire("intelbras_mfr_security_alert", {
                            "ieee_addr": router.ieee, "method": record["method"],
                            "observed_at": record["observed_at"], "identity_known": False,
                        })
            hass.bus.async_fire(MFR_PACKAGE_EVENT, data)
            if security_record is not None:
                await security.repeated_failures(data["ieee_addr"], security_record)

    from .access_recovery import validated as valid_recovery_access, delivery_key, recover as recover_access
    access_delivery_lock = asyncio.Lock()

    async def acknowledge_access(event):
        try:
            await asyncio.wait_for(mqtt.async_publish(hass,
                f"{router.base_topic}/intelbras_mfr/access_ack",
                json.dumps({"model_id": router.model_id, "event": event}, separators=(",", ":")),
                qos=1, retain=False), timeout=3)
        except Exception:
            _LOGGER.warning("MFR: access receipt unavailable")

    async def process_live_package(data, event):
        route_generation = router.transport_generation
        if event.get("event") == "access" and event.get("method") == "temporary_pin":
            async with ctx["lock"]:
                try:
                    if (persistence.fault or not router.ready or router.transport_generation != route_generation
                            or router.ieee != data["ieee_addr"]):
                        raise RegistryStorageError("Registry ou rota bloqueada")
                    history_count = len(registry.data['history'])
                    match = registry.resolve_temporary_access(
                        event, _temporary_access_zone(hass, ctx),
                        clock_observation=ctx["diagnostics"].get("clock_observation"), model_id=router.model_id)
                    if match["status"] == "identified" or len(registry.data['history']) != history_count:
                        # Persist local audit/one-time consumption before
                        # the native audit reads this access event.
                        await save_registry(hass)
                except (ValueError, TypeError, KeyError):
                    # A corrupt local record must never erase the original
                    # access event from the HA audit/logbook.
                    _LOGGER.warning("MFR temporary access resolution invalid; publishing unclassified access")
                    match = {"status": "unmatched"}
                except Exception:
                    _LOGGER.exception("MFR temporary access resolution failed")
                    match = {"status": "unmatched"}
                data["temporary_match"] = match
        event_context = Context()
        hass.bus.async_fire(MFR_PACKAGE_EVENT, deepcopy(data), context=event_context)
        audit = ctx.get('native_access_audit')
        if audit is not None:
            try:
                await audit.process(data, route_generation, event_context)
            except Exception:
                _LOGGER.exception('MFR: auditoria nativa falhou')


    async def on_package_mqtt_event(msg):
        channel = msg.topic.rsplit("/", 1)[-1]
        if channel == "access_recovery":
            if not router.ready or getattr(msg, "retain", False) or msg.topic != f"{router.base_topic}/intelbras_mfr/access_recovery":
                return
            if not isinstance(msg.payload, str) or len(msg.payload)>1024:
                return
            try:
                envelope = json.loads(msg.payload)
                if not isinstance(envelope, dict) or set(envelope) != {"model_id", "event"} or envelope["model_id"] != router.model_id:
                    return
                event = valid_recovery_access(envelope["event"], router.ieee)
                if event is None:
                    return
                generation = router.transport_generation
                async with access_delivery_lock:
                    if router.transport_generation != generation or not router.ready or router.ieee != event["ieee_addr"]:
                        return
                    if await recover_access(hass,ctx,event,_temporary_access_zone(hass,ctx),save_registry):
                        if router.transport_generation == generation and router.ieee == event["ieee_addr"]:
                            await acknowledge_access(event)
            except Exception:
                _LOGGER.exception("MFR: access recovery failed; receipt withheld")
            return
        if channel == "events":
            data = package_event_data(router, msg, channel)
            if data is None:
                return
            event = data["payload_json"]
            if event.get("event") != "access":
                await on_live_position(event)
                await process_live_package(data,event)
                return
            generation = router.transport_generation
            async with access_delivery_lock:
                if not router.ready or router.transport_generation != generation or router.ieee != data["ieee_addr"]:
                    return
                valid = valid_recovery_access(event, router.ieee)
                if valid is None and event.get("method") in ("inside", "fingerprint", "pin", "temporary_pin", "administrator_pin", "remote"):
                    return
                history = ctx.get("access_history")
                if valid is not None and history is not None:
                    key = delivery_key(event)
                    if await history.contains(key) is True:
                        if not persistence.fault and router.transport_generation == generation:
                            if event.get("method") != "temporary_pin" or await recover_access(
                                    hass,ctx,event,_temporary_access_zone(hass,ctx),save_registry):
                                if router.transport_generation == generation:
                                    await acknowledge_access(event)
                        return
                    if router.transport_generation != generation or router.ieee != event["ieee_addr"]:
                        return
                    at = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
                    prior_temporary = event.get("method") == "temporary_pin" and any(
                        h.get("action") == "temporary_access_correlated" and h.get("credential_id") == event.get("credential_id")
                        and h.get("observed_at") == event["observed_at"] for h in registry.data["history"])
                    if (datetime.now(timezone.utc)-at).total_seconds() > 30 or prior_temporary:
                        if await recover_access(hass,ctx,event,_temporary_access_zone(hass,ctx),save_registry):
                            if router.transport_generation == generation:
                                await acknowledge_access(event)
                        return
                await process_live_package(data,event)
                if valid is not None and history is not None and not persistence.fault and router.transport_generation == generation:
                    if await history.contains(key) is True:
                        await acknowledge_access(event)
            return
        if channel == "enroll_status":
            data = package_event_data(router, msg, channel)
            if data is None:
                return
            from .enrollment_rx36 import conclude
            from .enrollment_progress import observe as observe_progress
            monitor = ctx.get("enrollment_monitor")
            preparation = monitor.snapshot() if monitor is not None else None
            await conclude(hass, ctx, data["payload_json"], lambda: save_registry(hass))
            await observe_progress(ctx, data["payload_json"], preparation)
        if channel in ('credential_delete_confirmed', 'credential_delete_non_success'):
            data = package_event_data(router, msg, channel)
            removal = ctx.get('credential_removal')
            if data is not None and removal is not None:
                try:
                    await removal.receive(channel, data['payload_json'], Context())
                except Exception:
                    _LOGGER.exception('MFR: processamento RX37 falhou; não repita a remoção')
        if channel == 'user_delete_confirmed':
            data = package_event_data(router, msg, channel)
            user_removal = ctx.get('user_removal')
            if data is not None and user_removal is not None:
                try:
                    await user_removal.receive(data['payload_json'], Context())
                except Exception:
                    _LOGGER.exception('MFR: processamento CF falhou; não repita exclusão')
        if channel == 'user_policy_diagnostic':
            data = package_event_data(router, msg, channel)
            policy_edit = ctx.get('policy_edit')
            if data is not None and policy_edit is not None:
                policy_edit.spawn(policy_edit.diagnostic(data['payload_json'], Context()))
        # registry_confirmed is forwarded exclusively by on_application_event
        # after processing the Registry to avoid duplicate GUI automations.
        if channel != "registry_confirmed":
            await fire_package_event(msg, channel)

    async def on_transport_event(msg):
        # SRSP=0 is not evidence that a credential was physically created.
        if getattr(msg, "retain", False):
            return
        if not router.ready or not isinstance(msg.payload, str) or len(msg.payload) > 1024:
            return
        try:
            event = json.loads(msg.payload)
        except (ValueError, TypeError):
            return
        async with ctx["lock"]:
            if persistence.fault:
                return
            if registry.apply_transport_event(event, router.ieee):
                await save_registry(hass)

    try:
        await _async_setup_notification_audit(hass, ctx)
        await _async_setup_access_audit_storage(hass, ctx)
        from .audit_presentation import attach as attach_audit_presentation
        attach_audit_presentation(hass, ctx)
        from .access_history import AccessHistory
        ctx['access_history'] = AccessHistory(hass, ctx, hass.config.path('.storage', f'{DOMAIN}_access_history.sqlite3'))
        await ctx['access_history'].load()
        from .access_audit import AccessAudit
        ctx['native_access_audit'] = AccessAudit(hass, ctx, Context)
        ctx["unsubs"].append(async_dispatcher_connect(hass, MQTT_CONNECTION_STATE, on_broker_state))
        from .router import initial_broker_state
        on_broker_state(initial_broker_state(hass))
        ctx["unsubs"].append(await mqtt.async_subscribe(
            hass, router.bridge_state_topic, on_bridge_state, qos=1))
        ctx["unsubs"].append(await mqtt.async_subscribe(
            hass, router.bridge_devices_topic, on_inventory, qos=1))
        ctx["unsubs"].append(await mqtt.async_subscribe(
            hass, router.registry_confirmed_topic, on_application_event, qos=1))
        ctx["unsubs"].append(await mqtt.async_subscribe(
            hass, router.transport_status_topic, on_transport_event, qos=1))
        ctx["unsubs"].append(await mqtt.async_subscribe(
            hass, f"{router.base_topic}/intelbras_mfr/+", on_package_mqtt_event, qos=1))
    except Exception:
        for unsubscribe in ctx["unsubs"]:
            if callable(unsubscribe):
                unsubscribe()
        hass.data.pop(DOMAIN, None)
        if ctx.get("native_access_audit") is not None:
            await ctx["native_access_audit"].close()
        if ctx.get("access_audit_storage") is not None:
            await ctx["access_audit_storage"].close()
        if ctx.get("notification_audit") is not None:
            await ctx["notification_audit"].close()
        raise

    refresh_sensor(hass)
    from .temporary_recovery import expire as expire_temporary
    from homeassistant.helpers.event import async_track_time_interval

    async def recover_temporary(_now):
        async with ctx['lock']:
            if hass.data.get(DOMAIN) is not ctx or persistence.fault:
                return
            if expire_temporary(registry, ctx.get('temporary_in_flight', ())):
                try:
                    await save_registry(hass)
                except HomeAssistantError:
                    _LOGGER.error('MFR: temporary operation recovery could not be persisted')

    await recover_temporary(None)
    ctx['unsubs'].append(async_track_time_interval(hass, recover_temporary, timedelta(seconds=5)))
    async_setup_services(hass)
    _setup_selection_presentation(hass, ctx)
    _LOGGER.info("MFR registry loaded from %s; waiting for bridge/devices; %s",
                 origin, registry.summary())
    return True


def _setup_selection_presentation(hass, ctx):
    from .registry_projection import native_view
    presentation = SelectionPresentation(hass, SENSOR_ID, lambda: hass.data.get(DOMAIN) is ctx,
                                         registry_view=lambda: native_view(hass, ctx))
    events = NativeSelectionEvents(hass, presentation, Context)
    source = events

    async def authorize_refresh(call):
        # Trusted system continuations are allowed, but a user-driven call
        # must have an active administrator. Selection is shared runtime state.
        if hass.data.get(DOMAIN) is not ctx or call.context is None:
            raise HomeAssistantError('Integração indisponível.')
        uid = call.context.user_id
        if uid is not None:
            user = await hass.auth.async_get_user(uid)
            if user is None or not user.is_active or not user.is_admin:
                raise HomeAssistantError('A operação exige um administrador ativo.')
        if hass.data.get(DOMAIN) is not ctx:
            raise HomeAssistantError('Integração indisponível.')

    async def refresh_users(call):
        await authorize_refresh(call)
        await source.refresh_users(call.context)

    async def refresh_credentials(call):
        await authorize_refresh(call)
        await source.refresh_credentials(call.context)


    for name, handler in (("refresh_users", refresh_users),
                          ("refresh_credentials", refresh_credentials)):
        register_internal(ctx, name, handler, schema=vol.Schema({}))

    ctx["selection_events"] = events
    last_selection = None

    def selection_changed():
        nonlocal last_selection
        current = (events.user, events.credential, events.credential_identity,
                   events.generation, events.name_pending)
        if current != last_selection:
            last_selection = current
            if hass.data.get(DOMAIN) is ctx:
                hass.bus.async_fire("intelbras_mfr_selection_changed")

    events.listeners.add(selection_changed)

    async def read_administrative_selection(call):
        return await events.read_selection()


    async def clear_new_profile_draft(call):
        await events.clear_new_profile(call.data["expected_name"], call.context)

    async def authorize_name(call):
        if not call.context.user_id:
            raise HomeAssistantError('Administrador identificado obrigatório.')
        await ctx['enrollment_monitor'].authorize(call.context)

    async def name_form_read(call):
        await authorize_name(call)
        name = events.new_profile_view()
        if not isinstance(name, str):
            raise HomeAssistantError('Formulário indisponível.')
        return {'name': name, 'transmitted': False}

    async def name_form_save(call):
        await authorize_name(call)
        try:
            name = await events.replace_new_profile_name(call.data['expected'], call.data['name'], call.context)
        except ValueError as exc:
            raise HomeAssistantError(str(exc)) from exc
        return {'name': name, 'transmitted': False}

    hass.services.async_register(DOMAIN, 'name_form_read', name_form_read,
        schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, 'name_form_save', name_form_save,
        schema=vol.Schema({vol.Required('expected'): vol.All(str, vol.Length(max=80)),
                           vol.Required('name'): vol.All(str, vol.Length(max=80))}),
        supports_response=SupportsResponse.ONLY)

    register_internal(ctx, "clear_new_profile_draft", clear_new_profile_draft,
                                 schema=vol.Schema({"expected_name": str}))

    async def select_administrative_user(call):
        return await events.select_confirmed_user(call.data["option"], call.context)

    register_internal(ctx, "read_administrative_selection", read_administrative_selection,
                                 schema=vol.Schema({}))
    register_internal(ctx, "select_administrative_user", select_administrative_user,
                                 schema=vol.Schema({"option": str}))


    @callback
    def on_reload(event):
        events.schedule_full()

    ctx["unsubs"].append(hass.bus.async_listen("homeassistant_started", on_reload))
    ctx["unsubs"].append(hass.bus.async_listen("automation_reloaded", on_reload))
    events.schedule_full()


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Only UI entries may start a runtime; recognize old YAML to warn safely."""
    cfg = config.get(DOMAIN)
    if cfg is None:
        return True
    config_entries = getattr(hass, "config_entries", None)
    if config_entries is not None and config_entries.async_entries(DOMAIN):
        _LOGGER.warning("MFR Registry: config entry exists; ignoring legacy YAML")
        return True
    _LOGGER.error("MFR Registry: configuração YAML aposentada. Remova a declaração "
                  "intelbras_mfr de configuration.yaml e adicione a integração pela "
                  "interface, preservando .storage e as opções de roteamento. Nenhum runtime iniciado.")
    return True


async def _async_setup_notification_audit(hass, ctx):
    """Load verified bookkeeping before subscriptions and correlate classified events."""
    key = f"{DOMAIN}_notification_audit"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    audit = NotificationAudit(hass, VerifiedPreferenceStore(hass, store, key, valid_audit),
                              lambda: hass.data.get(DOMAIN) is ctx, ctx["router"])
    await audit.load()
    ctx["notification_audit"] = audit
    ctx["security"].audit = audit







async def _async_setup_policy_storage(hass, ctx):
    from .policy_storage import PolicyStorage, valid_policy_storage

    key = f"{DOMAIN}_policy_drafts"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    staged = PolicyStorage(hass, VerifiedPreferenceStore(hass, store, key, valid_policy_storage),
                           lambda: hass.data.get(DOMAIN) is ctx)
    await staged.load()
    ctx["policy_storage"] = staged

    async def authorize(call):
        user_id = call.context.user_id
        user = await hass.auth.async_get_user(user_id) if user_id else None
        if user is None or not user.is_active or not user.is_admin:
            raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        if not hass.is_running:
            raise HomeAssistantError("Aguarde a inicialização do Home Assistant")




async def _async_setup_enrollment_mode_storage(hass, ctx):
    from .enrollment_mode_storage import EnrollmentModeStorage, valid_mode_storage

    key = f"{DOMAIN}_enrollment_mode"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    staged = EnrollmentModeStorage(hass, VerifiedPreferenceStore(hass, store, key, valid_mode_storage),
                           lambda: hass.data.get(DOMAIN) is ctx)
    await staged.load()
    ctx["enrollment_mode_storage"] = staged

    @callback
    def mode_changed():
        hass.bus.async_fire("intelbras_mfr_enrollment_mode_changed")

    staged.listeners.add(mode_changed)

    async def authorize(call):
        user_id = call.context.user_id
        user = await hass.auth.async_get_user(user_id) if user_id else None
        if user is None or not user.is_active or not user.is_admin:
            raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        if not hass.is_running:
            raise HomeAssistantError("Aguarde a inicialização do Home Assistant")




async def _async_setup_administrative_results(hass, ctx):
    from .administrative_results import AdministrativeResultStorage, valid_result_storage, RESULT_KEYS

    key = f"{DOMAIN}_administrative_results"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    staged = AdministrativeResultStorage(hass, VerifiedPreferenceStore(hass, store, key, valid_result_storage),
                           lambda: hass.data.get(DOMAIN) is ctx)
    await staged.load()
    ctx["administrative_results"] = staged

    async def authorize(call):
        user_id = call.context.user_id
        user = await hass.auth.async_get_user(user_id) if user_id else None
        if user is None or not user.is_active or not user.is_admin:
            raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        if not hass.is_running:
            raise HomeAssistantError("Aguarde a inicialização do Home Assistant")



    async def set_administrative_result(call):
        if call.context.user_id is not None:
            user = await hass.auth.async_get_user(call.context.user_id)
            if user is None or not user.is_active or not user.is_admin:
                raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        await staged.set_result(call.data["key"], call.data["value"])

    register_internal(ctx, "set_administrative_result", set_administrative_result,
        schema=vol.Schema({vol.Required("key"): vol.In(RESULT_KEYS), vol.Required("value"): str}))


async def _async_setup_access_audit_storage(hass, ctx):
    from .access_audit_storage import AccessAuditStorage, valid_access_audit_file

    key = f"{DOMAIN}_access_audit"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    staged = AccessAuditStorage(hass, VerifiedPreferenceStore(hass, store, key, valid_access_audit_file),
                                lambda: hass.data.get(DOMAIN) is ctx)
    await staged.load()
    ctx["access_audit_storage"] = staged

    async def authorize(call):
        user_id = call.context.user_id
        user = await hass.auth.async_get_user(user_id) if user_id else None
        if user is None or not user.is_active or not user.is_admin:
            raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        if not hass.is_running:
            raise HomeAssistantError("Aguarde a inicialização do Home Assistant")




def _setup_new_profile_policy(hass, ctx):
    from .policy_draft import NewProfilePolicy

    draft = NewProfilePolicy(hass, lambda: hass.data.get(DOMAIN) is ctx, ctx["policy_storage"])
    edit = NewProfilePolicy(hass, lambda: hass.data.get(DOMAIN) is ctx, ctx["policy_storage"], "ce")
    ctx["edit_profile_policy"] = edit
    ctx["new_profile_policy"] = draft

    async def policy_form_read(call):
        await ctx['enrollment_monitor'].authorize(call.context)
        chosen = draft if call.data['kind'] == 'cd' else edit
        return {'kind': chosen.kind, 'fields': chosen.form_fields(), 'transmitted': False}

    async def policy_form_replace(call):
        await ctx['enrollment_monitor'].authorize(call.context)
        chosen = draft if call.data['kind'] == 'cd' else edit
        fields = await chosen.replace_form(call.data['expected'], call.data['fields'], call.context)
        return {'kind': chosen.kind, 'fields': fields, 'transmitted': False}

    hass.services.async_register(DOMAIN, 'policy_form_read', policy_form_read,
        schema=vol.Schema({vol.Required('kind'): vol.In(('cd', 'ce'))}),
        supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, 'policy_form_replace', policy_form_replace,
        schema=vol.Schema({vol.Required('kind'): vol.In(('cd', 'ce')),
                           vol.Required('expected'): dict, vol.Required('fields'): dict}),
        supports_response=SupportsResponse.ONLY)

    async def policy_form_review(call):
        from .policy_draft import action_binding
        await ctx['enrollment_monitor'].authorize(call.context)
        if not call.context.user_id:
            raise HomeAssistantError('Administrador identificado obrigatório.')
        kind = call.data['kind']
        chosen = draft if kind == 'cd' else edit
        coordinator = ctx['profile_creation'] if kind == 'cd' else ctx['policy_edit']
        account_id = call.data.get('account_id', '')
        if account_id and kind != 'cd':
            raise HomeAssistantError('Vínculo somente na criação de pessoa.')
        account_name = None
        if account_id:
            from .account_link import eligible
            account = await hass.auth.async_get_user(account_id)
            if not eligible(account):
                raise HomeAssistantError('Conta do Home Assistant indisponível.')
            account_name = account.name or 'Sem nome'
        actual = coordinator.draft() if kind == 'cd' else await coordinator.draft()
        fields = chosen.form_fields()
        if actual[-1] != chosen.snapshot():
            raise HomeAssistantError('Rascunho alterado durante a revisão.')
        return {'kind': kind, 'fields': fields, 'target': list(actual[:-1]),
                'binding': action_binding(actual, coordinator.data(), account_id),
                'account_id': account_id, 'account_name': account_name,
                'profile_id': (coordinator.find(coordinator.data(), actual[0]) or {}).get('profile_id') if kind == 'ce' else None, 'transmitted': False}

    async def policy_form_submit(call):
        await ctx['enrollment_monitor'].authorize(call.context)
        if not call.context.user_id:
            raise HomeAssistantError('Administrador identificado obrigatório.')
        account_id = call.data.get('account_id', '')
        if account_id and call.data['kind'] != 'cd':
            raise HomeAssistantError('Vínculo somente na criação de pessoa.')
        if call.data['kind'] == 'cd':
            operation_id = await ctx['profile_creation'].run(call.context, expected_binding=call.data['binding'],
                                                            account_id=account_id, return_operation_id=True)
            started = isinstance(operation_id, str)
        else:
            operation_id = await ctx['policy_edit'].request(call.context, expected_binding=call.data['binding'], return_operation_id=True)
            started = isinstance(operation_id, str)
        return {'started': started is True, **({'operation_id': operation_id} if started else {}), 'physically_confirmed': False, **({'reason': ctx['profile_creation'].block_reason(ctx['profile_creation'].data(), ctx['profile_creation'].draft())} if call.data['kind'] == 'cd' and started is not True else {})}

    hass.services.async_register(DOMAIN, 'policy_form_review', policy_form_review,
        schema=vol.Schema({vol.Required('kind'): vol.In(('cd', 'ce')),
                           vol.Optional('account_id'): vol.Match(r'^(?:[a-f0-9]{32})?$')}),
        supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, 'policy_form_submit', policy_form_submit,
        schema=vol.Schema({vol.Required('kind'): vol.In(('cd', 'ce')),
                           vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$'),
                           vol.Optional('account_id'): vol.Match(r'^(?:[a-f0-9]{32})?$')}),
        supports_response=SupportsResponse.ONLY)


async def _async_setup_enrollment_observation_storage(hass, ctx):
    from .enrollment_observation_storage import EnrollmentObservationStorage, valid_enrollment_observation_file

    key = f"{DOMAIN}_enrollment_observation"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    staged = EnrollmentObservationStorage(hass, VerifiedPreferenceStore(hass, store, key, valid_enrollment_observation_file),
                                          lambda: hass.data.get(DOMAIN) is ctx)
    await staged.load()
    ctx["enrollment_observation_storage"] = staged
    from .enrollment_presentation import attach
    attach(hass, ctx)







def _setup_enrollment_feedback(hass, ctx):
    from homeassistant.helpers.event import async_call_later
    from .enrollment_feedback import EnrollmentFeedback, DURATIONS

    feedback = EnrollmentFeedback(lambda seconds, fn: async_call_later(hass, seconds, fn),
                                  lambda: hass.data.get(DOMAIN) is ctx)
    ctx["enrollment_feedback"] = feedback

    @callback
    def feedback_changed():
        hass.bus.async_fire("intelbras_mfr_feedback_changed")

    feedback.listeners.add(feedback_changed)
    feedback_changed()

    async def authorize(call):
        if call.context.user_id is not None:
            user = await hass.auth.async_get_user(call.context.user_id)
            if user is None or not user.is_active or not user.is_admin:
                raise HomeAssistantError("A operação exige um administrador identificado e ativo")
        if not feedback.available:
            raise HomeAssistantError("Feedback de cadastro indisponível")

    async def start(call):
        await authorize(call)
        feedback.start(call.data["kind"])

    async def reset(call):
        await authorize(call)
        feedback.reset_credential()

    async def set_credential(call):
        await authorize(call)
        feedback.set_credential(call.data["credential_id"])

    register_internal(ctx, "start_enrollment_feedback", start,
        schema=vol.Schema({vol.Required("kind"): vol.In(tuple(DURATIONS))}))
    register_internal(ctx, "reset_enrollment_feedback", reset,
        schema=vol.Schema({}))


def _setup_enrollment_monitor(hass, ctx):
    from .enrollment_monitor import EnrollmentMonitor, OPERATIONS

    monitor = EnrollmentMonitor(hass, ctx)
    ctx["enrollment_monitor"] = monitor



    async def read_enrollment_mode(call):
        await monitor.authorize(call.context)
        return {"mode": ctx["enrollment_mode_storage"].mode or ""}

    async def set_enrollment_mode(call):
        await monitor.set_mode(call.data["option"], call.context)

    register_internal(ctx, "read_enrollment_mode", read_enrollment_mode,
        schema=vol.Schema({}))
    register_internal(ctx, "set_enrollment_mode", set_enrollment_mode,
        schema=vol.Schema({vol.Required("option"): str}))





def _setup_enrollment_assistant(hass, ctx):
    from .enrollment_assistant import EnrollmentAssistant, SERVICE

    assistant = EnrollmentAssistant(hass, ctx)
    ctx['enrollment_assistant'] = assistant

    async def execute(call):
        requested = await assistant.run(call.context, dict(call.data))
        return {"requested": requested is True}

    async def start(call):
        if not getattr(call.context, 'user_id', None):
            raise HomeAssistantError('Administrador identificado obrigatório.')
        result = await execute(call)
        if call.return_response:
            return result

    schema = vol.Schema({
        vol.Optional('expected_selection'): str,
        vol.Optional('expected_generation'): int,
        vol.Optional('expected_profile_id'): vol.Match(r'^[a-f0-9]{32}$'),
        vol.Optional('expected_modality'): str,
        vol.Optional('expected_profile_operation'): str,
        vol.Optional('expected_ieee'): str,
    })
    # The verified profile continuation uses the private dispatcher, not the public entry point.
    register_internal(ctx, SERVICE, execute, schema=schema)
    hass.services.async_register(DOMAIN, SERVICE, start, schema=schema,
                                 supports_response=SupportsResponse.OPTIONAL)


def _setup_profile_creation(hass, ctx):
    from .enrollment_profile_creation import ProfileCreation

    creation = ProfileCreation(hass, ctx, lambda: save_registry(hass))
    ctx['profile_creation'] = creation


async def _setup_credential_removal(hass, ctx):
    from .credential_removal import CredentialRemoval, SERVICE, REQUEST_SERVICE

    from .removal_storage import RemovalStorage, valid_snapshot
    key = f"{DOMAIN}_credential_removal"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    storage = RemovalStorage(VerifiedPreferenceStore(hass, store, key, valid_snapshot))
    await storage.load()
    removal = CredentialRemoval(hass, ctx, lambda: save_registry(hass), storage)
    ctx['credential_removal'] = removal

    async def finalize(call):
        await removal.finalize(call.context)

    async def request(call):
        await removal.request(call.context, expected_binding=call.data.get("binding"))



    hass.services.async_register(DOMAIN, REQUEST_SERVICE, request, schema=vol.Schema({vol.Optional("binding"): vol.Match(r"^[a-f0-9]{64}$")}))
    hass.services.async_register(DOMAIN, SERVICE, finalize, schema=vol.Schema({}))


async def _setup_user_removal(hass, ctx):
    from .user_removal import UserRemoval, valid_snapshot
    from .removal_storage import RemovalStorage
    key = f"{DOMAIN}_user_removal"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    storage = RemovalStorage(VerifiedPreferenceStore(hass, store, key, valid_snapshot), valid_snapshot)
    await storage.load()
    removal = UserRemoval(hass, ctx, lambda: save_registry(hass), storage)
    ctx['user_removal'] = removal

    async def request(call):
        if not await removal.request(call.context, expected_binding=call.data.get("binding")):
            raise HomeAssistantError("Não foi possível iniciar a exclusão. Confira a pessoa e tente novamente.")

    async def finalize(call):
        await removal.finalize(call.context)



    hass.services.async_register(DOMAIN, 'request_user_removal', request, schema=vol.Schema({vol.Optional('binding'): vol.Match(r'^[a-f0-9]{64}$')}))
    hass.services.async_register(DOMAIN, 'finalize_user_removal', finalize, schema=vol.Schema({}))


async def _setup_user_policy_edit(hass, ctx):
    from .user_policy_edit import UserPolicyEdit, valid_snapshot
    from .removal_storage import RemovalStorage
    key = f"{DOMAIN}_user_policy_edit"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    storage = RemovalStorage(VerifiedPreferenceStore(hass, store, key, valid_snapshot), valid_snapshot)
    await storage.load()
    edit = UserPolicyEdit(hass, ctx, lambda: save_registry(hass), storage)
    ctx['policy_edit'] = edit

    async def review(call):
        await edit.review(call.context)

    hass.services.async_register(DOMAIN, 'review_user_policy_edit', review, schema=vol.Schema({}))


def _setup_volume_control(hass, ctx):
    from .volume_control import VolumeControl
    control = VolumeControl(hass, ctx)
    ctx['volume_control'] = control



    async def form_read(call):
        await control.authorize(call.context)
        return control.form_status()

    async def form_apply(call):
        return await control.request(call.context, requested_volume=call.data['volume'], binding=call.data['binding'])

    hass.services.async_register(DOMAIN, 'volume_form_read', form_read,
        schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, 'volume_form_apply', form_apply,
        schema=vol.Schema({vol.Required('volume'): vol.Any(int, float),
                           vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$')}),
        supports_response=SupportsResponse.ONLY)


def _temporary_access_zone(hass, ctx):
    from .time_zone import schedule_zone
    try:
        return schedule_zone(hass, ctx).key
    except ValueError:
        return None


async def _setup_clock_sync(hass, ctx):
    from .clock_sync import ClockSync, valid_snapshot
    key = f"{DOMAIN}_clock_preferences"
    store = Store(hass, 1, key, private=True, atomic_writes=True)
    clock = ClockSync(hass, ctx, VerifiedPreferenceStore(hass, store, key, valid_snapshot))
    await clock.load()
    ctx['clock_sync'] = clock

    async def status(call):
        await clock.authorize(call.context)
        return clock.status()


    async def configure(call):
        return await clock.configure(call.context, call.data['time_zone_override'])

    async def request(call):
        return await clock.request(call.context, call.data['confirmation'], call.data['expected_time_zone'])

    for name, handler, schema in (
        ('clock_sync_status', status, vol.Schema({})),
        ('set_clock_time_zone', configure, vol.Schema({vol.Required('time_zone_override'): str})),
        ('request_clock_sync', request, vol.Schema({vol.Required('confirmation'): str, vol.Required('expected_time_zone'): str})),
    ):
        hass.services.async_register(DOMAIN, name, handler, schema=schema, supports_response=SupportsResponse.ONLY)


def _setup_enrollment_controls(hass, ctx):
    from .enrollment_controls import EnrollmentControls, CANCEL_SERVICE, REVIEW_SERVICE

    controls = EnrollmentControls(hass, ctx, lambda: save_registry(hass))
    ctx['enrollment_controls'] = controls

    @callback
    def invalidate_review(_event):
        if hass.data.get(DOMAIN) is ctx and not controls.closed:
            controls.invalidate_draft()

    from .registry_projection import EVENT as PROJECTION_EVENT
    ctx['unsubs'].append(hass.bus.async_listen(PROJECTION_EVENT, invalidate_review))

    async def cancel(call):
        requested = await controls.cancel(call.context, expected_operation_id=call.data.get('expected_operation_id'))
        if call.return_response:
            return {'requested': requested is True}

    async def review(call):
        await controls.review(call.context)

    hass.services.async_register(DOMAIN, CANCEL_SERVICE, cancel, schema=vol.Schema({vol.Optional('expected_operation_id'): vol.Match(r'^[a-f0-9]{32}$')}), supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, REVIEW_SERVICE, review, schema=vol.Schema({}))


def _setup_enrollment_deadlines(hass, ctx):
    from homeassistant.helpers.event import async_call_later
    from .enrollment_deadline import EnrollmentDeadlines, DURATIONS
    from .enrollment_confirmation import committed_registry
    from .enrollment_references import exact_operation, projection
    from .enrollment_operation import valid_binding
    from .enrollment_pending import state as pending_state, latch_state, REVIEW, CANCEL

    from .enrollment_recovery import EnrollmentRecovery

    async def persist():
        await save_registry(hass)

    def schedule(seconds, fn):
        # HA's async_call_later accepts a callback; keep recovery on the loop.
        return async_call_later(hass, seconds, callback(fn))

    recovery = EnrollmentRecovery(hass, ctx, persist, schedule, hass.async_create_task)
    ctx['enrollment_recovery'] = recovery
    deadlines = EnrollmentDeadlines(schedule, hass.bus.async_fire,
        lambda: hass.data.get(DOMAIN) is ctx, on_expire=recovery.expired)
    ctx['enrollment_deadlines'] = deadlines

    async def authorize(call):
        if call.context.user_id is not None:
            user = await hass.auth.async_get_user(call.context.user_id)
            if user is None or not user.is_active or not user.is_admin:
                raise HomeAssistantError('A operação exige um administrador identificado e ativo')
        if not deadlines.available:
            raise HomeAssistantError('Prazo de cadastro indisponível')

    async def start(call):
        await authorize(call)
        kind, nonce = call.data['kind'], call.data['operation_id']
        async with ctx['lock']:
            data = committed_registry(ctx['registry'], ctx['persistence'])
            op = exact_operation(data, kind, nonce) if data is not None else None
            pending_key = 'pending' if kind == 'credential' else 'profile_pending'
            flags = {'pending': pending_state(data, 'credential'),
                     'profile_pending': pending_state(data, 'profile'),
                     'review_required': latch_state(data, REVIEW),
                     'cancel_attempted': latch_state(data, CANCEL)}
            flag = flags[pending_key]
            if (op is None or op.get('state') != 'published' or not valid_binding(op)
                    or op['generation'] != data['generation']
                    or projection(data).get(kind, {}).get('operation_id') != nonce
                    or flag != 'on'
                    or any(state != 'off' for key, state in flags.items()
                           if key != pending_key)):
                raise HomeAssistantError('Prazo exige operação publicada e pendência persistente')
            deadlines.start(kind, nonce)

    async def cancel(call):
        await authorize(call)
        deadlines.cancel(call.data['kind'], call.data['operation_id'])

    async def read(call):
        await authorize(call)
        return {kind: deadlines.state(kind) for kind in DURATIONS}

    register_internal(ctx, 'start_enrollment_deadline', start,
        schema=vol.Schema({vol.Required('kind'): vol.In(tuple(DURATIONS)), vol.Required('operation_id'): str}))




async def async_setup_entry(hass: HomeAssistant, entry) -> bool:
    """Set up one runtime per UI configuration entry."""
    if DOMAIN in hass.data:
        _LOGGER.error("MFR Registry: duplicate UI entry refused")
        return False
    cfg = dict(entry.data)
    cfg.update(entry.options)
    if cfg.get("model_id") == "LC0001":
        from .model_catalog import model_profile
        # Do not accidentally run CBC services on a managed registry.
        if not model_profile("LC0001")["ha_admitted"]:
            _LOGGER.error("MFR: managed HA runtime not yet admitted")
            return False
        from .managed_runtime import async_setup_managed_entry
        return await async_setup_managed_entry(hass, entry, cfg)
    if not await _async_start_runtime(hass, cfg, origin="entry"):
        return False
    from .access_permissions import OPTION, operator_ids
    hass.data[DOMAIN]["entry_id"] = entry.entry_id
    hass.data[DOMAIN][OPTION] = operator_ids(cfg.get(OPTION))
    try:
        await _async_setup_policy_storage(hass, hass.data[DOMAIN])
        await _async_setup_administrative_results(hass, hass.data[DOMAIN])
        from .result_presentation import attach as attach_result_presentation
        attach_result_presentation(hass, hass.data[DOMAIN])
        _setup_new_profile_policy(hass, hass.data[DOMAIN])
        await _async_setup_enrollment_mode_storage(hass, hass.data[DOMAIN])
        _setup_enrollment_monitor(hass, hass.data[DOMAIN])
        _setup_enrollment_feedback(hass, hass.data[DOMAIN])
        _setup_enrollment_deadlines(hass, hass.data[DOMAIN])
        _setup_enrollment_assistant(hass, hass.data[DOMAIN])
        _setup_enrollment_controls(hass, hass.data[DOMAIN])
        _setup_profile_creation(hass, hass.data[DOMAIN])
        await _setup_credential_removal(hass, hass.data[DOMAIN])
        await _setup_user_removal(hass, hass.data[DOMAIN])
        await _setup_user_policy_edit(hass, hass.data[DOMAIN])
        from .coordinator_presentation import attach as attach_coordinator_presentation
        attach_coordinator_presentation(hass, hass.data[DOMAIN])
        await _setup_clock_sync(hass, hass.data[DOMAIN])
        _setup_volume_control(hass, hass.data[DOMAIN])
        from .enrollment_profile_continuation import ProfileContinuation
        hass.data[DOMAIN]['profile_continuation'] = ProfileContinuation(
            hass, hass.data[DOMAIN], lambda: save_registry(hass), hass.async_create_task)
        await _async_setup_enrollment_observation_storage(hass, hass.data[DOMAIN])
        from .alert_presentation import async_setup_device_picture
        await async_setup_device_picture(hass)
        await hass.config_entries.async_forward_entry_setups(entry, ["lock", "sensor", "switch", "number", "event"])
    except Exception:
        await _async_stop_runtime(hass)
        raise
    # Do not remove a legacy entity until the new platform setup succeeded.
    from .event import remove_replaced_sensor
    try:
        remove_replaced_sensor(hass, entry.entry_id)
    except Exception:
        _LOGGER.exception("MFR: obsolete access sensor registry cleanup failed")
    await async_setup_alert_presentation(hass)
    from .dashboard_presentation import DashboardPresentation
    dashboard = DashboardPresentation(hass, entry.entry_id)
    hass.data[DOMAIN]['dashboard_presentation'] = dashboard
    await dashboard.ensure()
    # Native recovery is bound to this runtime, not a publicly fired bus event.
    from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
    recovery = hass.data[DOMAIN]['enrollment_recovery']
    removal = hass.data[DOMAIN]['credential_removal']
    user_removal = hass.data[DOMAIN]['user_removal']
    policy_edit = hass.data[DOMAIN]['policy_edit']
    if hass.is_running:
        recovery.startup()
        removal.startup(Context())
        user_removal.startup(Context())
        policy_edit.startup(Context())
        from .enrollment_deadline import RELOAD_EVENT
        hass.bus.async_fire(RELOAD_EVENT)
    else:
        @callback
        def recover_on_start(_event):
            recovery.startup()
            removal.startup(Context())
            user_removal.startup(Context())
            policy_edit.startup(Context())
            hass.async_create_task(dashboard.ensure())
        hass.data[DOMAIN]['unsubs'].append(
            hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, recover_on_start))
    entry.async_on_unload(entry.add_update_listener(_async_entry_updated))
    return True


async def _async_entry_updated(hass: HomeAssistant, entry) -> None:
    """Apply command permission live; reload only if routing changes.
    
    Permissions do not affect MQTT subscriptions or cached telemetry."""
    cfg = dict(entry.data)
    cfg.update(entry.options)
    ctx = hass.data.get(DOMAIN)
    if ctx is not None and ctx.get("origin") == "entry":
        try:
            route_config = (
                mqtt_base(cfg.get("base_topic"), cfg.get("mqtt_topic")),
                normalize_ieee(cfg["ieee_addr"]) if cfg.get("ieee_addr") else None,
            )
        except (ValueError, TypeError):
            # Keep the live route intact. The normal reload will validate and
            # refuse an invalid destination instead of silently accepting it.
            _LOGGER.warning("MFR Registry: options have invalid routing data")
        else:
            if route_config == ctx["runtime_routing_config"]:
                from .access_permissions import OPTION, operator_ids
                selected = operator_ids(cfg.get(OPTION))
                if selected != ctx.get(OPTION):
                    ctx[OPTION] = selected
                enabled = cfg.get("allow_transmit") is True
                if enabled != ctx["allow_transmit"]:
                    ctx["allow_transmit"] = enabled
                    _LOGGER.info("MFR command transmission %s via UI options",
                                 "enabled" if enabled else "disabled")
                return
    # MQTT base or preferred IEEE changed: old readings cannot be trusted.
    await hass.config_entries.async_reload(entry.entry_id)


async def _async_stop_runtime(hass: HomeAssistant) -> None:
    ctx = hass.data.get(DOMAIN)
    if ctx is None:
        return
    if ctx.get('dashboard_presentation') is not None:
        await ctx['dashboard_presentation'].close()
    if ctx.get('volume_control') is not None:
        await ctx['volume_control'].close()
    if ctx.get('clock_sync') is not None:
        await ctx['clock_sync'].close()
    if ctx.get('policy_edit') is not None:
        await ctx['policy_edit'].close()
    if ctx.get('user_removal') is not None:
        await ctx['user_removal'].close()
    if ctx.get('credential_removal') is not None:
        await ctx['credential_removal'].close()
    if ctx.get('profile_creation') is not None:
        await ctx['profile_creation'].close()
    if ctx.get('profile_continuation') is not None:
        await ctx['profile_continuation'].close()
    if ctx.get('enrollment_controls') is not None:
        await ctx['enrollment_controls'].close()
    if ctx.get('enrollment_assistant') is not None:
        await ctx['enrollment_assistant'].close()
    if ctx.get('enrollment_recovery') is not None:
        await ctx['enrollment_recovery'].close()
    ctx = hass.data.pop(DOMAIN, None)
    if ctx is None:
        return
    for remove in ctx["unsubs"]:
        if callable(remove):
            remove()
    if callable(ctx["state_unsub"]):
        ctx["state_unsub"]()
    if ctx.get("selection_events") is not None:
        await ctx["selection_events"].close()
    if ctx.get("alert_preferences") is not None:
        await ctx["alert_preferences"].close()
    if ctx.get("native_access_audit") is not None:
        await ctx["native_access_audit"].close()
    if ctx.get("notification_audit") is not None:
        await ctx["notification_audit"].close()
    if ctx.get("enrollment_deadlines") is not None:
        ctx["enrollment_deadlines"].close()
    if ctx.get("enrollment_feedback") is not None:
        ctx["enrollment_feedback"].close()
    if ctx.get("enrollment_mode_storage") is not None:
        await ctx["enrollment_mode_storage"].close()
    if ctx.get("policy_storage") is not None:
        await ctx["policy_storage"].close()
    if ctx.get("administrative_results") is not None:
        await ctx["administrative_results"].close()
    if ctx.get("access_audit_storage") is not None:
        await ctx["access_audit_storage"].close()
    if ctx.get("enrollment_observation_storage") is not None:
        await ctx["enrollment_observation_storage"].close()
    # Don't delete .storage: users, credentials and uncertain operations persist.
    for name in tuple(hass.services.async_services().get(DOMAIN, {})):
        hass.services.async_remove(DOMAIN, name)


async def async_unload_entry(hass: HomeAssistant, entry) -> bool:
    ctx = hass.data.get(DOMAIN)
    if ctx is None:
        return True
    if ctx.get("managed_runtime") is not None:
        if not await hass.config_entries.async_unload_platforms(entry, ["lock", "sensor", "event", "switch", "number"]):
            return False
        if ctx.get("dashboard_presentation"):
            await ctx["dashboard_presentation"].close()
        if ctx.get("remove_managed_services"):
            ctx["remove_managed_services"]()
        await ctx["managed_runtime"].close()
        hass.data.pop(DOMAIN, None)
        return True
    if not await hass.config_entries.async_unload_platforms(entry, ["lock", "sensor", "switch", "number", "event"]):
        return False
    await _async_stop_runtime(hass)
    return True
