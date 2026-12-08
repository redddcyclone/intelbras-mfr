"""Native lock: no optimistic state, physical evidence only."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

from homeassistant.components import mqtt
from homeassistant.components.lock import LockEntity
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN
from .access_permissions import require
from .device_identity import device_info, model_name, PICTURE_READY, picture_url
from .enrollment_confirmation import committed_registry
from .enrollment_operation import ACTIVE
from .remote_access import remember

POSITION_TIMEOUT = 15.0


async def async_setup_entry(hass, entry, async_add_entities):
    ctx = hass.data[DOMAIN]
    async_add_entities([IntelbrasMFRLock(hass, ctx, entry.entry_id)])


class IntelbrasMFRLock(LockEntity):
    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_icon = "mdi:door-closed-lock"
    _attr_suggested_object_id = "intelbras_mfr"

    def __init__(self, hass, ctx, entry_id: str) -> None:
        self.hass = hass
        router = ctx.get("router")
        self._attr_device_info = device_info(entry_id, router)
        self._attr_name = None
        url = picture_url(router)
        if url and url in hass.data.get(PICTURE_READY, set()):
            self._attr_entity_picture = url
        self._ctx = ctx
        self._removed = False
        self._pending_position = None
        # Keep the entity identity stable across reloads.
        self._attr_unique_id = f"intelbras_mfr_{entry_id}_native_lock"

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._removed = False
        self._ctx["listeners"].add(self.async_write_ha_state)

    async def async_will_remove_from_hass(self) -> None:
        self._removed = True
        if self._pending_position is not None and not self._pending_position.done():
            self._pending_position.set_result("unavailable")
        self._ctx["listeners"].discard(self.async_write_ha_state)
        await super().async_will_remove_from_hass()

    @property
    def available(self) -> bool:
        runtime = self._ctx.get("managed_runtime")
        return runtime.native_available() if runtime is not None else self._ctx["router"].available

    @property
    def assumed_state(self) -> bool:
        # Last-known (disk-restored) position is not a fresh physical report.
        # HA can show both commands rather than implying certainty.
        return self._ctx["lock_state_source"] in ("restored", "mqtt_retained", "mqtt_cached", "stale")

    @property
    def is_locked(self) -> bool | None:
        if not self.available:
            return None
        state = self._ctx["lock_state"]
        if state == "locked":
            return True
        if state == "unlocked":
            return False
        return None

    @property
    def is_jammed(self) -> bool:
        return self.available and self._ctx["lock_state"] == "jammed"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        route = self._ctx["router"].snapshot()
        return {
            "mfr_routing_status": route["status"],
            "mfr_control_enabled": self._ctx["managed_runtime"]._allow_transmit() is True
                if self._ctx.get("managed_runtime") is not None else self._ctx.get("allow_transmit") is True,
            "mfr_friendly_name": route["friendly_name"],
            "mfr_state_source": self._ctx["lock_state_source"],
            "mfr_last_known_state": self._ctx["lock_state"],
            "mfr_bridge_state": route["bridge_state"],
            "mfr_broker_connected": route["broker_connected"],
            "mfr_state_reported_at": self._ctx["lock_state_reported_at"],
            "mfr_state_restored": self._ctx["lock_state_source"] == "restored",
        }

    def _guard(self, ticket=None):
        ctx = self._ctx
        if (self._removed or not self.hass.is_running
                or self.hass.data.get(DOMAIN) is not ctx):
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_unavailable")
        if ctx.get("allow_transmit") is not True:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_transmission_disabled")
        data = committed_registry(ctx['registry'], ctx['persistence'])
        if (data is None or any(op.get('state') in ACTIVE for op in data['operations'])
                or not ctx['credential_removal'].enrollment_idle()
                or not ctx['credential_removal'].interlock()
                or not ctx['user_removal'].interlock()
                or not ctx['policy_edit'].interlock()
                or not ctx['clock_sync'].ready()
                or ctx['clock_sync'].lock.locked()
                or ctx['volume_control'].lock.locked()
                or ctx['enrollment_controls'].lock.locked()
               ):
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_administrative_block")
        try:
            router = ctx['router']
            return router.require_ticket() if ticket is None else router.verify_ticket(ticket)
        except ValueError as exc:
            raise HomeAssistantError(str(exc)) from exc

    async def _send(self, key: str) -> None:
        context = self._context
        runtime = self._ctx.get("managed_runtime")
        if runtime is not None:
            if self._removed or self.hass.data.get(DOMAIN) is not self._ctx:
                raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_unavailable")
            try:
                await runtime.native_position_request(context,
                    "locked" if key == "mfr_remote_lock" else "unlocked")
            except (ValueError, OSError, asyncio.TimeoutError) as exc:
                raise HomeAssistantError("Operação não confirmada ou indisponível. Consulte a autorização e a posição física antes de repetir.") from exc
            return
        await require(self.hass, self._ctx, context, system=True)
        # Do not queue another remote intent while awaiting a physical report.
        ctx = self._ctx
        if ctx['lock'].locked() or self._pending_position is not None:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_busy")
        pending = asyncio.get_running_loop().create_future()
        self._pending_position = pending
        expected = "locked" if key == "mfr_remote_lock" else "unlocked"
        sent_at = None
        ticket = None

        def observe_position():
            if pending.done() or sent_at is None:
                return
            try:
                ctx['router'].verify_ticket(ticket)
            except ValueError:
                pending.set_result("unavailable")
                return
            if (self._removed or not self.hass.is_running
                    or self.hass.data.get(DOMAIN) is not ctx):
                pending.set_result("unavailable")
                return
            if (ctx['lock_state_source'] != 'mqtt_report'
                    or ctx.get('active_ieee') != ticket['ieee']):
                return
            try:
                reported_at = datetime.fromisoformat(ctx['lock_state_reported_at'])
                if reported_at.tzinfo is None or reported_at < sent_at:
                    return
            except (TypeError, ValueError):
                return
            state = ctx['lock_state']
            if state in (expected, 'jammed'):
                pending.set_result(state)

        ctx['listeners'].add(observe_position)
        try:
            async with ctx['lock']:
                await require(self.hass, ctx, context, system=True)
                ticket = self._guard()
                await mqtt.async_publish(
                    self.hass, ticket['topic'], '{"mfr_arm":1}', qos=1, retain=False
                )
                await asyncio.sleep(0.350)
                await require(self.hass, ctx, context, system=True)
                self._guard(ticket)
                sent_at = datetime.now(timezone.utc)
                token = (remember(ctx, ticket, getattr(context, 'user_id', None), sent_at)
                         if key == "mfr_remote_unlock" else None)
                await mqtt.async_publish(
                    self.hass, ticket['topic'], json.dumps({key: token or 1}), qos=1, retain=False
                )
            # Release the registry lock before waiting: access events may
            # need it before a subsequent position report can be processed.
            observe_position()
            try:
                result = await asyncio.wait_for(pending, POSITION_TIMEOUT)
            except asyncio.TimeoutError as exc:
                raise HomeAssistantError(
                    translation_domain=DOMAIN, translation_key="lock_position_timeout"
                ) from exc
            if result == "unavailable":
                raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_connection_interrupted")
            if result == "jammed":
                raise HomeAssistantError(translation_domain=DOMAIN, translation_key="lock_jammed")
            # A fresh position is physical evidence, not proof of command causality.
        finally:
            ctx['listeners'].discard(observe_position)
            if not pending.done():
                pending.cancel()
            self._pending_position = None

    async def async_lock(self, **kwargs: Any) -> None:
        await self._send("mfr_remote_lock")

    async def async_unlock(self, **kwargs: Any) -> None:
        await self._send("mfr_remote_unlock")
