"""Read-only Zigbee2MQTT discovery; one physical lock per Registry."""
from __future__ import annotations

import asyncio
import logging
import voluptuous as vol
from homeassistant import config_entries
from homeassistant.components import mqtt
from homeassistant.core import callback
from homeassistant.helpers.selector import SelectSelector, SelectSelectorConfig, SelectSelectorMode
from .access_permissions import OPTION, operator_ids

from .const import DOMAIN
from .device_identity import device_name
from .model_catalog import EXPERIMENTAL_LC0001_BUILD, EXPERIMENTAL_OPTION
from .router import MFRDeviceRouter, mqtt_base, normalize_ieee
from .redundant_entities import candidates, disable_selected

_LOGGER = logging.getLogger(__name__)
CLEANUP = "disable_redundant_entities"

AUTO_BASE = "zigbee2mqtt"
UNIQUE_INSTANCE_ID = "intelbras_mfr_local"
DISCOVERY_TIMEOUT = 8


def _inventory_router(info, base, ieee=None, *, experimental=False):
    if experimental and not EXPERIMENTAL_LC0001_BUILD:
        raise ValueError("Experimental build required")
    router = MFRDeviceRouter(base, ieee, "LC0001" if experimental else None,
                             managed_model=experimental)
    if getattr(info, "topic", None) != router.bridge_devices_topic:
        return router
    payload = getattr(info, "payload", None)
    if isinstance(payload, (str, bytes)):
        router.update(payload)
    return router


def _discovered_route(info):
    topic = getattr(info, "topic", None)
    suffix = "/bridge/devices"
    if not isinstance(topic, str) or not topic.endswith(suffix):
        return None
    base = topic[:-len(suffix)]
    try:
        if not base or mqtt_base(base_topic=base) != base:
            return None
        router = _inventory_router(info, base)
    except ValueError:
        return None
    return router if router.ready else None


def _validate(raw: dict) -> dict:
    base = mqtt_base(base_topic=raw.get("base_topic") or AUTO_BASE)
    ieee = (raw.get("ieee_addr") or "").strip()
    return {"base_topic": base, "ieee_addr": normalize_ieee(ieee) if ieee else "",
            "allow_transmit": raw.get("allow_transmit") is True}


async def _read_inventory(hass, base, ieee=None, *, experimental=False):
    """Exact topic only; no MQTT publish, no device scan, bounded subscription."""
    future = asyncio.get_running_loop().create_future()
    unsubscribe = None
    topic = f"{base}/bridge/devices"

    @callback
    def received(msg):
        if not future.done() and getattr(msg, "topic", None) == topic:
            future.set_result(_inventory_router(msg, base, ieee, experimental=experimental))

    try:
        async with asyncio.timeout(DISCOVERY_TIMEOUT):
            if not await mqtt.async_wait_for_mqtt_client(hass):
                return None, "mqtt_unavailable"
            unsubscribe = await mqtt.async_subscribe(hass, topic, received, qos=1)
            router = await future
        return (router, None) if router.ready else (None, router.status)
    except TimeoutError:
        return None, "inventory_timeout"
    except Exception:
        return None, "mqtt_unavailable"
    finally:
        if unsubscribe is not None:
            unsubscribe()
        if not future.done():
            future.cancel()


class IntelbrasMFRConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_mqtt(self, discovery_info):
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        router = _discovered_route(discovery_info)
        if router is None:
            return self.async_abort(reason="no_unique_compatible_lock")
        await self.async_set_unique_id(UNIQUE_INSTANCE_ID)
        self._abort_if_unique_id_configured()
        self._discovered_data = _validate({"base_topic": router.base_topic, "ieee_addr": router.ieee})
        return await self.async_step_confirm()

    async def async_step_confirm(self, user_input=None):
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="confirm", data_schema=vol.Schema({}),
                description_placeholders={"ieee": self._discovered_data["ieee_addr"],
                                          "base": self._discovered_data["base_topic"]})
        # Discovery notification can be old. Revalidate before creating entry.
        data = self._discovered_data
        experimental = data.get(EXPERIMENTAL_OPTION) is True
        router, error = await _read_inventory(self.hass, data["base_topic"], data["ieee_addr"], experimental=experimental)
        if error:
            return self.async_show_form(step_id="confirm", data_schema=vol.Schema({}),
                errors={"base": error}, description_placeholders={"ieee": data["ieee_addr"], "base": data["base_topic"]})
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=device_name(router), data={**data, "model_id": router.model_id,
            "allow_transmit": False})

    async def async_step_user(self, user_input=None):
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        if user_input is None:
            return self.async_show_form(step_id="user", data_schema=self._user_schema())
        try:
            experimental = user_input.get(EXPERIMENTAL_OPTION) is True
            ieee = user_input.get("experimental_ieee", "")
            if experimental and (not EXPERIMENTAL_LC0001_BUILD or not ieee):
                raise ValueError("Explicit experimental IEEE required")
            if not experimental and ieee:
                raise ValueError("Experimental option required")
            selected = _validate({"base_topic": user_input.get("base_topic", AUTO_BASE),
                                  "ieee_addr": ieee if experimental else ""})
            if experimental:
                selected[EXPERIMENTAL_OPTION] = True
        except (ValueError, AttributeError, TypeError):
            return self.async_show_form(step_id="user", data_schema=self._user_schema(), errors={"base": "invalid_input"})
        router, error = await _read_inventory(self.hass, selected["base_topic"],
            selected["ieee_addr"] or None, experimental=experimental)
        if error:
            return self.async_show_form(step_id="user", data_schema=self._user_schema(selected), errors={"base": error})
        selected["ieee_addr"] = router.ieee
        await self.async_set_unique_id(UNIQUE_INSTANCE_ID)
        self._abort_if_unique_id_configured()
        self._discovered_data = selected
        return await self.async_step_confirm()

    @staticmethod
    def _user_schema(current=None):
        current = current or {}
        fields = {vol.Required("base_topic", default=current.get("base_topic", AUTO_BASE)): str}
        if EXPERIMENTAL_LC0001_BUILD:
            fields[vol.Optional(EXPERIMENTAL_OPTION, default=current.get(EXPERIMENTAL_OPTION) is True)] = bool
            fields[vol.Optional("experimental_ieee", default=current.get("ieee_addr", ""))] = str
        return vol.Schema(fields)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return IntelbrasMFROptionsFlow()


class IntelbrasMFROptionsFlow(config_entries.OptionsFlow):
    async def async_step_init(self, user_input=None):
        current = dict(self.config_entry.data)
        current.update(self.config_entry.options)
        users = await self.hass.auth.async_get_users()
        choices = [{"value": u.id, "label": f"{u.name} ({u.id[:8]})"} for u in users
                   if u.is_active and not u.is_admin and not u.system_generated]
        eligible = {u["value"] for u in choices}
        def show(errors=None):
            self._cleanup_snapshot = candidates(self.hass, self.config_entry.entry_id)
            return self.async_show_form(step_id="init", data_schema=self._schema(current, choices, bool(self._cleanup_snapshot)), errors=errors)

        if user_input is not None:
            try:
                selected = _validate(user_input)
                chosen = user_input.get(OPTION, [])
                if not isinstance(chosen, list) or any(not isinstance(x, str) or x not in eligible for x in chosen):
                    raise ValueError("invalid operator")
                selected[OPTION] = sorted(set(chosen))
                prior = _validate(current)
                if current.get("model_id") == "LC0001":
                    selected["automatic_authorization_renewal"] = user_input.get("automatic_authorization_renewal") is True
            except (ValueError, AttributeError, TypeError):
                return show({"base": "invalid_input"})
            runtime = self.hass.data.get(DOMAIN, {})
            router = runtime.get("router")
            bound = prior["ieee_addr"] or getattr(router, "bound_ieee", None)
            if bound and selected["ieee_addr"] not in ("", bound):
                return show({"base": "identity_change"})
            # Blank must not remove an established physical binding.
            if bound:
                selected["ieee_addr"] = bound
            # Do not require an online bridge to disable commands or toggle a
            # permission on the unchanged route. Changing base requires proof.
            if selected["base_topic"] != prior["base_topic"] and not bound:
                return show({"base": "identity_unbound"})
            if selected["base_topic"] != prior["base_topic"] or (not bound and selected["ieee_addr"]):
                found, error = await _read_inventory(self.hass, selected["base_topic"], selected["ieee_addr"] or None,
                    experimental=current.get("model_id") == "LC0001" and current.get(EXPERIMENTAL_OPTION) is True)
                if error:
                    return show({"base": error})
                if found.model_id != current.get("model_id", "4UYLTLTE"):
                    return show({"base": "configured_model_mismatch"})
                selected["ieee_addr"] = found.ieee
            if user_input.get(CLEANUP) is True:
                # Consent is one-shot, scoped to the route shown in the form.
                if not bound or selected["base_topic"] != prior["base_topic"] or selected["ieee_addr"] != bound:
                    return show({"base": "cleanup_route_changed"})
                try:
                    if not disable_selected(self.hass, self.config_entry.entry_id, getattr(self, "_cleanup_snapshot", {})):
                        return show({"base": "cleanup_changed"})
                except Exception:
                    _LOGGER.exception("MFR: legacy entity cleanup interrupted")
                    return show({"base": "cleanup_interrupted"})
            return self.async_create_entry(title="", data=selected)
        return show()

    @staticmethod
    def _schema(current, choices, cleanup=False):
        allowed = {u["value"] for u in choices}
        selected = sorted(operator_ids(current.get(OPTION)) & allowed)
        fields = {vol.Required("base_topic", default=current.get("base_topic", AUTO_BASE)): str,
            vol.Optional("ieee_addr", default=current.get("ieee_addr", "")): str,
            vol.Required("allow_transmit", default=current.get("allow_transmit", False)): bool,
            vol.Optional(OPTION, default=selected): SelectSelector(SelectSelectorConfig(options=choices, multiple=True, mode=SelectSelectorMode.DROPDOWN))}
        if current.get("model_id") == "LC0001":
            fields[vol.Optional("automatic_authorization_renewal",
                default=current.get("automatic_authorization_renewal") is True)] = bool
        if cleanup:
            fields[vol.Optional(CLEANUP, default=False)] = bool
        return vol.Schema(fields)
