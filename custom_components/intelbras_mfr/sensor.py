"""Native lock telemetry; independent of Zigbee2MQTT friendly_name."""
from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.helpers.entity import EntityCategory

from .const import DOMAIN
from .device_identity import device_info
from .time_zone import clock_reference_valid

# key -> (suggested object id, name, device class, state class, unit, category)
SENSOR_SPECS = {
    "battery": ("intelbras_mfr_battery", "Bateria",
                SensorDeviceClass.BATTERY, SensorStateClass.MEASUREMENT, "%", None),
    "linkquality": ("intelbras_mfr_linkquality", "Qualidade do sinal Zigbee (LQI)",
                    None, SensorStateClass.MEASUREMENT, None, EntityCategory.DIAGNOSTIC),
    "mfr_last_message_rssi": (
        "intelbras_mfr_last_message_rssi", "Intensidade do sinal (RSSI)",
        SensorDeviceClass.SIGNAL_STRENGTH, SensorStateClass.MEASUREMENT, "dBm",
        EntityCategory.DIAGNOSTIC),
    "mfr_volume_reported": ("intelbras_mfr_volume_reported", "Volume confirmado",
                            None, None, None, None),
}


async def async_setup_entry(hass, entry, async_add_entities) -> None:
    ctx = hass.data[DOMAIN]
    entities = [IntelbrasMFRTelemetrySensor(ctx, entry.entry_id, key)
                for key in SENSOR_SPECS]
    entities += [IntelbrasMFRDiagnosticSensor(ctx, entry.entry_id, key) for key in DIAGNOSTIC_SPECS]
    async_add_entities(entities)


class IntelbrasMFRTelemetrySensor(SensorEntity):
    _attr_has_entity_name = False
    _attr_should_poll = False

    def __init__(self, ctx: dict[str, Any], entry_id: str, key: str) -> None:
        self._attr_device_info = device_info(entry_id, ctx.get("router"))
        self._ctx = ctx
        self._key = key
        object_id, name, device_class, state_class, unit, category = SENSOR_SPECS[key]
        self._attr_unique_id = f"intelbras_mfr_{entry_id}_{key}"
        self._attr_suggested_object_id = object_id
        self._attr_name = name
        self._attr_translation_key = {
            "battery": "battery",
            "linkquality": "linkquality",
            "mfr_last_message_rssi": "rssi",
            "mfr_volume_reported": "volume",
        }[key]
        self._attr_device_class = device_class
        self._attr_state_class = state_class
        self._attr_native_unit_of_measurement = unit
        self._attr_entity_category = category

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._ctx["listeners"].add(self.async_write_ha_state)

    async def async_will_remove_from_hass(self) -> None:
        self._ctx["listeners"].discard(self.async_write_ha_state)
        await super().async_will_remove_from_hass()

    @property
    def available(self) -> bool:
        runtime = self._ctx.get("managed_runtime")
        return runtime.native_available() if runtime is not None else self._ctx["router"].available

    @property
    def native_value(self) -> int | float | str | None:
        return self._ctx["telemetry"].get(self._key)


DIAGNOSTIC_SPECS = {
    "clock_observation": ("Desvio do relógio", "clock_drift", "s"),
}


class IntelbrasMFRDiagnosticSensor(SensorEntity):
    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, ctx, entry_id, key):
        self._attr_device_info = device_info(entry_id, ctx.get("router"))
        self._ctx = ctx
        self._key = key
        name, translation_key, unit = DIAGNOSTIC_SPECS[key]
        self._attr_unique_id = f"intelbras_mfr_{entry_id}_diagnostic_{key}"
        self._attr_suggested_object_id = "intelbras_mfr_" + translation_key
        self._attr_translation_key = translation_key
        self._attr_native_unit_of_measurement = unit
    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        self._ctx["diagnostic_listeners"].add(self.async_write_ha_state)
        self.async_on_remove(self.hass.bus.async_listen(
            "core_config_updated", self._config_updated))

    async def _config_updated(self, event):
        self.async_write_ha_state()

    async def async_will_remove_from_hass(self):
        self._ctx["diagnostic_listeners"].discard(self.async_write_ha_state)
        await super().async_will_remove_from_hass()

    @property
    def available(self):
        runtime = self._ctx.get("managed_runtime")
        return runtime.native_available() if runtime is not None else self._ctx["router"].available

    def _reference_zone(self):
        if self._ctx.get("managed_runtime") is not None:
            return "UTC"
        clock = self._ctx.get("clock_sync")
        return clock.effective_zone() if clock is not None else None

    def _valid_reference(self, record):
        if self._ctx.get("managed_runtime") is not None:
            return bool(record) and record.get("reference") == "utc" and self.available
        return bool(record) and clock_reference_valid(record, self._reference_zone())

    @property
    def native_value(self):
        record = self._ctx["diagnostics"].get(self._key)
        if not self._valid_reference(record):
            return None
        return record["drift_seconds"]

    @property
    def extra_state_attributes(self):
        record = self._ctx["diagnostics"].get(self._key, {})
        # discriminator allows Lovelace templates to locate the native entity
        # without guessing its translated or user-customized entity_id.
        # Do not expose a misleading numeric drift in attributes either.
        valid = self._valid_reference(record)
        values = dict(record)
        if not valid:
            for key in ("drift_seconds", "within_15_seconds"):
                values.pop(key, None)
        delivery = self._ctx["diagnostics"].get("clock_delivery")
        if self.available and self._key == "clock_observation" and delivery:
            values["last_automatic_sync_delivery_at"] = delivery["observed_at"]
        return {"diagnostic_kind": self._key, **values,
                "expected_time_zone": self._reference_zone(),
                "reference_valid": valid, "rtc_confirmed": False}
