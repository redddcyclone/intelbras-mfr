"""Native automation trigger for accepted physical access reports."""
from homeassistant.components.event import EventEntity
from homeassistant.core import callback
from homeassistant.helpers import entity_registry as er

from .const import DOMAIN
from .device_identity import device_info

EVENT_TYPES = ("inside", "fingerprint", "pin", "temporary_pin", "administrator_pin", "remote", "unknown")
ALIASES = {"bio": "fingerprint", "biometric": "fingerprint", "personal_pin": "pin"}


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([IntelbrasMFRAccessEvent(hass.data[DOMAIN], entry.entry_id)])


class IntelbrasMFRAccessEvent(EventEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "access"
    _attr_suggested_object_id = "intelbras_mfr_acesso"
    _attr_icon = "mdi:door-open"
    _attr_should_poll = False
    _attr_event_types = list(EVENT_TYPES)

    def __init__(self, ctx, entry_id):
        self._ctx = ctx
        if ctx.get("managed_runtime") is not None:
            self._attr_event_types = list(EVENT_TYPES) + ["rfid", "dynamic_pin"]
        self._attr_unique_id = f"intelbras_mfr_{entry_id}_access_event"
        self._attr_device_info = device_info(entry_id, ctx.get("router"))

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        listeners = self._ctx.setdefault("access_event_listeners", set())
        listeners.add(self._access)
        self.async_on_remove(lambda: listeners.discard(self._access))

    @callback
    def _access(self, method):
        if self.hass.data.get(DOMAIN) is not self._ctx:
            return
        method = ALIASES.get(method, method) if isinstance(method, str) else "unknown"
        # State attributes are visible to ordinary HA users. No identity,
        # credential details, raw packets, PIN or emergency flag here.
        self._trigger_event(method if method in self._attr_event_types else "unknown")
        self.async_write_ha_state()


@callback
def remove_replaced_sensor(hass, entry_id):
    """Remove only our obsolete sensor, even if it was renamed by the owner."""
    registry = er.async_get(hass)
    unique = f"intelbras_mfr_{entry_id}_mfr_last_access_method"
    entity_id = registry.async_get_entity_id("sensor", DOMAIN, unique)
    record = registry.async_get(entity_id) if entity_id else None
    if (record is not None and record.config_entry_id == entry_id
            and record.platform == DOMAIN and record.unique_id == unique
            and entity_id.startswith("sensor.")):
        registry.async_remove(entity_id)
        return True
    return False
