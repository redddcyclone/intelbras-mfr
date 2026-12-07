"""Native notification preferences."""
from homeassistant.components.switch import SwitchEntity
from .const import DOMAIN
from .preference_entity import PreferenceEntity

SPECS = {'jammed': 'mdi:lock-alert', 'tamper': 'mdi:shield-home-outline', 'repeated_failures': 'mdi:shield-alert', 'low_battery': 'mdi:battery-alert'}


async def async_setup_entry(hass, entry, async_add_entities):
    ctx = hass.data[DOMAIN]
    managed = ctx.get("managed_runtime") is not None
    entities = [AlertPreferenceSwitch(ctx, entry.entry_id, key, icon) for key, icon in SPECS.items()
                if not managed or key in ("repeated_failures", "low_battery")]
    entities.append(AccessNotificationSwitch(ctx, entry.entry_id))
    async_add_entities(entities)


class AlertPreferenceSwitch(PreferenceEntity, SwitchEntity):
    def __init__(self, ctx, entry_id, key, icon):
        super().__init__(ctx, entry_id, key, icon)
        if ctx.get("managed_runtime") is not None and key == "repeated_failures":
            self._attr_translation_key = "alert_incorrect_credential"

    @property
    def is_on(self):
        return self.value

    async def async_turn_on(self, **kwargs):
        await self.async_set_preference(True)

    async def async_turn_off(self, **kwargs):
        await self.async_set_preference(False)


class AccessNotificationSwitch(AlertPreferenceSwitch):
    def __init__(self, ctx, entry_id):
        super().__init__(ctx, entry_id, 'each_access', 'mdi:account-clock-outline')
        self._prefs = ctx['notification_audit']
