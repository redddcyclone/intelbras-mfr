"""Presentation identity of the one logical lock managed by this config entry."""
from .const import DOMAIN

# Only the physically validated HA model is admitted. Z2M definitions alone
# do not establish support for administrative operations.
from .model_catalog import MODEL_PROFILES, LEGACY_HA_MODEL_ID, admitted_models

SUPPORTED_MODELS = admitted_models()
DEFAULT_MODEL_ID = LEGACY_HA_MODEL_ID

def model_name(router=None):
    model_id = getattr(router, "model_id", None)
    if model_id == "LC0001":
        from .model_catalog import model_profile
        return model_profile(model_id)["name"]
    return SUPPORTED_MODELS.get(model_id, SUPPORTED_MODELS[DEFAULT_MODEL_ID]) if isinstance(model_id, str) else SUPPORTED_MODELS[DEFAULT_MODEL_ID]

def device_name(router=None):
    return f"Intelbras {model_name(router)}"

PICTURE_READY = "intelbras_mfr_device_picture_registered"

MODEL_PICTURES = {p["id"]: p["picture"] for p in MODEL_PROFILES if p["ha_admitted"] and p["picture"]}


def picture_path(filename):
    return f"/intelbras-mfr-{filename}"


def picture_url(router=None):
    model_id = getattr(router, "model_id", None)
    filename = MODEL_PICTURES.get(DEFAULT_MODEL_ID if model_id is None else model_id) if model_id is None or isinstance(model_id, str) else None
    return picture_path(filename) if filename else None


def device_info(entry_id, router=None):
    # Entity unique IDs and routing already use this logical config entry.
    # Never merge with an MQTT device or change identity on rediscovery.
    return {
        "identifiers": {(DOMAIN, entry_id)},
        "manufacturer": "Intelbras",
        "model": model_name(router),
        "name": device_name(router),
    }


def native_lock_entity_id(hass, entry_id):
    """Resolve the registered lock, including user-renamed entity IDs."""
    if not isinstance(entry_id, str) or not entry_id:
        return None
    from homeassistant.helpers import entity_registry as er

    registry = er.async_get(hass)
    unique_id = f"intelbras_mfr_{entry_id}_native_lock"
    entity_id = registry.async_get_entity_id("lock", DOMAIN, unique_id)
    record = registry.async_get(entity_id) if entity_id else None
    if (record is not None and record.domain == "lock"
            and record.platform == DOMAIN and record.config_entry_id == entry_id
            and record.unique_id == unique_id and record.disabled_by is None):
        return entity_id
    return None
