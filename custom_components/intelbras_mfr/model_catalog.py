"""Read-only model capabilities; recognition does not imply HA admission."""
from __future__ import annotations

import json
from pathlib import Path
from types import MappingProxyType


def _freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


_catalog = json.loads(Path(__file__).with_name("model_catalog.json").read_text(encoding="utf-8"))
if _catalog.get("schema_version") != 1 or not isinstance(_catalog.get("models"), list):
    raise ValueError("Unsupported Intelbras MFR model catalogue")
MODEL_PROFILES = _freeze(_catalog["models"])
LEGACY_HA_MODEL_ID = _catalog["legacy_ha_model_id"]
_BY_ID = MappingProxyType({profile["id"]: profile for profile in MODEL_PROFILES})


# Branch-only homologation build. Never set this in a public release.
EXPERIMENTAL_LC0001_BUILD = True
def entry_model_allowed(config):
    model = config.get("model_id", LEGACY_HA_MODEL_ID)
    profile = model_profile(model)
    return bool(profile and (profile["ha_admitted"] or
                (EXPERIMENTAL_LC0001_BUILD and model == "LC0001")))


def discovery_models():
    """Models supported by this build, without modifying public admission."""
    return {p["id"]: p["name"] for p in MODEL_PROFILES
            if entry_model_allowed({"model_id":p["id"]})}


def model_profile(model_id):
    return _BY_ID.get(model_id) if isinstance(model_id, str) else None


def model_capabilities(model_id):
    profile = model_profile(model_id)
    return profile["capabilities"] if profile else None


def supports_operation_v1(model_id, operation):
    capabilities = model_capabilities(model_id)
    return capabilities is not None and operation in capabilities["contract_v1"]


def admitted_models():
    return {profile["id"]: profile["name"] for profile in MODEL_PROFILES if profile["ha_admitted"]}


def valid_volume(model_id, value):
    capabilities = model_capabilities(model_id)
    return (capabilities is not None and type(value) in (int, float)
            and value in capabilities["volume_levels"])
