"""Discover and bind a single compatible lock using Zigbee2MQTT inventory. Inventory is not application confirmation; never infer identity from the friendly name."""
from __future__ import annotations

import json
import re
from uuid import uuid4

from .device_identity import SUPPORTED_MODELS, DEFAULT_MODEL_ID

IEEE_RE = re.compile(r"^0x[0-9a-f]{16}$")
BASE_RE = re.compile(r"^[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*$")
MAX_INVENTORY_BYTES = 8_000_000
KNOWN_MODEL_IDS = frozenset(SUPPORTED_MODELS)

def inventory_model_id(entry, models=SUPPORTED_MODELS):
    if not isinstance(entry, dict):
        return None
    model_id = entry.get("model_id")
    if isinstance(model_id, str) and model_id in models:
        return model_id
    definition = entry.get("definition") or {}
    label = definition.get("model") if isinstance(definition, dict) else None
    if isinstance(label, str):
        # Retain the accepted commercial-name aliases without trusting the
        # user-editable MQTT friendly name or arbitrary display strings.
        for key, canonical in models.items():
            compact = canonical.replace(" ", "")
            if label in (canonical, compact, canonical.rsplit(" ", 1)[0] + canonical.rsplit(" ", 1)[1]):
                return key
    return None


def normalize_ieee(value):
    if not isinstance(value, str) or not IEEE_RE.fullmatch(value.lower()):
        raise ValueError("IEEE invalido; esperado 0x seguido de 16 digitos hexadecimais")
    return value.lower()


def mqtt_base(base_topic=None, legacy_topic=None):
    """Prefer an explicit base topic. For legacy mqtt_topic values, extract the base only; never use the stored destination for transmission."""
    if base_topic:
        if not isinstance(base_topic, str):
            raise ValueError("base_topic MQTT invalido")
        base = base_topic.strip().strip("/")
    elif legacy_topic:
        if not isinstance(legacy_topic, str) or not legacy_topic.endswith("/set"):
            raise ValueError("mqtt_topic legado deve terminar em /set")
        segments = legacy_topic.split("/")
        if len(segments) < 3 or not all(segments):
            raise ValueError("mqtt_topic legado invalido")
        # Legacy format: <base>/<friendly_name>/set. Names with slashes cannot
        # be distinguished from a hierarchical base; set base_topic explicitly.
        base = segments[0]
    else:
        base = "zigbee2mqtt"
    if not BASE_RE.fullmatch(base):
        raise ValueError("base_topic MQTT invalido")
    return base




class MFRDeviceRouter:
    def __init__(self, base_topic="zigbee2mqtt", preferred_ieee=None, configured_model_id=None, *, managed_model=False, discovery=False):
        if not BASE_RE.fullmatch(base_topic):
            raise ValueError("base_topic MQTT invalido")
        self.base_topic = base_topic
        self.preferred_ieee = normalize_ieee(preferred_ieee) if preferred_ieee else None
        self.bound_ieee = self.preferred_ieee
        self._models = SUPPORTED_MODELS
        self._required_model = None
        self._discovery_models = None
        if discovery:
            from .model_catalog import discovery_models, MODEL_PROFILES
            if managed_model:
                raise ValueError("Discovery is not a runtime")
            self._discovery_models = discovery_models()
            # Match the managed transport's single-lock restriction even
            # when another recognized model is not supported by this build.
            self._models = ({p["id"]: p["name"] for p in MODEL_PROFILES}
                            if "LC0001" in self._discovery_models else self._discovery_models)
            self._required_model = configured_model_id
        if managed_model:
            from .model_catalog import MODEL_PROFILES
            if configured_model_id != "LC0001" or not self.preferred_ieee:
                raise ValueError("Managed runtime requires explicit LC0001 and IEEE")
            self._models = {p["id"]: p["name"] for p in MODEL_PROFILES}
            self._required_model = configured_model_id
        self.model_id = configured_model_id if isinstance(configured_model_id, str) and configured_model_id in self._models else DEFAULT_MODEL_ID
        self._status = "awaiting_inventory"
        self._name = None
        self._ieee = None
        self._matches = []
        self.bridge_state = "unknown"
        self.broker_connected = None
        self.transport_generation = 0
        self._transport_session = uuid4().hex

    @property
    def bridge_devices_topic(self):
        return f"{self.base_topic}/bridge/devices"

    @property
    def bridge_state_topic(self):
        return f"{self.base_topic}/bridge/state"

    @property
    def available(self):
        return self.ready and self.broker_connected is not False and self.bridge_state == "online"

    def update_bridge_state(self, payload):
        """Accept Z2M JSON and legacy plain-text state; fail closed otherwise."""
        state = "unknown"
        if isinstance(payload, str) and len(payload) <= 1024:
            try:
                value = json.loads(payload)
            except (ValueError, TypeError):
                value = payload.strip()
            if isinstance(value, dict):
                value = value.get("state")
            if value in ("online", "offline"):
                state = value
        if state != self.bridge_state:
            self.bridge_state = state
            self.transport_generation += 1
            return True
        return False

    def update_broker_state(self, connected):
        if not isinstance(connected, bool) or connected == self.broker_connected:
            return False
        self.broker_connected = connected
        if not connected:
            # A retained online seen before disconnect is not enough to reopen TX.
            self.bridge_state = "unknown"
        self.transport_generation += 1
        return True

    @property
    def registry_confirmed_topic(self):
        return f"{self.base_topic}/intelbras_mfr/registry_confirmed"

    @property
    def transport_status_topic(self):
        return f"{self.base_topic}/intelbras_mfr/tx_status"

    @property
    def ieee(self):
        return self._ieee

    @property
    def ready(self):
        return self._status == "ready"

    @property
    def status(self):
        return self._status

    @property
    def friendly_name(self):
        return self._name

    def snapshot(self):
        return {
            "status": self._status,
            "model": self._models[self.model_id],
            "bridge_state": self.bridge_state,
            "broker_connected": self.broker_connected,
            "available": self.available,
            "friendly_name": self._name if self.ready else None,
            "ieee_address": self._ieee if self.ready else None,
            "compatible_devices": len(self._matches),
            "configured_ieee": self.preferred_ieee,
            "bound_ieee": self.bound_ieee,
            "base_topic": self.base_topic,
            "target_topic": self.get_topic() if self.available else None,
        }

    def get_topic(self):
        return f"{self.base_topic}/{self._name}/set" if self.ready else None

    def require_target(self):
        if not self.ready:
            raise ValueError(f"Destino MQTT indisponivel ({self._status}). Verificar bridge/devices e IEEE")
        if not self.available:
            raise ValueError(f"Transporte MQTT indisponivel (bridge={self.bridge_state}, broker={self.broker_connected})")
        return self.get_topic(), self._ieee

    def require_ticket(self):
        topic, ieee = self.require_target()
        return {"topic": topic, "ieee": ieee, "generation": self.transport_generation,
                "session": self._transport_session}

    def verify_ticket(self, expected):
        current = self.require_ticket()
        if current != expected:
            raise ValueError("Destino ou sessao MQTT mudou; comando nao enviado")
        return current

    def update(self, raw_payload):
        # Track transitions even when a device disappears and comes back with
        # exactly the same name and IEEE during the arming interval.
        before = (self._status, self._name, self._ieee)
        try:
            return self._update_inventory(raw_payload)
        finally:
            if before != (self._status, self._name, self._ieee):
                self.transport_generation += 1

    def _update_inventory(self, raw_payload):
        """Replace current device snapshot atomically; invalid payload => fail closed.

        On rename Zigbee2MQTT republishes the retained inventory and we use
        the new name. A missing or ambiguous lock NEVER falls back to a stale
        literal configured `mqtt_topic`.
        """
        self._status, self._name, self._ieee, self._matches = "invalid_inventory", None, None, []
        if isinstance(raw_payload, (str, bytes)) and len(raw_payload) > MAX_INVENTORY_BYTES:
            return False
        try:
            data = json.loads(raw_payload) if isinstance(raw_payload, (str, bytes)) else raw_payload
        except (ValueError, UnicodeError, TypeError):
            return False
        if not isinstance(data, list) or len(data) > 5000:
            return False
        seen_ieees = set()
        names = set()
        compatible = []
        model_ids = {}
        for d in data:
            if not isinstance(d, dict):
                continue
            ieee = d.get("ieee_address")
            name = d.get("friendly_name")
            valid_ieee = isinstance(ieee, str) and IEEE_RE.fullmatch(ieee.lower())
            # Count compatible hardware even if its topic is malformed. Do not
            # silently discard a second lock that the raw extension will see.
            model_id = inventory_model_id(d, self._models)
            if model_id is not None:
                compatible.append((ieee.lower() if valid_ieee else None, name))
                if valid_ieee:
                    model_ids[ieee.lower()] = model_id
            if valid_ieee:
                ieee = ieee.lower()
                if ieee in seen_ieees:
                    return False
                seen_ieees.add(ieee)
            if isinstance(name, str):
                if name in names:
                    return False
                names.add(name)
        self._matches = compatible
        # The Z2M EP0 extension cannot select one of several compatible locks.
        # An explicit IEEE is an identity guard, not a multi-lock override.
        if not compatible:
            self._status = "configured_ieee_not_found" if self.bound_ieee else "no_compatible_lock"
            return False
        if len(compatible) != 1:
            self._status = "multiple_compatible_locks"
            return False
        chosen = compatible[0]
        ieee, name = chosen
        if (not ieee or not isinstance(name, str) or not 1 <= len(name) <= 128
                or any(ch in name for ch in ("#", "+", "\x00", "\n", "\r"))
                or not all(name.split("/"))
                or name.split("/")[0] in ("bridge", "intelbras_mfr")
                or any(name + suffix in names for suffix in ("/set", "/get"))
                or (name.rsplit("/", 1)[-1] in ("set", "get") and name.rsplit("/", 1)[0] in names)):
            self._status = "invalid_inventory"
            return False
        if self.bound_ieee and ieee != self.bound_ieee:
            self._status = "configured_ieee_not_found"
            return False
        if self._discovery_models is not None and model_ids[ieee] not in self._discovery_models:
            self._status = "no_compatible_lock"
            return False
        if self._required_model is not None and model_ids[ieee] != self._required_model:
            self._status = "configured_model_mismatch"
            return False
        self.bound_ieee = ieee
        self.model_id = model_ids[ieee]
        self._ieee, self._name = chosen
        self._status = "ready"
        return True


def initial_broker_state(hass):
    """Read the current HA MQTT connection state without opening a connection. Unsupported layouts remain unknown until a dispatcher event."""
    try:
        from homeassistant.components.mqtt.models import DATA_MQTT
    except ImportError:
        return None
    data = hass.data.get(DATA_MQTT)
    connected = getattr(getattr(data, "client", None), "connected", None)
    return connected if isinstance(connected, bool) else None
