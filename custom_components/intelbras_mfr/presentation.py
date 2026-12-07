"""Resolve native entities and render the integration-managed dashboard."""
from __future__ import annotations

from pathlib import Path
import re

from .const import DOMAIN

# Canonical references in the shipped templates, not guesses about a live HA.
# Match the unique IDs already used by lock.py and sensor.py; never names/IEEE.
ENTITY_SPECS = {
    "lock.intelbras_mfr": ("lock", "native_lock"),
    "sensor.intelbras_mfr_bateria": ("sensor", "battery"),
    "sensor.intelbras_mfr_rssi": ("sensor", "mfr_last_message_rssi"),
    "sensor.intelbras_mfr_qualidade_zigbee": ("sensor", "linkquality"),
    "sensor.intelbras_mfr_volume_confirmado": ("sensor", "mfr_volume_reported"),
}
TEMPLATES = Path(__file__).parent / "templates"
# One pass, with exact token boundaries: replacement IDs may themselves contain
# old IDs or be equal to a different canonical ID. Do not replace recursively.
_PATTERN = re.compile(r"(?<![a-zA-Z0-9_.])(?:" + "|".join(
    re.escape(key) for key in sorted(ENTITY_SPECS, key=len, reverse=True)
) + r")(?![a-zA-Z0-9_.])")


def resolve_entities(registry, entry_id: str) -> dict[str, str]:
    """Resolve only entities belonging to the selected config entry."""
    mapping = {}
    missing = []
    for canonical, (entity_domain, suffix) in ENTITY_SPECS.items():
        unique_id = f"intelbras_mfr_{entry_id}_{suffix}"
        entity_id = registry.async_get_entity_id(entity_domain, DOMAIN, unique_id)
        record = registry.async_get(entity_id) if entity_id else None
        if (not record or record.config_entry_id != entry_id
                or record.platform != DOMAIN or record.unique_id != unique_id
                or record.disabled_by is not None
                or not re.fullmatch(rf"{entity_domain}\.[a-z0-9_]+", entity_id)):
            missing.append(suffix)
            continue
        mapping[canonical] = entity_id
    if missing:
        raise ValueError("Entidades nativas ausentes ou desativadas: " + ", ".join(missing))
    if len(set(mapping.values())) != len(ENTITY_SPECS):
        raise ValueError("Registro de entidades inconsistente; exportação cancelada")
    return mapping


def render(template: str, mapping: dict[str, str]) -> str:
    if set(mapping) != set(ENTITY_SPECS) or len(set(mapping.values())) != len(ENTITY_SPECS):
        raise ValueError("Mapa de entidades incompleto ou duplicado")
    for old, value in mapping.items():
        domain = ENTITY_SPECS[old][0]
        if not isinstance(value, str) or not re.fullmatch(rf"{domain}\.[a-z0-9_]+", value):
            raise ValueError("Identificador de entidade inválido")
    return _PATTERN.sub(lambda match: mapping[match.group(0)], template)


def dashboard_capabilities(model_id):
    """Presentation contract; supported hardware does not imply UI readiness."""
    from .model_catalog import model_profile
    profile = model_profile(model_id)
    if profile is None or profile["capabilities"] is None:
        raise ValueError("Unsupported dashboard model")
    cap = profile["capabilities"]
    managed = cap["credential_identity"] == "group_kind_slot"
    alerts = ["repeated_failures", "low_battery", "battery_threshold", "each_access"]
    if not managed:
        alerts = ["jammed", "tamper", *alerts]
    # Only mount views with a complete runtime adapter. Extend these gates
    # as shared cards gain managed adapters, not by enabling legacy writes.
    views = (["pagina-principal", "pessoas", "pessoa", "credencial", "adicionar-pessoa", "historico", "cadastro-acesso", "ajustes", "operacoes-pendentes", "senhas-temporarias"] if managed else
             ["pagina-principal", "pessoas", "pessoa", "credencial", "adicionar-pessoa",
              "permissoes", "historico", "cadastro-acesso", "ajustes",
              "operacoes-pendentes", "senhas-temporarias"])
    return {"version": 1, "model_id": model_id, "name": profile["name"],
            "credential_identity": cap["credential_identity"],
            "credential_kinds": list(cap["credential_kinds"]),
            "volume_levels": list(cap["volume_levels"]),
            "user_policy": bool(cap["user_policy_modes"]),
            "dynamic_pin": "dynamic" in cap["credential_kinds"],
            "emergency_credential": True,
            "remote_authorization": cap["remote_authorization"],
            "alert_keys": alerts, "ready_views": views,
            "volume_form_ready": True,
            "legacy_coordinators": not managed,
            "ha_admitted": profile["ha_admitted"]}


def adapt_dashboard(template, model_id):
    """Filter the one existing YAML template without rewriting the CBC layout.

    The shipped template uses one top-level view block and one page-card
    wrapper per view. Reject unexpected structure instead of mounting legacy
    administrative cards on a managed entry.
    """
    cap = dashboard_capabilities(model_id)
    if cap["legacy_coordinators"]:
        return template
    # Explicit per-view allowlist: a future legacy card is not implicitly
    # approved on LC0001 merely because its name is not on a denylist.
    allowed = {
        "pagina-principal": {"overview-header-card", "tile", "position-card",
                             "quick-navigation-card", "access-history-card"},
        "pessoas": {"people-card"},
        "pessoa": {"people-card"},
        "credencial": {"credential-card", "people-card"},
        "adicionar-pessoa": {"new-profile-policy-card"},
        "historico": {"access-history-card"},
        "ajustes": {"alert-preferences-card", "volume-form-card", "tile", "markdown"},
        "senhas-temporarias": {"temporary-card"},
    }
    sections = re.split(r"(?=^- title: )", template, flags=re.M)
    out = [sections[0]]
    seen = set()
    for view in sections[1:]:
        path = re.findall(r"^  path: ([a-z-]+)$", view, flags=re.M)
        if len(path) != 1 or path[0] in seen:
            raise ValueError("Unexpected dashboard view structure")
        path = path[0]
        seen.add(path)
        if path not in cap["ready_views"]:
            if path != "permissoes":
                raise ValueError("Unreviewed managed dashboard view")
            continue
        parts = re.split(r"(?=^      - type: )", view, flags=re.M)
        if len(parts) < 2 or parts[0].count("custom:intelbras-mfr-page-card") != 1:
            raise ValueError("Unexpected dashboard card structure")
        cards = [parts[0].replace("      route_guard: ",
                                  "      route_model: LC0001\n      route_guard: ", 1)]
        if "      route_model: LC0001\n" not in cards[0]:
            raise ValueError("Missing managed route guard")
        if path == "senhas-temporarias":
            cards[0] = cards[0].replace("route_guard: temporary", "route_guard: admin")
        if path == "operacoes-pendentes":
            cards[0] = cards[0].replace("route_guard: recovery","route_guard: admin")
            cards.append("      - type: custom:intelbras-mfr-confirmation-form-card\n"
                         "        model_id: LC0001\n        kind: managed_recovery\n"
                         "        grid_options:\n          columns: 12\n")
            out.append("".join(cards))
            continue
        if path == "cadastro-acesso":
            # Reuse the existing enrollment mode card; managed observations
            # replace the CBC-specific nested gates and Jinja summary.
            cards.append("      - type: custom:intelbras-mfr-enrollment-mode-card\n"
                         "        model_id: LC0001\n        bound_start: true\n"
                         "        name: Tipo de acesso\n        grid_options:\n          columns: 12\n")
            out.append("".join(cards))
            continue
        for card in parts[1:]:
            kind = card.splitlines()[0].strip().removeprefix("- type: ")
            if kind in ("custom:intelbras-mfr-result-summary-card",
                        "custom:intelbras-mfr-registry-gate-card"):
                continue
            if kind.removeprefix("custom:intelbras-mfr-") not in allowed[path]:
                raise ValueError("Unreviewed managed dashboard card")
            if kind in ("custom:intelbras-mfr-quick-navigation-card",
                        "custom:intelbras-mfr-people-card",
                        "custom:intelbras-mfr-credential-card",
                        "custom:intelbras-mfr-new-profile-policy-card",
                        "custom:intelbras-mfr-temporary-card"):
                card = card.replace("\n", "\n        model_id: " + model_id + "\n", 1)
            if kind == "custom:intelbras-mfr-volume-form-card":
                card = card.replace("\n", "\n        model_id: " + model_id + "\n", 1)
                cards.append(card)
                cards.append("      - type: custom:intelbras-mfr-authorization-form-card\n"
                             "        model_id: LC0001\n        grid_options:\n          columns: 12\n")
                continue
            if kind == "custom:intelbras-mfr-alert-preferences-card":
                import json
                card = card.replace("\n", "\n        preference_keys: " +
                                    json.dumps(cap["alert_keys"]) + "\n", 1)
            if kind == "custom:intelbras-mfr-access-history-card":
                card = card.replace("\n", "\n        model_id: " + model_id + "\n", 1)
            if kind == "tile":
                card = card.replace("show_entity_picture: true", "show_entity_picture: false")
            cards.append(card)
        if len(cards) < 2:
            raise ValueError("Empty managed view")
        out.append("".join(cards))
    if not set(cap["ready_views"]) <= seen:
        raise ValueError("Missing dashboard view")
    return "".join(out)


def managed_people_projection(data):
    """Adapt verified local groups and confirmed permanent records for existing cards."""
    if data.get("model_id") != "LC0001":
        raise ValueError("Managed inventory required")
    registry = data["registry"]
    generation = registry["generation"]
    users = []
    by_profile = {}
    for group in registry["groups"]:
        if group["generation"] != generation or group["state"] != "local":
            continue
        row = {"id": group["group_id"], "profile_id": group["profile_id"],
               "generation": generation, "name": group["label"], "status": "confirmed",
               "local_group": True,
               "ha_account_id": (group.get("ha_account_link") or {}).get("account_id", ""),
               "credentials": []}
        users.append(row)
        by_profile[group["profile_id"]] = row
    for cred in registry["credentials"]:
        if (cred["generation"] != generation or cred["state"] != "confirmed"
                or cred["kind"] not in ("bio", "pin", "rfid")):
            continue
        row = by_profile.get(cred["profile_id"])
        if row is None:
            raise ValueError("Invalid managed credential owner")
        row["credentials"].append({"id": cred["slot"], "kind": cred["kind"],
            "record_id": cred["record_id"], "generation": generation,
            "label": cred["label"], "status": "confirmed",
            "emergency": "emergency_since" in cred})
    for row in users:
        row["credentials"].sort(key=lambda c: (c["kind"], c["id"]))
    users.sort(key=lambda u: u["id"])
    return {"available": True, "state": "native", "transmitted": False,
            "values": {"model_id": "LC0001", "generation": generation,
                       "registry_storage": {"status": "verified"},
                       "display_truncated": False, "users": users}}
