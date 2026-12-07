"""Physical identities are independent of local registry UUIDs."""
from .model_catalog import model_capabilities


def _id(value, maximum):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError("invalid physical identifier")
    return value


def physical_identity(model_id, kind, *, owner_id=None, slot=None, category=None, reference=None):
    capabilities = model_capabilities(model_id)
    if capabilities is None or kind not in capabilities["credential_kinds"]:
        raise ValueError("unsupported model or credential kind")
    grouped = capabilities["credential_identity"] == "group_kind_slot"
    if kind in ("bio", "pin", "rfid"):
        if category is not None or reference is not None:
            raise ValueError("unexpected temporary identity")
        maximum = 998 if grouped else 65535
        return (model_id, kind, _id(owner_id, maximum), _id(slot, maximum))
    if owner_id is not None:
        raise ValueError("no proven physical owner for temporary credential")
    if kind == "temporary":
        if grouped:
            if type(category) is not int or category not in (0, 32):
                raise ValueError("unknown category")
            return (model_id, kind, category, _id(reference, 255), _id(slot, 998))
        if category is not None:
            raise ValueError("unexpected category")
        return (model_id, kind, _id(reference, 65535), _id(slot, 65535))
    if kind == "dynamic" and all(v is None for v in (slot, category, reference)):
        return (model_id, kind)
    raise ValueError("unsupported identity")


def legacy_identity(row, *, temporary=False):
    """Read-only projection; never rewrite existing CBC records."""
    if temporary:
        return physical_identity("4UYLTLTE", "temporary", reference=row["reference_id"], slot=row["credential_id"])
    return physical_identity("4UYLTLTE", row["kind"], owner_id=row["user_id"], slot=row["credential_id"])
