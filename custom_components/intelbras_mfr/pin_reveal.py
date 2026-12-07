"""Ephemeral, administrator-scoped PIN presentation primitive.

The runtime must authenticate the administrator and keep this object within
their private request context. Never put plaintext in entity state, events,
diagnostics, service responses or logs. No subscription or automatic reveal.
MQTT ACLs remain mandatory: encryption does not authenticate a command writer.
"""
from copy import deepcopy
import base64
import json
import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .operation_contract import build_request
from .reset_bridge import require_reconciled


def reveal_label(request):
    p = request["parameters"]
    x = p["profile"]
    return json.dumps(["intelbras_mfr.pin.v1", request["operation_id"], request["target"]["model_id"],
        request["target"]["ieee_addr"], request["expires_at"], p["generation"], p["creation_id"],
        p["kind"], p["slot"], x["category"], x["reference"], x["start"], x["end"],
        x["days"], x["from"], x["to"]], separators=(",", ":")).encode("ascii")


def _binding(persistence, record_id, now_ms):
    data = persistence.committed
    if (persistence.fault or not data or data.get("model_id") != "LC0001"
            or type(now_ms) is not int or now_ms <= 0):
        raise ValueError("registry unavailable")
    require_reconciled(data, now_ms)
    if any(o["state"] in ("reserved", "uncertain") for o in data["operations"]):
        raise ValueError("pending operation requires review")
    row = next((r for r in data["registry"]["credentials"] if r["record_id"] == record_id), None)
    if (not row or row["kind"] not in ("temporary", "dynamic") or row["state"] != "confirmed"
            or row["generation"] != data["registry"]["generation"] or now_ms >= row["end"] * 1000):
        raise ValueError("no current confirmed temporal credential")
    op = next((o for o in reversed(data["operations"]) if o.get("record_id") == record_id
               and o["action"] in ("temporal_create", "temporal_edit") and o["state"] == "confirmed"), None)
    if not op:
        raise ValueError("missing confirmed profile")
    return data["ieee_addr"], {"generation":row["generation"],"creation_id":row["operation_id"],
            "kind":row["kind"],"slot":row["slot"],"profile":deepcopy(op["profile"])}


class PendingPinReveal:
    """Single-use private key and request bound to one authenticated principal."""
    def __init__(self, persistence, record_id, *, principal_id, authorized_admin, now_ms):
        if authorized_admin is not True or not isinstance(principal_id, str) or not principal_id:
            raise ValueError("administrator authorization required")
        ieee, params = _binding(persistence, record_id, now_ms)
        self._principal = principal_id
        self._record_id = record_id
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self._key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self._request = build_request(model_id="LC0001", ieee_addr=ieee, operation="credential.reveal",
            parameters=params | {"public_key":base64.b64encode(public).decode("ascii"),
                                 "confirm":"OWNER_APPROVED_PIN_REVEAL"}, now_ms=now_ms, ttl_ms=10000)
        self._issued_at = now_ms

    @property
    def request(self):
        if self._key is None:
            raise ValueError("reveal challenge closed")
        return deepcopy(self._request)

    def close(self):
        self._key = None

    def consume(self, persistence, payload, *, principal_id, authorized_admin, trusted_live_message, now_ms):
        if self._key is None or authorized_admin is not True or principal_id != self._principal or trusted_live_message is not True:
            raise ValueError("reveal unavailable")
        r = self._request
        if type(now_ms) is not int or not self._issued_at <= now_ms < r["expires_at"]:
            self.close()
            raise ValueError("reveal expired")
        if type(payload) is not dict or set(payload) != {"version","operation_id","target","expires_at","ciphertext"}:
            raise ValueError("invalid reveal response")
        if (type(payload["version"]) is not int or payload["version"] != 1
                or payload["operation_id"] != r["operation_id"] or payload["target"] != r["target"]
                or type(payload["expires_at"]) is not int or payload["expires_at"] != r["expires_at"]):
            raise ValueError("reveal response mismatch")
        key = self._key
        self.close()
        ieee, params = _binding(persistence, self._record_id, now_ms)
        if ieee != r["target"]["ieee_addr"] or any(r["parameters"][k] != v for k,v in params.items()):
            raise ValueError("credential changed during reveal")
        try:
            encoded = payload["ciphertext"]
            if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9+/]{342}==", encoded):
                raise ValueError()
            encrypted = base64.b64decode(encoded, validate=True)
            if len(encrypted) != 256 or base64.b64encode(encrypted).decode("ascii") != encoded:
                raise ValueError()
            clear = key.decrypt(encrypted, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(), label=reveal_label(r))).decode("ascii")
            if not re.fullmatch(r"[0-9]{8}" if params["kind"] == "dynamic" else r"[0-9]{6}", clear):
                raise ValueError()
            return clear
        except Exception:
            raise ValueError("invalid sealed PIN response") from None


def browser_public_key(encoded):
    """Only canonical RSA-2048 SPKI with exponent 65537, no private key."""
    if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9+/]{392}", encoded):
        raise ValueError("Invalid browser public key")
    try:
        raw = base64.b64decode(encoded, validate=True)
        key = serialization.load_der_public_key(raw)
        if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048
                or key.public_numbers().e != 65537
                or key.public_bytes(serialization.Encoding.DER,
                                    serialization.PublicFormat.SubjectPublicKeyInfo) != raw
                or base64.b64encode(raw).decode("ascii") != encoded):
            raise ValueError()
        return key
    except Exception:
        raise ValueError("Invalid browser public key") from None


def seal_for_browser(key, pin, *, record_id, request_id):
    """Keep PINs out of even HA websocket debug logs."""
    label = json.dumps(["intelbras_mfr.browser_pin.v1", record_id, request_id],
                       separators=(",", ":")).encode("ascii")
    ciphertext = key.encrypt(pin.encode("ascii"), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=label))
    return {"version": 1, "record_id": record_id, "request_id": request_id,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii")}
