"""Black-box smoke test of real HA Core against isolated synthetic MQTT.

Only the HA package is installed. No coordinator, Z2M process or physical lock.
Do not run against a household HA: the script creates a synthetic owner.
"""
import json
import secrets
import subprocess
import sys
import threading
import time

import paho.mqtt.client as mqtt
import requests
import websocket

MODEL = sys.argv[1]
assert MODEL in ("4UYLTLTE", "LC0001")
MANAGED = MODEL == "LC0001"
BASE = "http://127.0.0.1:8123"
CLIENT = BASE + "/"
FLOW = "/api/config/config_entries/flow"
DOMAIN = "intelbras_mfr"
IEEE = "0x0011223344556677"
session = requests.Session()
session.trust_env = False
token = None


def request(method, path, data=None, *, form=False):
    kwargs = {"data" if form else "json": data} if data is not None else {}
    response = session.request(method, BASE + path, timeout=35, **kwargs)
    if not response.ok:
        # Do not log authentication responses or tokens. Config-flow errors
        # may include useful validation details from the synthetic form.
        detail = response.text[:500] if path.startswith(FLOW + "/") else ""
        raise RuntimeError(f"{method} {path}: HTTP {response.status_code} {detail}")
    return response.json()


def wait(label, predicate, seconds=180):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                print(f"PASS: {label}", flush=True)
                return result
        except (requests.RequestException, websocket.WebSocketException, RuntimeError) as exc:
            last = str(exc)
        time.sleep(2)
    raise AssertionError(f"Timed out: {label}; last error: {last}")


def ws(kind, **fields):
    conn = websocket.create_connection("ws://127.0.0.1:8123/api/websocket", timeout=25)
    try:
        assert json.loads(conn.recv())["type"] == "auth_required"
        conn.send(json.dumps({"type": "auth", "access_token": token}))
        reply = json.loads(conn.recv())
        if reply["type"] != "auth_ok":
            raise RuntimeError("WS authentication unavailable")
        conn.send(json.dumps({"id": 1, "type": kind, **fields}))
        while True:
            reply = json.loads(conn.recv())
            if reply.get("id") == 1:
                if not reply.get("success"):
                    raise RuntimeError(f"WS {kind}: {reply.get('error', {}).get('code')}")
                return reply["result"]
    finally:
        conn.close()


def service(name):
    result = ws("call_service", domain=DOMAIN, service=name,
                service_data={}, return_response=True)
    return result["response"]


def entries(domain):
    return request("GET", "/api/config/config_entries/entry?domain=" + domain)


def loaded(domain):
    rows = entries(domain)
    return rows[0] if len(rows) == 1 and rows[0]["state"] == "loaded" else None


def flow_step(flow, data):
    result = request("POST", FLOW + "/" + flow["flow_id"], data)
    if result.get("errors") or result.get("type") == "abort":
        raise AssertionError(f"Config flow failed: {result.get('step_id')} {result.get('errors')} {result.get('reason')}")
    return result


def registry():
    # Read only the isolated test aggregate, never a user's HA files.
    raw = subprocess.check_output(["docker", "exec", "mfr-ha", "cat",
                                   "/config/.storage/intelbras_mfr"])
    return json.loads(raw)["data"]


def check_install(entry_id):
    row = wait("MFR entry loaded", lambda: loaded(DOMAIN))
    assert row["entry_id"] == entry_id
    access = wait("dashboard service available", lambda: service("dashboard_access"))
    assert access["role"] == "admin"
    assert access["capabilities"]["model_id"] == MODEL
    projection = wait("verified registry", lambda: _verified_projection())
    assert projection["transmitted"] is False
    data = registry()
    assert data["schema"] == (2 if MANAGED else 1)
    if MANAGED:
        assert data["model_id"] == MODEL and data["ieee_addr"] == IEEE
    config = wait("Lovelace dashboard registered",
                  lambda: ws("lovelace/config", url_path="dashboard-intelbras-mfr"))
    # Both models have recovery/pending operations. Only CBC has the
    # per-person policy page. Check an independent exact expected layout,
    # then cross-check the server capability contract and reject duplicates.
    expected = ["pagina-principal", "pessoas", "pessoa", "credencial",
                "adicionar-pessoa"]
    if not MANAGED:
        expected.append("permissoes")
    expected += ["historico", "cadastro-acesso", "ajustes",
                 "operacoes-pendentes", "senhas-temporarias"]
    ordered_views = [v["path"] for v in config["views"]]
    assert ordered_views == expected, (MODEL, "unexpected dashboard layout", ordered_views)
    assert access["capabilities"]["ready_views"] == expected, (MODEL, "capability layout mismatch")
    views = set(ordered_views)
    entities = ws("config/entity_registry/list")
    ours = [e for e in entities if e.get("config_entry_id") == entry_id]
    ids = {e["unique_id"]: e["entity_id"] for e in ours}
    assert len(ids) == len(ours)
    for suffix in ("native_lock", "battery", "linkquality"):
        assert f"{DOMAIN}_{entry_id}_{suffix}" in ids
    services = request("GET", "/api/services")
    names = next(s["services"] for s in services if s["domain"] == DOMAIN)
    assert "dashboard_access" in names
    assert ("managed_credential_emergency_set" in names) == MANAGED
    assert ("credential_emergency_set_v5021" in names) != MANAGED
    print(f"PASS: model, schema, {len(views)} dashboard views, {len(ids)} entities, service isolation", flush=True)
    return ids, data


def _verified_projection():
    r = service("registry_projection_snapshot")
    return r if r.get("available") and r.get("values", {}).get("registry_storage", {}).get("status") == "verified" else None


# Subscribe before publishing fixtures, and watch the entire synthetic Z2M tree.
fixtures = {
    "zigbee2mqtt/bridge/devices": json.dumps([{"ieee_address": IEEE,
        "friendly_name": "test_lock", "model_id": MODEL,
        "definition": {"model": "MFR 7000" if MANAGED else "MFR 3000 V"}}]),
    "zigbee2mqtt/bridge/state": json.dumps({"state": "online"}),
    "zigbee2mqtt/test_lock": json.dumps({"battery": 73, "linkquality": 112,
                                        "mfr_lock_state": "locked"}),
}
observed = []
subscribed = threading.Event()
client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)


def on_connect(c, userdata, flags, reason, properties):
    if not reason.is_failure:
        c.subscribe("zigbee2mqtt/#", qos=1)


def on_subscribe(c, userdata, mid, reasons, properties):
    if all(not r.is_failure for r in reasons):
        subscribed.set()


def on_message(c, userdata, msg):
    observed.append((msg.topic, msg.payload.decode("utf-8", errors="replace")))


client.on_connect = on_connect
client.on_subscribe = on_subscribe
client.on_message = on_message

def connect():
    try:
        return client.connect("127.0.0.1", 18883) == mqtt.MQTT_ERR_SUCCESS
    except OSError:
        return False

wait("MQTT broker reachable", connect, 30)
client.loop_start()
try:
    assert subscribed.wait(15), "MQTT monitor did not subscribe"
    for topic, payload in fixtures.items():
        client.publish(topic, payload, qos=1, retain=True).wait_for_publish(timeout=10)
    wait("HA onboarding available", lambda: request("GET", "/api/onboarding"))
    account = request("POST", "/api/onboarding/users",
        {"name": "Synthetic CI Owner", "username": "mfrci",
         "password": secrets.token_urlsafe(24), "client_id": CLIENT, "language": "en"})
    auth = request("POST", "/auth/token",
        {"grant_type": "authorization_code", "code": account["auth_code"], "client_id": CLIENT}, form=True)
    token = auth["access_token"]
    session.headers["Authorization"] = "Bearer " + token
    wait("authenticated HA API ready", lambda: request("GET", "/api/"))
    flow = request("POST", FLOW, {"handler": "mqtt"})
    assert flow["type"] == "form" and flow["step_id"] == "broker"
    # HA 2026.11.3 requires the complete broker section, even for plain TCP.
    # This broker is isolated, synthetic and deliberately has no TLS.
    result = flow_step(flow, {"broker": "mfr-mqtt", "port": 1883, "protocol": "5",
        "other_settings": {"set_client_cert": False, "set_ca_cert": "off",
                           "transport": "tcp"}})
    assert result["type"] == "create_entry", result.get("type")
    wait("MQTT integration loaded", lambda: loaded("mqtt"))
    # Require genuine MQTT discovery; never fall back to a hand-written entry.
    def discovered():
        flows = ws("config_entries/flow/progress")
        return next((f for f in flows if f["handler"] == DOMAIN and
                     f["context"]["source"] == "mqtt"), None)
    flow = wait("automatic MFR discovery", discovered)
    result = request("GET", FLOW + "/" + flow["flow_id"])
    assert result["type"] == "form" and result["step_id"] == "confirm"
    result = flow_step(result, {})
    assert result["type"] == "create_entry"
    entry = wait("clean MFR setup", lambda: loaded(DOMAIN))
    entry_id = entry["entry_id"]
    ids, before = check_install(entry_id)
    # Check the actual retained telemetry reached the real entity platform.
    battery_id = ids[f"{DOMAIN}_{entry_id}_battery"]
    wait("battery telemetry received", lambda: request("GET", "/api/states/" + battery_id)["state"] == "73")
    request("POST", f"/api/config/config_entries/entry/{entry_id}/reload", {})
    assert check_install(entry_id) == (ids, before), "reload changed registry or entity identity"
    print("PASS: entry reload", flush=True)
    subprocess.run(["docker", "restart", "-t", "30", "mfr-ha"], check=True, timeout=90)
    wait("HA restarted", lambda: request("GET", "/api/"))
    assert check_install(entry_id) == (ids, before), "restart changed registry or entity identity"
    wait("battery telemetry after restart", lambda: request("GET", "/api/states/" + battery_id)["state"] == "73")
    time.sleep(5)
    unexpected = [topic for topic, payload in observed if fixtures.get(topic) != payload]
    assert not unexpected, f"Unexpected MQTT publications: {unexpected}"
    assert set(fixtures) <= {topic for topic, _ in observed}, "monitor did not see fixtures"
    print("PASS: no unexpected Z2M MQTT publications; clean install/reload/restart", flush=True)
finally:
    client.disconnect()
    client.loop_stop()
