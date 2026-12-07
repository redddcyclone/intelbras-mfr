"""Private one-shot PIN delivery on the requesting HA websocket only.

The response itself is encrypted to the browser's ephemeral key because HA
can log outgoing websocket frames in debug mode.
"""
import asyncio
import re

from .const import DOMAIN


def start_private_request(hass, connection, msg):
    """Register disconnect cleanup synchronously before starting any I/O."""
    mid = msg["id"]
    user = connection.user
    runtime = hass.data.get(DOMAIN, {}).get("managed_runtime")
    if (user is None or not user.is_active or not user.is_admin or runtime is None
            or mid in connection.subscriptions):
        connection.send_error(mid, "unauthorized", "Consulta indisponível")
        return
    if (not isinstance(msg.get("record_id"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", msg["record_id"])
            or not isinstance(msg.get("public_key"), str)
            or not re.fullmatch(r"[A-Za-z0-9+/]{392}", msg["public_key"])):
        connection.send_error(mid, "invalid_format", "Consulta inválida")
        return
    task = None
    connected = True

    def disconnect():
        nonlocal connected
        connected = False
        if task is not None:
            task.cancel()

    def current():
        return (connected and connection.subscriptions.get(mid) is disconnect
                and hass.data.get(DOMAIN, {}).get("managed_runtime") is runtime)

    async def respond():
        try:
            result = await runtime.reveal_pin_for_browser(user.id, msg["record_id"], msg["public_key"])
            await runtime._admin(user.id)
            if current() and connection.user.id == user.id:
                connection.send_result(mid, result)
        except asyncio.CancelledError:
            if current():
                connection.send_error(mid, "pin_unavailable", "Consulta interrompida")
        except Exception:
            if current():
                connection.send_error(mid, "pin_unavailable", "Não foi possível consultar a senha")
        finally:
            if connection.subscriptions.get(mid) is disconnect:
                connection.subscriptions.pop(mid)

    connection.subscriptions[mid] = disconnect
    try:
        task = hass.async_create_task(respond(), "Intelbras MFR private PIN request")
    except BaseException:
        connection.subscriptions.pop(mid, None)
        raise


def register_pin_websocket(hass):
    from homeassistant.components import websocket_api
    from homeassistant.core import callback
    # HA 2026.11 uses probatio; older versions use voluptuous.
    # Select the marker type of the actual websocket base schema.
    from homeassistant.components.websocket_api.messages import BASE_COMMAND_MESSAGE_SCHEMA
    import voluptuous as vol
    try:
        import probatio
        marker = probatio.Required if isinstance(BASE_COMMAND_MESSAGE_SCHEMA, probatio.Schema) else vol.Required
    except ImportError:
        marker = vol.Required

    @callback
    @websocket_api.websocket_command({
        marker("type"): "intelbras_mfr/pin_reveal",
        marker("record_id"): str,
        marker("public_key"): str,
    })
    def handle(hass, connection, msg):
        start_private_request(hass, connection, msg)

    websocket_api.async_register_command(hass, handle)
