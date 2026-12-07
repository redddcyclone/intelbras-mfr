"""Receive-only security alerts using verified local preferences."""
from __future__ import annotations

import asyncio
from datetime import datetime
import logging
import math
from zoneinfo import ZoneInfo

_LOGGER = logging.getLogger(__name__)

PREF_FAILURES = 'input_boolean.mfr_v46_notificar_falhas_acesso'
PREF_JAMMED = 'input_boolean.mfr_alertas_jammed'
PREF_BATTERY = 'input_boolean.mfr_alertas_bateria_baixa'
BATTERY_LIMIT = 'input_number.mfr_alertas_bateria_limiar'
LAST_RESULT = 'input_text.mfr_alertas_ultimo_resultado'
COUNTER = 'input_number.mfr_alertas_notificacoes_contador'
from .device_identity import model_name, native_lock_entity_id
from .notification_text import text


def battery_crossed(previous, current, threshold):
    """Only a real change crossing below the currently configured threshold."""
    values = (previous, current, threshold)
    return (all(type(v) in (int, float) and math.isfinite(v) for v in values)
            and 0 <= current < threshold <= previous <= 100
            and 20 <= threshold <= 50)


class SecurityAlerts:
    def __init__(self, hass, router, active, preferences=None, *, entry_id=None):
        self.hass = hass
        self.router = router
        self.active = active
        self.preferences = preferences
        self.entry_id = entry_id
        self.audit = None
        self.position = None
        self.battery = None
        self._io = asyncio.Lock()

    def reset_identity(self):
        self.position = None
        self.battery = None

    def disconnected(self):
        # No comparison across a telemetry gap. Keep the last live jam state
        # for this IEEE so reconnecting does not repeat the same alert.
        self.battery = None

    def _valid(self, ieee):
        return self.active() and self.router.available and self.router.ieee == ieee

    def _state(self, entity_id):
        if self.preferences is not None and entity_id in (PREF_FAILURES, PREF_JAMMED, PREF_BATTERY, BATTERY_LIMIT):
            return self.preferences.read(entity_id)
        state = self.hass.states.get(entity_id)
        return state.state if state is not None else None

    def _now(self):
        try:
            zone = ZoneInfo(self.hass.config.time_zone)
        except (AttributeError, TypeError, ValueError, KeyError):
            zone = ZoneInfo('UTC')
        return datetime.now(zone).strftime('%d/%m/%Y %H:%M:%S')

    async def _call(self, domain, service, data):
        try:
            await self.hass.services.async_call(domain, service, data, blocking=True)
            return True
        except Exception:
            # Failure to notify is not a failure of routing/telemetry/registry.
            _LOGGER.exception('MFR local alert: %s.%s failed', domain, service)
            return False

    async def _notify(self, notification_id, title, message, summary=None):
        if self.audit is not None:
            await self.audit.deliver(notification_id, title, message, summary)
            return
        if not await self._call('persistent_notification', 'create', {
            'notification_id': notification_id, 'title': title, 'message': message,
        }):
            return
        if summary is not None:
            if self._state(LAST_RESULT) not in (None, 'unavailable', 'unknown'):
                await self._call('input_text', 'set_value', {'entity_id': LAST_RESULT, 'value': summary[:255]})
            if self._state(COUNTER) not in (None, 'unavailable', 'unknown'):
                await self._call('input_number', 'increment', {'entity_id': COUNTER})

    async def incorrect_credential(self, ieee, method):
        """LC0001 reports individual failures; no attribution or threshold inference."""
        modality = {"fingerprint": "digital", "pin": "PIN", "rfid": "RFID"}.get(method)
        if modality is None:
            return
        async with self._io:
            if not self._valid(ieee) or self._state(PREF_FAILURES) != "on":
                return
            await self._notify("intelbras_mfr_falhas_acesso_" + method,
                f'{model_name(self.router)} | {text(self.hass, "Tentativa de acesso incorreta")}',
                text(self.hass, "Tentativa de acesso incorreta por {method}.").format(
                    method=text(self.hass, modality)) + f'\n\n**{text(self.hass, "Horário")}:** {self._now()}')

    async def repeated_failures(self, ieee, record):
        async with self._io:
            if not self._valid(ieee):
                return
            modality = 'digital' if record['method'] == 'fingerprint' else 'PIN'
            entry = {
                'name': model_name(self.router), 'domain': 'lock',
                'message': text(self.hass, 'Falhas consecutivas de acesso por {method}.').format(method=text(self.hass, modality)),
            }
            try:
                entity_id = native_lock_entity_id(self.hass, self.entry_id() if self.entry_id else None)
                if entity_id:
                    entry['entity_id'] = entity_id
            except Exception:
                _LOGGER.exception('MFR local alert: lock identity lookup failed')
            await self._call('logbook', 'log', entry)
            if self._valid(ieee) and self._state(PREF_FAILURES) == 'on':
                await self._notify('intelbras_mfr_falhas_acesso_' + ('digital' if modality == 'digital' else 'pin'),
                    f'{model_name(self.router)} | {text(self.hass, "Falhas consecutivas de acesso")}',
                    text(self.hass, 'Falhas consecutivas de acesso por {method}.').format(method=f'**{text(self.hass, modality)}**') + f'\n\n**{text(self.hass, "Horário")}:** {self._now()}')

    async def tamper_alarm(self, ieee, record):
        async with self._io:
            if not self._valid(ieee):
                return
            entry = {'name': model_name(self.router), 'domain': 'lock',
                     'message': text(self.hass, 'Alerta de possível arrombamento.')}
            try:
                entity_id = native_lock_entity_id(self.hass, self.entry_id() if self.entry_id else None)
                if entity_id:
                    entry['entity_id'] = entity_id
            except Exception:
                _LOGGER.exception('MFR local alert: lock identity lookup failed')
            await self._call('logbook', 'log', entry)
            values = self.preferences.values if self.preferences is not None else None
            if self._valid(ieee) and values is not None and values.get('tamper') is True:
                await self._notify('intelbras_mfr_arrombamento',
                    f'{model_name(self.router)} | {text(self.hass, "Possível arrombamento")}',
                    f'{text(self.hass, "Verifique a segurança do local sem se expor a riscos.")}\n\n**{text(self.hass, "Horário")}:** {self._now()}')

    async def live_position(self, ieee, state):
        if not self._valid(ieee):
            return
        self.position = state

    async def bolt_obstruction(self, ieee, record):
        async with self._io:
            if not self._valid(ieee) or self._state(PREF_JAMMED) != 'on':
                return
            now = self._now()
            await self._notify('intelbras_mfr_lingueta_bloqueada', f'{model_name(self.router)} | {text(self.hass, "Lingueta bloqueada")}',
                f'{text(self.hass, "Verifique o mecanismo da fechadura presencialmente.")}\n\n**{text(self.hass, "Horário")}:** {now}',
                f'Lingueta bloqueada · {now}')

    async def battery_reading(self, ieee, value):
        if not self._valid(ieee) or type(value) not in (int, float) or not 0 <= value <= 100:
            return
        previous, self.battery = self.battery, value
        try:
            threshold = float(self._state(BATTERY_LIMIT))
        except (ValueError, TypeError):
            return
        if not battery_crossed(previous, value, threshold) or self._state(PREF_BATTERY) != 'on':
            return
        async with self._io:
            if not self._valid(ieee) or self._state(PREF_BATTERY) != 'on':
                return
            now = self._now()
            await self._notify('intelbras_mfr_bateria_baixa', f'{model_name(self.router)} | {text(self.hass, "Bateria baixa")}',
                f'**{text(self.hass, "Bateria")}:** {value:g}%\n\n**{text(self.hass, "Horário")}:** {now}',
                f'Bateria abaixo do limite: {value:g}% · {now}')
