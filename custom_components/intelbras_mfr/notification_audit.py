"""Native notification delivery and verified local bookkeeping. No radio writes.
"""
from __future__ import annotations

from .device_identity import model_name
from .access_classifier import METHODS
from .notification_text import text
import asyncio
import logging
import math
from datetime import datetime, timezone
from time import monotonic
from zoneinfo import ZoneInfo

_LOGGER = logging.getLogger(__name__)

LEGACY_AUDIT = {
    'each_access': 'input_boolean.mfr_alertas_todos_acessos',
    'notification_count': 'input_number.mfr_alertas_notificacoes_contador',
    'last_result': 'input_text.mfr_alertas_ultimo_resultado',
}
MAX_COUNT = 10_000_000


def valid_audit(data):
    return (type(data) is dict and set(data) == set(LEGACY_AUDIT)
            and type(data['each_access']) is bool
            and type(data['notification_count']) is int
            and 0 <= data['notification_count'] <= MAX_COUNT
            and type(data['last_result']) is str
            and len(data['last_result']) <= 255
            and data['last_result'] not in ('unknown', 'unavailable'))


def parse_legacy(key, value):
    if type(value) is not str or value in ('unknown', 'unavailable'):
        return None
    if key == 'each_access':
        return {'on': True, 'off': False}.get(value)
    if key == 'notification_count':
        try:
            number = float(value)
        except (ValueError, OverflowError):
            return None
        if math.isfinite(number) and 0 <= number <= MAX_COUNT and number.is_integer():
            return int(number)
        return None
    if key == 'last_result' and len(value) <= 255:
        return value
    return None


DEFAULTS = {'each_access': False, 'notification_count': 0, 'last_result': ''}


def access_notification_label(event, hass=None):
    method = event.get('method')
    if method == 'temporary_pin':
        name = event.get('temporary_label') if event.get('temporary_match_status') == 'identified' else ''
        return text(hass, 'Senha temporária') + (f' · {name.strip()}' if isinstance(name, str) and name.strip() else '')
    label = text(hass, METHODS.get(method, 'Método não identificado'))
    if event.get('credential_kind') and event.get('credential_match_status') == 'identified':
        name = event.get('credential_label_snapshot')
        if isinstance(name, str) and name.strip():
            return name.strip()
    return label


class NotificationAudit:
    def __init__(self, hass, store, active, router):
        self.hass, self.store, self.active, self.router = hass, store, active, router
        self.values = None
        self.fault = False
        self.listeners = set()
        self._io = asyncio.Lock()
        self._pending = {}

    async def load(self):
        try:
            data = await self.store.async_load()
            if data is not None:
                if not valid_audit(data):
                    raise ValueError('Invalid audit snapshot')
                self.values = dict(data)
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR notification audit: cannot load verified snapshot')

    @property
    def available(self):
        return self.active() and self.values is not None and not self.fault

    def status(self):
        return {'state': 'storage_error' if self.fault else 'native' if self.values is not None else 'not_configured',
                'source': 'native_cached' if self.fault and self.values is not None else 'native' if self.values is not None else 'unconfigured',
                'values': dict(self.values) if self.values is not None else {}}

    def notify(self):
        for listener in tuple(self.listeners):
            try:
                listener()
            except Exception:
                _LOGGER.exception('MFR notification audit listener failed')

    async def _save(self, values):
        if not valid_audit(values):
            raise ValueError('Invalid audit snapshot')
        try:
            await self.store.async_save(dict(values))
        except (Exception, asyncio.CancelledError):
            self.fault = True
            self.notify()
            _LOGGER.exception('MFR notification audit: write failed; verified snapshot retained')
            raise
        self.values = dict(values)
        self.notify()

    async def set_value(self, key, value):
        async with self._io:
            if not self.available or key != 'each_access' or type(value) is not bool:
                raise ValueError('Invalid or unavailable audit preference')
            if self.values[key] != value:
                await self._save({**self.values, key: value})

    def _zone(self):
        try:
            return ZoneInfo(self.hass.config.time_zone)
        except (AttributeError, ValueError, TypeError, KeyError):
            return timezone.utc

    async def deliver(self, notification_id, title, message, summary=None):
        # One shared lock for access, jam, battery and preference changes.
        # Never suppress emergency/security delivery because bookkeeping failed.
        async with self._io:
            if not self.active():
                return False
            return await self._deliver_locked(notification_id, title, message, summary)

    async def _deliver_locked(self, notification_id, title, message, summary):
        try:
            await self.hass.services.async_call('persistent_notification', 'create', {
                'notification_id': notification_id, 'title': title, 'message': message,
            }, blocking=True)
        except Exception:
            _LOGGER.exception('MFR notification delivery failed')
            return False
        if summary is not None:
            if self.values is None or self.fault:
                _LOGGER.warning('MFR notification delivered without updating unavailable audit storage')
            else:
                try:
                    await self._save({**self.values, 'notification_count': min(MAX_COUNT, self.values['notification_count'] + 1),
                                      'last_result': summary[:255]})
                except Exception:
                    pass
        return True

    async def managed_access(self, ieee, method, observed_at, *, emergency_event=None, event_key=None):
        """Live classified access only; never infer emergency from a shared slot."""
        emergency = emergency_event is not None
        if emergency and (method not in ("fingerprint", "pin", "rfid")
                or emergency_event.get("method") != method
                or emergency_event.get("emergency_credential") is not True
                or emergency_event.get("credential_match_status") not in ("identified","assigned")
                or emergency_event.get("credential_match_count") != 1
                or (not emergency_event.get("user_id") if emergency_event.get("credential_match_status")=="identified"
                    else not emergency_event.get("assignment_id"))
                or not isinstance(event_key, str) or not event_key):
            return
        label = {"fingerprint": "Digital", "pin": "Senha pessoal",
                 "rfid": "Tag RFID", "inside": "Porta aberta por dentro",
                 "administrator_pin": "Senha de administrador",
                 "temporary_pin": "Senha temporária", "dynamic_pin": "Senha dinâmica",
                 "remote": "Abertura remota"}.get(method)
        if label is None:
            return
        async with self._io:
            if (not self.active() or not self.router.available or self.router.ieee != ieee
                    or (not emergency and (self.values is None or not self.values["each_access"]))):
                return
            try:
                at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
                if at.tzinfo is None:
                    return
                observed = at.astimezone(self._zone()).strftime("%d/%m/%Y %H:%M:%S")
            except (ValueError, TypeError, AttributeError):
                return
            t = lambda message: text(self.hass, message)
            if emergency:
                from hashlib import sha256
                await self._deliver_locked("intelbras_mfr_emergencia_"+sha256(event_key.encode()).hexdigest(),
                    f'🚨 {model_name(self.router)} | {t("Acesso de emergência")}',
                    f'**{t(label)}**\n\n**{t("Horário")}:** {observed}',
                    f'Emergência: {label} · {observed}')
                return
            await self._deliver_locked("intelbras_mfr_ultimo_acesso",
                f'{model_name(self.router)} | {t("Acesso registrado")}',
                f'**{t(label)}**\n\n**{t("Horário")}:** {observed}',
                f'Acesso: {label} · {observed}')

    def remember(self, context_id, data):
        """Correlate only validated live MQTT input, not arbitrary HA bus events."""
        event = data['payload_json']
        if not self.active() or event.get('event') != 'access':
            return
        try:
            at = datetime.fromisoformat(event['observed_at'].replace('Z', '+00:00'))
            age = (datetime.now(timezone.utc) - at).total_seconds()
        except (KeyError, ValueError, TypeError):
            return
        if not -300 <= age <= 3600:
            return
        now = monotonic()
        self._pending = {k:v for k,v in self._pending.items() if now-v[0] <= 180}
        if len(self._pending) >= 128:
            self._pending.pop(next(iter(self._pending)))
        self._pending[context_id] = (now, data['topic'], data['ieee_addr'], dict(event))

    def reset_identity(self):
        self._pending.clear()


    async def classified_data(self, context, d):
        parent = context.parent_id
        if context.user_id is not None or parent not in self._pending:
            return
        now, topic, ieee, raw = self._pending[parent]
        if (not self.active() or monotonic()-now > 180 or self.router.ieee != ieee
                or d.get('source') != topic or d.get('ieee_addr') != ieee
                or d.get('observed_at') != raw.get('observed_at') or d.get('method') != raw.get('method')):
            return
        kind = 'bio' if raw.get('method') in ('fingerprint','bio') else 'pin' if raw.get('method') == 'pin' else ''
        expected_id = raw.get('credential_id', 0) if kind or raw.get('method') == 'temporary_pin' else 0
        if type(expected_id) is not int or not 1 <= expected_id <= 65535:
            expected_id = 0
        if (d.get('credential_kind') != kind or type(d.get('credential_id')) is not int
                or d['credential_id'] != expected_id or type(d.get('emergency_credential')) is not bool):
            _LOGGER.warning('MFR notification audit: correlated access classification fields mismatch')
            return
        emergency = d['emergency_credential']
        person, label, uid = d.get('person'), d.get('display_snapshot'), d.get('user_id')
        if type(person) in (int, float) and math.isfinite(person):
            person = str(person)  # HA may parse an all-numeric name as a literal
        if not isinstance(person, str) or not isinstance(label, str) or type(uid) is not int:
            _LOGGER.warning('MFR notification audit: invalid classified access display fields')
            return
        if emergency and (not kind or not expected_id or uid <= 0 or d.get('credential_match_status') != 'identified'
                          or type(d.get('credential_match_count')) is not int or d['credential_match_count'] != 1):
            _LOGGER.warning('MFR notification audit: inconsistent emergency classification')
            return
        self._pending.pop(parent, None)  # one use, including disabled notifications
        observed = datetime.fromisoformat(raw['observed_at'].replace('Z', '+00:00')).astimezone(self._zone()).strftime('%d/%m/%Y %H:%M:%S')
        person, label = person.strip(), access_notification_label(d, self.hass)
        t = lambda message: text(self.hass, message)
        audit_label = access_notification_label(d)
        async with self._io:
            if not self.active() or self.router.ieee != ieee:
                return
            stamp = datetime.now(self._zone()).strftime('%d/%m/%Y %H:%M:%S')
            if emergency:
                await self._deliver_locked('intelbras_mfr_emergencia_'+parent, f'🚨 {model_name(self.router)} | {t("Acesso de emergência")}',
                    f'**{t("Pessoa")}:** {person}\n\n**{t("Credencial")}:** {label}\n\n**{t("Horário")}:** {observed}',
                    f'Emergência: {person[:80]} · {audit_label} · {stamp}')
            elif self.values is not None and self.values['each_access']:
                owner = f' · {person}' if kind and uid > 0 else ''
                await self._deliver_locked('intelbras_mfr_ultimo_acesso', f'{model_name(self.router)} | {t("Acesso registrado")}',
                    f'**{label}**{owner}\n\n**{t("Horário")}:** {observed}',
                    f'Acesso: {audit_label} · {stamp}')

    async def close(self):
        async with self._io:
            self.reset_identity()
