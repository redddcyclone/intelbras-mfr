"""Staged local volume selection, explicit administrative request, passive confirmation."""
import asyncio
import json
import hashlib

from homeassistant.exceptions import HomeAssistantError
from .const import DOMAIN
from .model_catalog import LEGACY_HA_MODEL_ID, valid_volume as model_valid_volume
from .enrollment_confirmation import committed_registry
from .enrollment_operation import ACTIVE

LEGACY = ('input_number.mfr_volume_painel', 'script.mfr_volume_aplicar_painel')


def ticket_binding(ticket):
    return hashlib.sha256(json.dumps(ticket, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

def valid_volume(value):
    return model_valid_volume(LEGACY_HA_MODEL_ID, value)


class VolumeControl:
    def __init__(self, hass, ctx):
        self.hass, self.ctx = hass, ctx
        self.lock = asyncio.Lock()
        self.closed = False
        self.selection = None
        self.ticket = None
        self.revision = 0

    def active(self):
        return not self.closed and self.hass.is_running and self.hass.data.get(DOMAIN) is self.ctx

    def legacy_present(self):
        for entity in LEGACY:
            state = self.hass.states.get(entity)
            if state is not None and not (state.state == 'unavailable' and getattr(state, 'attributes', {}).get('restored') is True):
                return True
        return False

    def route(self, expected=None):
        try:
            router = self.ctx['router']
            return router.require_ticket() if expected is None else router.verify_ticket(expected)
        except ValueError as exc:
            raise HomeAssistantError(str(exc)) from exc

    def valid_volume(self, value):
        router = self.ctx.get('router')
        return model_valid_volume(getattr(router, 'model_id', None), value)

    @property
    def value(self):
        if self.selection is not None:
            try:
                self.route(self.ticket)
                return self.selection
            except HomeAssistantError:
                pass
        value = self.ctx.get('telemetry', {}).get('mfr_volume_reported')
        return int(value) if self.valid_volume(value) else None

    def select(self, value):
        if not self.active() or self.legacy_present() or self.lock.locked() or not self.valid_volume(value):
            raise HomeAssistantError('Volume inválido ou controle indisponível.')
        self.ticket = self.route()
        self.selection = int(value)
        self.revision += 1

    def operations_idle(self):
        ctx = self.ctx
        data = committed_registry(ctx['registry'], ctx['persistence'])
        return (data is not None and not any(o.get('state') in ACTIVE for o in data['operations'])
                and ctx['credential_removal'].enrollment_idle() and ctx['credential_removal'].interlock()
                and ctx['user_removal'].interlock() and ctx['policy_edit'].interlock()
                and ctx['clock_sync'].ready() and not ctx['clock_sync'].lock.locked())

    async def authorize(self, context):
        await self.ctx['enrollment_monitor'].authorize(context)
        if not getattr(context, 'user_id', None) or not self.active():
            raise HomeAssistantError('Ajuste de volume exige administrador identificado.')

    def status(self):
        return {'source':'native_volume', 'legacy_present':self.legacy_present(),
                'selected_volume':self.value, 'reported_volume':self.ctx.get('telemetry', {}).get('mfr_volume_reported'),
                'operations_idle':self.operations_idle() and not self.ctx['lock'].locked(),
                'busy':self.lock.locked(), 'allow_transmit':self.ctx.get('allow_transmit') is True,
                'diagnostic_only':True}

    def form_status(self):
        result = self.status()
        try:
            result['binding'] = ticket_binding(self.route())
        except HomeAssistantError:
            result['binding'] = None
        return result

    def guard(self, ticket, value, revision, explicit=False):
        if (not self.active() or self.legacy_present() or self.ctx.get('allow_transmit') is not True
                or not self.operations_idle() or (not explicit and (revision != self.revision or value != self.value))):
            raise HomeAssistantError('Ajuste de volume bloqueado: estado ou seleção mudou.')
        self.route(ticket)

    async def delay(self):
        await asyncio.sleep(.350)

    async def publish(self, ticket, payload, context):
        await self.hass.services.async_call('mqtt','publish', {'topic':ticket['topic'], 'payload':json.dumps(payload),
            'qos':1, 'retain':False}, blocking=True, context=context)

    async def request(self, context, *, requested_volume=None, binding=None):
        await self.authorize(context)
        if self.lock.locked() or self.ctx['lock'].locked():
            raise HomeAssistantError('Outra operação está em andamento.')
        async with self.lock, self.ctx['lock']:
            explicit = requested_volume is not None or binding is not None
            value, revision = (requested_volume if explicit else self.value), self.revision
            if not self.valid_volume(value):
                raise HomeAssistantError('Selecione o volume antes de aplicar.')
            ticket = self.route()
            if explicit:
                if binding != ticket_binding(ticket):
                    raise HomeAssistantError('Destino alterado. Recarregue o ajuste de volume.')
            elif self.selection is not None:
                self.route(self.ticket)
            self.guard(ticket, value, revision, explicit)
            await self.publish(ticket, {'mfr_arm':1}, context)
            await self.delay()
            await self.authorize(context)
            self.guard(ticket, value, revision, explicit)
            await self.publish(ticket, {'mfr_volume_set':int(value)}, context)
        return {'requested':True, 'volume':int(value), 'physically_confirmed':False}

    async def close(self):
        self.closed = True
        async with self.lock:
            pass
