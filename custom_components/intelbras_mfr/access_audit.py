"""Native access audit: only the validated MQTT callback can call process."""
import asyncio
import logging
from datetime import timezone
from zoneinfo import ZoneInfo

from .access_classifier import classify
from .account_link import linked_account, eligible
from .remote_access import actor_for
from .enrollment_confirmation import committed_registry
from .const import DOMAIN
from .device_identity import model_name, native_lock_entity_id

_LOGGER = logging.getLogger(__name__)


class AccessAudit:
    def __init__(self, hass, ctx, context_factory):
        self.hass, self.ctx, self.context_factory = hass, ctx, context_factory
        self._io = asyncio.Lock()
        self.closed = False

    def active(self):
        return not self.closed and self.hass.data.get(DOMAIN) is self.ctx

    def zone(self):
        try:
            return ZoneInfo(self.hass.config.time_zone)
        except (AttributeError, ValueError, TypeError, KeyError):
            return timezone.utc

    async def process(self, data, route_generation, parent):
        async with self._io:
            router = self.ctx['router']
            if (not self.active() or not router.ready or router.transport_generation != route_generation or data.get('ieee_addr') != router.ieee
                    or data.get('channel') != 'events' or data.get('topic') != f'{router.base_topic}/intelbras_mfr/events'):
                return False
            async with self.ctx['lock']:
                if not self.active() or not router.ready or router.transport_generation != route_generation or router.ieee != data['ieee_addr']:
                    return False
                inventory = committed_registry(self.ctx['registry'], self.ctx['persistence'])
                decision, event, stamp = classify(data['payload_json'], router.ieee, inventory,
                    data.get('temporary_match') if inventory is not None else None, zone=self.zone())
                account_id = linked_account(inventory, event)
                from .access_history import assignment_context
                assignment_snapshot = assignment_context(self.ctx) if inventory is not None else None
            result = await self.ctx['access_audit_storage'].record(**decision)
            if not result.get('accepted') or not self.active():
                return False
            if event['method'] == 'remote':
                account_id = actor_for(self.ctx, data['payload_json'])
            # Resolve the eligible HA account once for both activity and the
            # historical snapshot. No attribution is derived at read time.
            actor, account_name = None, ''
            if account_id:
                try:
                    user = await self.hass.auth.async_get_user(account_id)
                    if eligible(user):
                        actor, account_name = user.id, user.name or 'Sem nome'
                except Exception:
                    _LOGGER.exception('MFR: account lookup failed; continuing anonymous audit')
            if not self.active():
                return False
            history = self.ctx.get('access_history')
            if history is not None:
                # A journal failure must not suppress Logbook, notifications or access events.
                try:
                    await history.append(event, decision['key'], account_name, assignment_snapshot=assignment_snapshot)
                except Exception:
                    _LOGGER.exception('MFR: access journal failed; continuing legacy audit')
            # Private in-process listeners only: no arbitrary bus event can
            # trigger the native entity. Audit deduplication has already run.
            if self.active():
                for listener in tuple(self.ctx.get('access_event_listeners', ())):
                    try:
                        listener(event['method'])
                    except Exception:
                        _LOGGER.exception('MFR: native access event publication failed')
            event['source'] = data['topic']
            context = self.context_factory(parent_id=parent.id)
            message = ('🚨 Acesso de emergência: ' if event['emergency_credential'] else 'Acesso: ') + event['display_snapshot']
            if event['user_id'] or event.get('credential_match_status') == 'assigned':
                message += ' · ' + event['person']
            message += ' · observado em ' + stamp
            try:
                # Attribute only the dedicated activity entry, never the state,
                # native automation event, notification or operational context.
                entity_id = native_lock_entity_id(self.hass, self.ctx.get('entry_id'))
                if actor and event['method'] != 'remote' and self.active() and entity_id:
                    from homeassistant.components.logbook import async_log_entry
                    # Public activity shows the account badge but no private
                    # credential number, label or emergency details.
                    method = 'Digital' if event['credential_kind'] == 'bio' else 'PIN'
                    async_log_entry(self.hass, model_name(router), f'Acesso por {method}',
                                    domain='lock', entity_id=entity_id,
                                    context=self.context_factory(user_id=actor))
                elif self.active():
                    entry = {'name': model_name(router), 'domain': 'lock', 'message': message}
                    if entity_id:
                        entry['entity_id'] = entity_id
                    await self.hass.services.async_call('logbook', 'log', entry,
                                                        blocking=True, context=context)
            except Exception:
                _LOGGER.exception('MFR: acesso gravado, publicação Logbook falhou')
            if not self.active():
                return True
            # Notifications consume only the private one-use correlation.
            notifier = self.ctx.get('notification_audit')
            if notifier is not None and router.ieee == event['ieee_addr'] and router.transport_generation == route_generation:
                try:
                    if event.get("credential_match_status") == "assigned":
                        await notifier.managed_access(router.ieee,event["method"],event["observed_at"],
                            emergency_event=event if event["emergency_credential"] else None,event_key=decision["key"])
                    else:
                        notifier.remember(parent.id, data)
                        await notifier.classified_data(context, event)
                except Exception:
                    _LOGGER.exception('MFR: acesso gravado, notificação falhou')
            if self.active():
                self.hass.bus.async_fire('intelbras_mfr_access', event, context=context)
            return True

    async def close(self):
        self.closed = True
        async with self._io:
            pass
