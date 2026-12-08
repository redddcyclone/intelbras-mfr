"""HA service actions for preserving IDs and requesting enrollment through Z2M."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from functools import wraps
from datetime import datetime, timezone
from .time_zone import schedule_zone, local_epoch

import voluptuous as vol

from homeassistant.components import mqtt
from homeassistant.core import HomeAssistant, ServiceCall, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN
from .internal_actions import INTERNAL_ACTIONS, register_internal
from .registry import ident
from .access_permissions import TEMPORARY_SERVICES, require, role, temporary_view

_LOGGER = logging.getLogger(__name__)


def strict_id(value):
    try:
        return ident(value)
    except ValueError as ex:
        raise vol.Invalid(str(ex)) from ex


UID = vol.Required("user_id")
ID = vol.Required("credential_id")
SCHEMA_RESET = vol.Schema({vol.Required("confirmation"): vol.In(["A FECHADURA FOI LIMPA"])})
SCHEMA_EMERGENCY_V5021 = vol.Schema({vol.Required("record_id"): str, vol.Required("enabled"): bool})
SCHEMA_ROUTE_CHECK_V5026 = vol.Schema({vol.Optional("expected"): dict, vol.Optional("for_transmission", default=False): bool})
SCHEMA_BEGIN_V461 = vol.Schema({UID: strict_id,
    vol.Required("operation"): vol.In(["user_create", "enroll_bio", "enroll_pin"])})
SCHEMA_OP_V461 = vol.Schema({vol.Required("operation_id"): str,
    vol.Optional("enrollment_method"): vol.In(["bio", "pin"]),
    vol.Optional("enrollment_ieee"): vol.Match(r"^0x[0-9a-f]{16}$")})


# Never persist a temporary PIN in helpers or the Registry.
SCHEMA_TEMP_CREATE_V49=vol.Schema({
    vol.Optional("expected_time_zone"): str,
    vol.Required("pin"): vol.Match(r"^[0-9]{6}$"),
    vol.Required("mode"): vol.In(["scheduled"]),
    vol.Required("start_at"): vol.All(str, vol.Length(min=16,max=25)),
    vol.Required("end_at"): vol.All(str, vol.Length(min=16,max=25)),
    vol.Optional("days_mask", default=127): vol.All(vol.Coerce(int), vol.Range(min=1,max=127)),
    vol.Optional("from_hh", default=0): vol.All(vol.Coerce(int), vol.Range(min=0,max=23)),
    vol.Optional("from_mm", default=0): vol.All(vol.Coerce(int), vol.Range(min=0,max=59)),
    vol.Optional("to_hh", default=23): vol.All(vol.Coerce(int), vol.Range(min=0,max=23)),
    vol.Optional("to_mm", default=59): vol.All(vol.Coerce(int), vol.Range(min=0,max=59)),
    vol.Optional("label", default=""): vol.All(str, vol.Length(max=64)),
    vol.Required("confirmation"): vol.In(["CRIAR TEMPORARIA"]),
})
# Generate one-time PINs and return them once. The requested validity window is a local policy, not a device guarantee.
SCHEMA_TEMP_ONE_TIME_V491=vol.Schema({
    vol.Optional("expected_time_zone"): str,
    vol.Optional("label", default=""): vol.All(str, vol.Length(max=64)),
    vol.Required("confirmation"): vol.In(["GERAR SENHA"]),
})
# Local label changes have absolutely no outgoing MQTT path.
SCHEMA_TEMP_LABEL_V508 = vol.Schema({
    vol.Required("record_id"): vol.Match(r"^[a-f0-9]{32}$"),
    vol.Required("label"): vol.All(str, vol.Length(max=64)),
})
SCHEMA_TEMP_EDIT_V509 = vol.Schema({
    vol.Optional("expected_time_zone"): str,
    vol.Required("record_id"): vol.Match(r"^[a-f0-9]{32}$"),
    vol.Required("pin"): vol.Match(r"^[0-9]{6}$"),
    vol.Required("start_at"): vol.All(str, vol.Length(min=16, max=25)),
    vol.Required("end_at"): vol.All(str, vol.Length(min=16, max=25)),
    vol.Optional("days_mask", default=127): vol.All(vol.Coerce(int), vol.Range(min=1, max=127)),
    vol.Optional("from_hh", default=0): vol.All(vol.Coerce(int), vol.Range(min=0, max=23)),
    vol.Optional("from_mm", default=0): vol.All(vol.Coerce(int), vol.Range(min=0, max=59)),
    vol.Optional("to_hh", default=23): vol.All(vol.Coerce(int), vol.Range(min=0, max=23)),
    vol.Optional("to_mm", default=59): vol.All(vol.Coerce(int), vol.Range(min=0, max=59)),
    vol.Required("confirmation"): vol.In(["EDITAR TEMPORARIA"]),
})
SCHEMA_TEMP_DELETE_V49=vol.Schema({
    vol.Required("record_id"): vol.Match(r"^[a-f0-9]{32}$"),
    vol.Required("confirmation"): vol.In(["REMOVER TEMPORARIA"]),
})

@callback
def async_setup_services(hass: HomeAssistant) -> None:
    ctx = hass.data[DOMAIN]
    repo = ctx["registry"]

    # Trusted system continuations may have no user context; this does not authenticate MQTT publishers or untrusted automations.
    system_services = frozenset({
        "transmission_check_v5026", "operation_begin_v461", "operation_publish_v461",
        "operation_close_v461", "credential_retire_local", "user_retire_local",
        "record_enrollment_outcome", "finish_enrollment_pending",
        "mark_enrollment_review", "mark_enrollment_cancel",
    })

    def register(name, handler, **kwargs):
        @wraps(handler)
        async def guarded(call: ServiceCall):
            if hass.data.get(DOMAIN) is not ctx or call.context is None:
                raise HomeAssistantError("Integração indisponível.")
            uid = call.context.user_id
            if uid is None:
                if name not in system_services:
                    raise HomeAssistantError("Servico MFR requer usuario administrador identificado")
            else:
                if name == "dashboard_access":
                    pass  # Returns only the caller's role; inactive accounts get denied.
                else:
                    await require(hass, ctx, call.context, admin=name not in TEMPORARY_SERVICES)
            if hass.data.get(DOMAIN) is not ctx:
                raise HomeAssistantError("Integração indisponível.")
            return await handler(call)
        if name in INTERNAL_ACTIONS:
            register_internal(ctx, name, guarded, schema=kwargs["schema"])
        else:
            hass.services.async_register(DOMAIN, name, guarded, **kwargs)

    def ensure_transmission():
        if ctx.get("allow_transmit") is not True:
            raise HomeAssistantError("Transmissao desabilitada. Autorize na configuracao da integracao MFR.")

    def ensure_storage():
        if hass.data.get(DOMAIN) is not ctx:
            raise HomeAssistantError("Integração indisponível.")
        persistence = ctx.get("persistence")
        if persistence is not None and persistence.fault:
            raise HomeAssistantError("Registry bloqueado por falha de armazenamento; revise e reinicie")

    async def persist():
        from . import save_registry
        await save_registry(hass)

    async def transmission_check_v5026(call: ServiceCall):
        # Read-only guard; cannot transmit or modify Registry or permissions.
        ensure_storage()
        if call.data.get("for_transmission", False):
            ensure_transmission()
        try:
            router = ctx["router"]
            if "expected" in call.data:
                return router.verify_ticket(call.data["expected"])
            return router.require_ticket()
        except ValueError as ex:
            raise HomeAssistantError(str(ex)) from ex



    async def mark_reset(call: ServiceCall):
        async with ctx["lock"]:
            ensure_storage()
            try:
                repo.mark_lock_reset(call.data["confirmation"])
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()


    async def credential_emergency_set_v5021(call: ServiceCall):
        uid = call.context.user_id
        user = await hass.auth.async_get_user(uid) if uid else None
        if user is None or not user.is_admin:
            raise HomeAssistantError("Somente administrador pode marcar credencial de emergencia")
        async with ctx["lock"]:
            ensure_storage()
            try:
                row, changed = repo.set_credential_emergency(call.data["record_id"], call.data["enabled"])
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            if changed:
                await persist()
        return {"record_id": row["record_id"], "emergency": row.get("emergency") is True,
                "changed": changed, "local_only": True}


    async def operation_begin_v461(call: ServiceCall):
        async with ctx["lock"]:
            ensure_storage()
            ensure_transmission()
            try:
                from .enrollment_references import ready
                from .enrollment_operation import ACTIONS
                if call.data["operation"] in ACTIONS and not ready(repo.data):
                    raise ValueError("Referências de cadastro indisponíveis; migração necessária")
                op = repo.request(call.data["operation"], call.data["user_id"])
                if call.data["operation"] in ACTIONS:
                    from .enrollment_references import KEY, KINDS
                    repo.data.setdefault(KEY, {kind: None for kind in KINDS})
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
            return {"operation_id": op["id"]}


    async def operation_publish_v461(call: ServiceCall):
        async with ctx["lock"]:
            ensure_storage()
            try:
                operation_id = call.data["operation_id"]
                method = call.data.get("enrollment_method")
                binding = None
                ieee = call.data.get("enrollment_ieee")
                from .enrollment_operation import ACTIONS
                from .enrollment_references import ready
                from .enrollment_pending import require_start, KEY as pending_key, REVIEW, CANCEL, VERSION_KEY
                from .enrollment_confirmation import committed_registry
                candidate = repo.operation_for_id(operation_id)
                if candidate is not None and candidate.get("action") in ACTIONS:
                    if not ready(repo.data) or method is None or ieee is None:
                        raise ValueError("Cadastro exige referência nativa e identidade transacional")
                    require_start(hass, ctx, committed_registry(repo, ctx["persistence"]))
                if method is not None or ieee is not None:
                    from .enrollment_operation import FIELD, prepare_binding
                    binding = prepare_binding(repo, operation_id, method, ieee)
                profile_name = None
                if binding is not None and binding['kind'] == 'profile':
                    profile_name = repo.require_user(binding['user_id'])['name']
                    if not isinstance(profile_name, str) or not profile_name.strip() or len(profile_name) > 80:
                        raise ValueError("Nome do perfil reservado inválido")
                op = repo.set_operation_state(operation_id, "published")
                if binding is not None:
                    if profile_name is not None:
                        op['enrollment_profile_name'] = profile_name
                    op[FIELD] = binding
                    op[pending_key] = True
                    op[REVIEW] = op[CANCEL] = False
                    repo.data[VERSION_KEY] = 1
                    from .enrollment_references import track_published
                    track_published(repo.data, op)
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()


    async def mark_enrollment_cancel(call: ServiceCall):
        from .enrollment_pending import mark_cancel
        await mark_cancel(hass, ctx, DOMAIN, call.data, persist)


    async def _temporary_send(op, action_name, profile, route_ticket, *, context, time_zone=None):
        async with ctx['lock']:
            ensure_storage()
            if repo.operation_for_id(op['id'])['state'] != 'queued':
                raise HomeAssistantError('Operação não está mais disponível para envio.')
            ctx.setdefault('temporary_in_flight', set()).add(op['id'])
        try:
            return await _temporary_dispatch(op, action_name, profile, route_ticket, context=context, time_zone=time_zone)
        finally:
            ctx['temporary_in_flight'].discard(op['id'])

    async def _temporary_dispatch(op, action_name, profile, route_ticket, *, context, time_zone=None):
        """Separate broker, ZNP and lock stages. Never auto-retransmit.

        `queued` is persisted before any MQTT I/O; `published` is set ONLY
        after both broker publish calls succeed. An actual ZNP SRSP=0 can
        advance to transport_accepted from a distinct extension notification.
        RX18/RX19 physically confirmed is the ONLY final success.
        """
        async def check_route():
            ensure_storage()
            if hass.data.get(DOMAIN) is not ctx:
                raise HomeAssistantError("Integracao recarregada; comando nao enviado. Revise a operacao pendente")
            try:
                await require(hass, ctx, context, admin=bool(op.get("retry_of")))
                if ctx.get("allow_transmit") is not True:
                    raise ValueError("Transmissao desabilitada durante a operacao")
                if time_zone is not None:
                    schedule_zone(hass, ctx, time_zone)
                return ctx["router"].verify_ticket(route_ticket)["topic"]
            except (ValueError, HomeAssistantError) as ex:
                # This invocation has not published the credential command.
                # Do not close a transaction already advanced by other evidence.
                async with ctx["lock"]:
                    ensure_storage()
                    if repo.operation_for_id(op["id"])["state"] == "queued":
                        repo.set_operation_state(op["id"], "failed", "Rota MQTT ou fuso mudou antes do envio do comando")
                        await persist()
                raise HomeAssistantError("Não foi possível enviar a alteração. Confira a conexão e suas permissões.") from ex

        target_topic = await check_route()
        try:
            # First publish only authorizes a single later TX. If it fails,
            # the create/delete command hasn't been submitted by this method.
            await asyncio.wait_for(mqtt.async_publish(hass, target_topic,
                                     json.dumps({"mfr_arm": 1}), qos=1, retain=False), timeout=15)
        except Exception as ex:
            async with ctx["lock"]:
                ensure_storage()
                if repo.operation_for_id(op["id"])["state"] == "queued":
                    repo.set_operation_state(op["id"], "failed", "Nao foi possivel publicar arm no broker")
                    await persist()
            raise HomeAssistantError("Falha ao publicar autorizacao no MQTT; comando nao enviado") from ex
        # The arm may have been accepted, but the actual credential command
        # must never be sent into a new bridge session or a different route.
        await check_route()
        try:
            # A TX24 RTC follow-up belongs only to a confirmed RX18 create.
            # The extension needs the lock timezone; never assume that the
            # Zigbee2MQTT add-on uses the HA timezone or a constant UTC-3.
            request = {"operation_id": op["id"], "profile": profile}
            if time_zone is not None and action_name == "mfr_temporary_create_v49":
                request["time_zone"] = time_zone
            await asyncio.wait_for(mqtt.async_publish(hass, target_topic,
                json.dumps({action_name:json.dumps(request,separators=(",", ":"))},
                    separators=(",", ":")), qos=1,retain=False), timeout=15)
        except Exception as ex:
            # MQTT may have accepted the publish even if API returned an
            # exception. This is not a confirmed publication. Block retry.
            async with ctx["lock"]:
                ensure_storage()
                if repo.operation_for_id(op["id"])["state"] == "queued":
                    repo.set_operation_state(op["id"], "dispatch_uncertain", "Publicacao do comando MQTT incerta: revisar Z2M")
                    await persist()
            # Upstream MQTT exceptions can embed the full plaintext request.
            raise HomeAssistantError("Envio MQTT incerto; NAO repetir. Conferir Z2M e Registry") from None
        async with ctx["lock"]:
            ensure_storage()
            # The ZNP/lock callback can race with the publish completion.
            # Never demote a transport_accepted or confirmed transaction.
            if repo.operation_for_id(op["id"])["state"] == "queued":
                repo.set_operation_state(op["id"], "published", "Publicacao MQTT solicitada sem erro; sem aceite ZNP confirmado")
                await persist()

    def temporary_destination():
        ensure_storage()
        ensure_transmission()
        try:
            return ctx["router"].require_ticket()
        except ValueError as ex:
            raise HomeAssistantError(str(ex)) from ex

    async def temporary_create_v49(call: ServiceCall):
        pin=call.data["pin"]
        if not isinstance(pin,str) or not re.fullmatch(r"[0-9]{6}",pin):
            raise HomeAssistantError("O PIN deve conter exatamente seis digitos ASCII")
        try:
            zone = schedule_zone(hass, ctx, call.data.get("expected_time_zone"))
            profile_args={k:v for k,v in call.data.items()
                          if k not in ("pin","confirmation","start_at","end_at","expected_time_zone")}
            profile_args["start_epoch"] = local_epoch(call.data["start_at"], zone)
            profile_args["end_epoch"] = local_epoch(call.data["end_at"], zone)
        except (ValueError, TypeError, KeyError, OverflowError) as ex:
            raise HomeAssistantError(str(ex)) from ex
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            ensure_storage()
            route_ticket = temporary_destination()
            try:
                schedule_zone(hass, ctx, zone.key)
                op=repo.request_temporary_create(**profile_args, time_zone=zone.key)
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        # Never store PIN in operation, History, Sensor, Logbook or debug.
        profile={**op["profile"],"pin":pin}
        await _temporary_send(op,"mfr_temporary_create_v49",profile,route_ticket,
                              context=call.context, time_zone=zone.key)
        # Service return is NOT proof that the lock applied the operation.
        return {"operation_id":op["id"],"reference_id":op["profile"]["reference_id"],
                "state":repo.operation_for_id(op["id"])["state"], "lock_confirmed":repo.operation_for_id(op["id"])["state"] == "confirmed"}

    async def temporary_one_time_v491(call: ServiceCall):
        # Wire evidence: request 18 carries ASCII PIN. The lock returns an
        # ID, not a generated PIN. Never generate until routing is ready.
        temporary_destination()
        try:
            zone = schedule_zone(hass, ctx, call.data.get("expected_time_zone"))
        except ValueError as ex:
            raise HomeAssistantError(str(ex)) from ex
        pin=f"{secrets.randbelow(1_000_000):06d}"
        ts=int(datetime.now(timezone.utc).timestamp())
        # Request the configured one-time validity window; it is not a universal firmware rule.
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            ensure_storage()
            route_ticket = temporary_destination()
            try:
                schedule_zone(hass, ctx, zone.key)
                op=repo.request_temporary_create(mode="one_time", time_zone=zone.key,
                    start_epoch=ts-3,end_epoch=ts+86400,
                    label=call.data.get("label", ""))
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        await _temporary_send(op,"mfr_temporary_create_v49",
                              {**op["profile"],"pin":pin}, route_ticket,
                              context=call.context, time_zone=zone.key)
        # Return the PIN once without persisting it; publication does not confirm creation.
        return {"state":repo.operation_for_id(op["id"])["state"],
                "lock_confirmation_requires_registry":True,
                "generated_pin_once":pin,
                "operation_id":op["id"],
                "reference_id":op["profile"]["reference_id"],
                "expires_at_epoch":op["profile"]["end_epoch"],
                "note":"Copie o PIN agora. Aguarde a confirmação do cadastro antes de usar."}

    async def temporary_delete_v49(call:ServiceCall):
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            ensure_storage()
            route_ticket = temporary_destination()
            try: op=repo.request_temporary_delete(call.data["record_id"])
            except ValueError as ex: raise HomeAssistantError(str(ex)) from ex
            await persist()
        await _temporary_send(op,"mfr_temporary_delete_v49",op["profile"],route_ticket, context=call.context)
        return {"operation_id":op["id"],
                "state":repo.operation_for_id(op["id"])["state"], "lock_confirmed":repo.operation_for_id(op["id"])["state"] == "confirmed"}

    async def temporary_edit_v509(call: ServiceCall):
        # Explicit only; NEVER run on startup or reload. PIN supplied replaces the existing PIN.
        await require(hass, ctx, call.context)
        pin = call.data["pin"]
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{6}", pin):
            raise HomeAssistantError("O PIN escolhido deve conter seis digitos")
        try:
            zone = schedule_zone(hass, ctx, call.data.get("expected_time_zone"))
            args = {k:v for k,v in call.data.items()
                    if k not in ("pin", "confirmation", "start_at", "end_at", "expected_time_zone")}
            args["start_epoch"] = local_epoch(call.data["start_at"], zone)
            args["end_epoch"] = local_epoch(call.data["end_at"], zone)
        except (ValueError, TypeError, KeyError, OverflowError) as ex:
            raise HomeAssistantError(str(ex)) from ex
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            ensure_storage()
            route_ticket = temporary_destination()
            try:
                schedule_zone(hass, ctx, zone.key)
                op = repo.request_temporary_edit(**args, time_zone=zone.key)
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        await _temporary_send(op, "mfr_temporary_edit_v509", {**op["profile"], "pin": pin}, route_ticket, context=call.context, time_zone=zone.key)
        return {"operation_id": op["id"], "reference_id": op["profile"]["reference_id"],
                "state": repo.operation_for_id(op["id"])["state"], "lock_confirmed":
                repo.operation_for_id(op["id"])["state"] == "confirmed"}

    async def temporary_retry_delete(call: ServiceCall):
        async with ctx["lock"]:
            await require(hass, ctx, call.context, admin=True)
            route_ticket = temporary_destination()
            try:
                op = repo.request_temporary_delete_retry(call.data["operation_id"], call.context.user_id)
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        await _temporary_send(op, "mfr_temporary_delete_v49", op["profile"], route_ticket, context=call.context)
        state = repo.operation_for_id(op["id"])["state"]
        return {"operation_id": op["id"], "state": state, "lock_confirmed": state == "confirmed"}

    async def temporary_review_absent(call: ServiceCall):
        """Local administrative reconciliation after independent verification."""
        async with ctx["lock"]:
            await require(hass, ctx, call.context, admin=True)
            ensure_storage()
            try:
                op = repo.review_temporary_absent(call.data['operation_id'], call.context.user_id)
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        return {'operation_id': op['id'], 'state': op['state'], 'transmitted': False,
                'lock_confirmed': False}

    async def temporary_review_consumed(call: ServiceCall):
        async with ctx['lock']:
            await require(hass, ctx, call.context, admin=True)
            ensure_storage()
            try:
                row = repo.review_temporary_consumed(call.data['record_id'], call.context.user_id,
                                                     call.data['expected_updated_at'])
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        return {'record_id': row['record_id'], 'consumed': True, 'transmitted': False}

    async def temporary_label_set_v508(call: ServiceCall):
        """Delegated temporary-access metadata action; absolutely no Zigbee TX."""
        await require(hass, ctx, call.context)
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            ensure_storage()
            try:
                row = repo.set_temporary_label(call.data["record_id"], call.data["label"])
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        return {"record_id": row["record_id"], "label": row.get("label", ""), "local_only": True}


    from .selection_form import SelectionForm, SELECTION_KINDS
    selection_form = SelectionForm(hass, ctx)

    async def selection_form_read(call: ServiceCall):
        return await selection_form.read(call.data['kind'], call.context)

    from .mode_form import snapshot as mode_snapshot, choose as mode_choose

    async def credential_label_set(call: ServiceCall):
        async with ctx['lock']:
            ensure_storage()
            try:
                row = repo.set_credential_label(call.data['record_id'], call.data['expected_label'], call.data['label'])
            except ValueError as ex:
                raise HomeAssistantError(str(ex)) from ex
            await persist()
        return {'local_only': True, 'record_id': row['record_id'], 'label': row['label']}

    async def dashboard_history_clear(call: ServiceCall):
        kind = call.data['kind']
        if kind == 'access':
            history = ctx.get('access_history')
            if history is None:
                raise HomeAssistantError('Histórico indisponível')
            count = await history.clear()
        else:
            import time
            from .enrollment_operation import ACTIVE
            async with ctx['lock']:
                ensure_storage()
                if any(o.get('state') in ACTIVE for o in repo.data['operations']):
                    raise HomeAssistantError('Aguarde a operação em andamento')
                count = repo.clear_display_history(kind, int(time.time()))
                if count:
                    await persist()
        return {'cleared': count, 'transmitted': False}

    async def access_history_snapshot(call: ServiceCall):
        history = ctx.get('access_history')
        if history is None:
            raise HomeAssistantError('Histórico dedicado indisponível.')
        return await history.snapshot(call.data.get('before_id'))


    async def access_assignment(call: ServiceCall):
        async with ctx["lock"]:
            ensure_storage()
            if any(o.get("state") in ACTIVE for o in repo.data["operations"]):
                raise HomeAssistantError("Aguarde a operação em andamento")
            return await ctx["access_history"].change_assignment(**call.data)

    async def dashboard_access(call: ServiceCall):
        caller_role = await role(hass, ctx, call.context)
        result = {"role": caller_role}
        if caller_role in ("admin", "operator"):
            from .presentation import dashboard_capabilities
            from .model_catalog import LEGACY_HA_MODEL_ID
            result["capabilities"] = dashboard_capabilities(LEGACY_HA_MODEL_ID)
        return result

    async def temporary_access_snapshot(call: ServiceCall):
        from .registry_projection import snapshot
        async with ctx["lock"]:
            await require(hass, ctx, call.context)
            return temporary_view(snapshot(hass, ctx))

    async def registry_projection_snapshot(call: ServiceCall):
        from .registry_projection import snapshot
        async with ctx['lock']:
            result = snapshot(hass, ctx)
            history = ctx.get("access_history")
            return await history.merge_people(result) if call.data.get("include_local") is True and history else result

    async def coordinator_presentation_snapshot(call: ServiceCall):
        from .coordinator_presentation import snapshot
        return snapshot(hass, ctx)


    async def enrollment_presentation_snapshot(call: ServiceCall):
        from .enrollment_presentation import snapshot
        return snapshot(hass, ctx)


    async def access_alert_presentation_snapshot(call: ServiceCall):
        from .access_alert_presentation import snapshot
        return snapshot(hass, ctx)


    async def audit_presentation_snapshot(call: ServiceCall):
        from .audit_presentation import snapshot
        return snapshot(hass, ctx)


    async def result_presentation_snapshot(call: ServiceCall):
        from .result_presentation import snapshot
        return snapshot(hass, ctx)




    async def enrollment_mode_form_read(call: ServiceCall):
        return mode_snapshot(hass, ctx)

    async def enrollment_mode_form_choose(call: ServiceCall):
        return await mode_choose(hass, ctx, call.context, call.data['expected'], call.data['option'])

    async def enrollment_feedback_snapshot(call: ServiceCall):
        from .feedback_form import feedback_snapshot
        return feedback_snapshot(hass, ctx)

    async def selection_form_snapshot(call: ServiceCall):
        return await selection_form.snapshot(call.context)

    async def selection_form_choose(call: ServiceCall):
        return await selection_form.choose(call.data['kind'], call.context, call.data['binding'], call.data['option'], call.data.get('expected_profile_id'))

    from .account_link import AccountLinkForm
    account_link = AccountLinkForm(hass, ctx, persist)

    async def account_link_accounts(call: ServiceCall):
        return await account_link.accounts(call.context)

    async def account_link_read(call: ServiceCall):
        return await account_link.read(call.context, **call.data)

    async def account_link_save(call: ServiceCall):
        return await account_link.save(call.context, **call.data)

    from .rename_form import RenameForm
    rename_form = RenameForm(hass, ctx, persist)

    from .confirmation_form import ConfirmationForm, KINDS
    confirmation_form = ConfirmationForm(hass, ctx)
    ctx["confirmation_form"] = confirmation_form

    async def confirmation_form_read(call: ServiceCall):
        return await confirmation_form.read(call.data['kind'], call.context)

    async def confirmation_form_save(call: ServiceCall):
        return await confirmation_form.save(call.data['kind'], call.context, call.data['binding'], call.data['value'])

    async def rename_form_read(call: ServiceCall):
        return await rename_form.read(call.context)

    async def rename_form_save(call: ServiceCall):
        return await rename_form.save(call.context, call.data['binding'], call.data['name'])




    async def list_registry(call: ServiceCall):
        # Response contains only ID metadata and audit history; never PIN text or templates.
        async with ctx["lock"]:
            return {"registry": json.loads(json.dumps(repo.data)), "summary": repo.summary(),
                    "storage": ctx["persistence"].status() if ctx.get("persistence") else None}

    services = (
        ("lock_reset_mark", mark_reset, SCHEMA_RESET),
    )
    for name, handler, schema in services:
        register(name, handler, schema=schema)
    register("transmission_check_v5026", transmission_check_v5026,
                                 schema=SCHEMA_ROUTE_CHECK_V5026, supports_response=SupportsResponse.ONLY)
    register("operation_begin_v461", operation_begin_v461,
                                 schema=SCHEMA_BEGIN_V461, supports_response=SupportsResponse.OPTIONAL)
    register("operation_publish_v461", operation_publish_v461,
                                 schema=SCHEMA_OP_V461)
    register("mark_enrollment_cancel", mark_enrollment_cancel,
             schema=vol.Schema({vol.Required("operation_id"): str}))
    register("temporary_create_v49", temporary_create_v49,
                                 schema=SCHEMA_TEMP_CREATE_V49, supports_response=SupportsResponse.OPTIONAL)
    register("temporary_one_time_v491", temporary_one_time_v491,
                                 schema=SCHEMA_TEMP_ONE_TIME_V491, supports_response=SupportsResponse.ONLY)
    register("temporary_delete_v49", temporary_delete_v49,
                                 schema=SCHEMA_TEMP_DELETE_V49, supports_response=SupportsResponse.OPTIONAL)
    register("temporary_edit_v509", temporary_edit_v509,
                                 schema=SCHEMA_TEMP_EDIT_V509, supports_response=SupportsResponse.OPTIONAL)
    register("temporary_retry_delete", temporary_retry_delete,
             schema=vol.Schema({vol.Required("operation_id"): vol.Match(r"^[a-f0-9]{32}$"),
                                vol.Required("confirmation"): vol.In(("REPETIR REVOGACAO",))}),
             supports_response=SupportsResponse.ONLY)
    register("temporary_review_absent", temporary_review_absent,
             schema=vol.Schema({vol.Required("operation_id"): vol.Match(r"^[a-f0-9]{32}$"),
                                vol.Required("confirmation"): vol.In(("AUSENCIA VERIFICADA",))}),
             supports_response=SupportsResponse.ONLY)
    register('temporary_review_consumed', temporary_review_consumed,
             schema=vol.Schema({vol.Required('record_id'): vol.Match(r'^[a-f0-9]{32}$'),
                                vol.Required('expected_updated_at'): str,
                                vol.Required('confirmation'): vol.In(('CONSUMO VERIFICADO',))}),
             supports_response=SupportsResponse.ONLY)
    register("temporary_label_set_v508", temporary_label_set_v508,
                                 schema=SCHEMA_TEMP_LABEL_V508,
                                 supports_response=SupportsResponse.OPTIONAL)
    register("credential_emergency_set_v5021",
                                 credential_emergency_set_v5021,
                                 schema=SCHEMA_EMERGENCY_V5021,
                                 supports_response=SupportsResponse.OPTIONAL)
    register('credential_label_set', credential_label_set,
             schema=vol.Schema({vol.Required('record_id'): vol.Match(r'^[a-f0-9]{32}$'),
                                vol.Required('expected_label'): str, vol.Required('label'): vol.All(str, vol.Length(min=1,max=80))}),
             supports_response=SupportsResponse.ONLY)
    register('dashboard_history_clear', dashboard_history_clear,
             schema=vol.Schema({vol.Required('kind'): vol.In(('access','temporary','retired_users'))}),
             supports_response=SupportsResponse.ONLY)
    register("access_history_snapshot", access_history_snapshot,
             schema=vol.Schema({vol.Optional('before_id'): vol.All(int, vol.Range(min=1, max=2**63-1))}),
             supports_response=SupportsResponse.ONLY)
    register("access_assignment_set", access_assignment,
             schema=vol.Schema({vol.Required("row_id"): vol.All(int,vol.Range(min=1,max=2**63-1)),
                vol.Required("token"): vol.Match(r"^[a-f0-9]{64}$"),
                vol.Required("profile_id"): vol.Any("",vol.Match(r"^[a-f0-9]{32}$")),
                vol.Required("label"): vol.All(str,vol.Length(max=80))}), supports_response=SupportsResponse.ONLY)
    register("access_assignment_edit", access_assignment,
             schema=vol.Schema({vol.Required("assignment_id"): vol.Match(r"^[a-f0-9]{32}$"),
                vol.Required("action"): vol.In(["rename","rename_person","emergency"]),
                vol.Optional("expected_label"): str, vol.Optional("label"): vol.All(str,vol.Length(max=80)),
                vol.Optional("expected_enabled"): bool, vol.Optional("enabled"): bool}), supports_response=SupportsResponse.ONLY)
    register("access_assignment_remove", access_assignment,
             schema=vol.Schema({vol.Required("assignment_id"): vol.Match(r"^[a-f0-9]{32}$")}), supports_response=SupportsResponse.ONLY)
    register("dashboard_access", dashboard_access, schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("temporary_access_snapshot", temporary_access_snapshot, schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("registry_projection_snapshot", registry_projection_snapshot,
             schema=vol.Schema({vol.Optional("include_local"): bool}), supports_response=SupportsResponse.ONLY)
    register("coordinator_presentation_snapshot", coordinator_presentation_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("enrollment_presentation_snapshot", enrollment_presentation_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("access_alert_presentation_snapshot", access_alert_presentation_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("audit_presentation_snapshot", audit_presentation_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("result_presentation_snapshot", result_presentation_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("enrollment_mode_form_read", enrollment_mode_form_read,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("enrollment_mode_form_choose", enrollment_mode_form_choose,
             schema=vol.Schema({vol.Required("expected"): vol.In(("Digital", "PIN")),
                                vol.Required("option"): vol.In(("Digital", "PIN"))}), supports_response=SupportsResponse.ONLY)
    register("enrollment_feedback_snapshot", enrollment_feedback_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("selection_form_snapshot", selection_form_snapshot,
             schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("selection_form_read", selection_form_read,
             schema=vol.Schema({vol.Required('kind'): vol.In(SELECTION_KINDS)}), supports_response=SupportsResponse.ONLY)
    register("selection_form_choose", selection_form_choose,
             schema=vol.Schema({vol.Required('kind'): vol.In(SELECTION_KINDS), vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$'),
                                vol.Required('option'): vol.All(str, vol.Length(min=1, max=160)), vol.Optional('expected_profile_id'): vol.Match(r'^[a-f0-9]{32}$')}), supports_response=SupportsResponse.ONLY)
    register("confirmation_form_read", confirmation_form_read,
             schema=vol.Schema({vol.Required('kind'): vol.In(KINDS)}), supports_response=SupportsResponse.ONLY)
    register("confirmation_form_save", confirmation_form_save,
             schema=vol.Schema({vol.Required('kind'): vol.In(KINDS), vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$'),
                                vol.Required('value'): vol.All(str, vol.Length(max=100))}), supports_response=SupportsResponse.ONLY)
    account_target = {vol.Required('profile_id'): vol.Match(r'^[a-f0-9]{32}$'),
                      vol.Required('generation'): vol.All(int, vol.Range(min=0))}
    register('account_link_accounts', account_link_accounts, schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register('account_link_read', account_link_read, schema=vol.Schema(account_target), supports_response=SupportsResponse.ONLY)
    register('account_link_save', account_link_save,
             schema=vol.Schema({**account_target, vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$'),
                                vol.Required('account_id'): vol.Match(r'^(?:[a-f0-9]{32})?$')}), supports_response=SupportsResponse.ONLY)
    register("rename_form_read", rename_form_read, schema=vol.Schema({}), supports_response=SupportsResponse.ONLY)
    register("rename_form_save", rename_form_save,
             schema=vol.Schema({vol.Required('binding'): vol.Match(r'^[a-f0-9]{64}$'),
                                vol.Required('name'): vol.All(str, vol.Length(min=1, max=80))}),
             supports_response=SupportsResponse.ONLY)
    register("list_registry", list_registry,
                                 supports_response=SupportsResponse.ONLY)
