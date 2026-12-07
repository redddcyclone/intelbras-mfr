"""Integration-managed, read-only Lovelace dashboard. Never edit HA storage/YAML."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from tempfile import TemporaryDirectory

from .alert_presentation import RESOURCES
from .const import DOMAIN
from .device_identity import device_name
from .presentation import resolve_entities, render, TEMPLATES, adapt_dashboard
from .model_catalog import LEGACY_HA_MODEL_ID

_LOGGER = logging.getLogger(__name__)
SLUG = 'dashboard-intelbras-mfr'
FILENAME = 'dashboard.yaml'


def _english(language):
    return isinstance(language, str) and bool(language.strip()) and language.lower().replace("_", "-").split("-", 1)[0] != "pt"


_VIEW_TITLES_EN = {'Página principal': 'Home', 'Pessoas': 'People', 'Pessoa': 'Person', 'Detalhes da credencial': 'Credential details', 'Adicionar pessoa': 'Add person', 'Permissões de acesso': 'Access permissions', 'Histórico': 'History', 'Cadastro de acesso': 'Credential enrollment', 'Ajustes': 'Settings', 'Operações pendentes': 'Pending operations', 'Senhas temporárias': 'Temporary passwords'}
_HOME_SUMMARY_EN = {'Não foi possível carregar os acessos.': 'Could not load credentials.', 'Confira a conexão.': 'Check the connection.', 'Remoção de credencial em andamento.': 'Credential removal in progress.', 'Aguarde a resposta da fechadura.': 'Waiting for the lock to respond.', 'Não foi possível confirmar a exclusão.': 'Could not confirm removal.', 'Confira a fechadura e abra Pessoas.': 'Check the lock and open People.', 'Não foi possível carregar as pessoas.': 'Could not load people.', 'Exclusão concluída.': 'Removal complete.', 'Abra Pessoas para finalizar, se necessário.': 'Open People to finish, if necessary.', 'Excluindo pessoa…': 'Removing person…', 'Aguarde.': 'Please wait.'}

_SETTINGS_EN = {'name: Intensidade do sinal\n': 'name: Signal strength\n', 'name: Qualidade do sinal\n': 'name: Signal quality\n', '**Relógio da fechadura**': '**Lock clock**', "'Adiantado' if n > 0 else 'Atrasado' if n < 0 else 'Sem desvio'": "'Ahead' if n > 0 else 'Behind' if n < 0 else 'No offset'", 'Última leitura:': 'Last reading:', '%d/%m/%Y às %H:%M:%S': '%d/%m/%Y at %H:%M:%S', 'Desvio ainda não disponível.': 'Clock offset not yet available.'}


_ENROLLMENT_EN = {'Criando pessoa… Aguarde.': 'Creating person… Please wait.', 'Não foi possível acompanhar o cadastro. Confira a fechadura.': 'Could not monitor enrollment. Check the lock.', 'Controle de cadastro indisponível': 'Enrollment control unavailable', 'Confira a conexão e a fechadura antes de tentar novamente.': 'Check the connection and lock before retrying.', 'Cadastro concluído!': 'Enrollment complete!', "{{ 'Digital' if kind == 'bio' else 'PIN' }} adicionada a **{{ ns.nome | e }}** com sucesso.": "{{ 'Fingerprint' if kind == 'bio' else 'PIN' }} successfully added to **{{ ns.nome | e }}**.", 'A credencial já está disponível em Pessoas.': 'The credential is now available in People.', 'Confira o cadastro': 'Check enrollment', 'Confira se o acesso funciona antes de tentar cadastrá-lo novamente.': 'Check whether the credential works before enrolling it again.', 'Cadastro não concluído': 'Enrollment incomplete', 'Não foi possível concluir o cadastro. Confira a fechadura.': 'Could not complete enrollment. Check the lock.', 'Tempo de cadastro encerrado': 'Enrollment timed out', 'Confira se o acesso foi cadastrado antes de tentar novamente.': 'Check whether the credential was enrolled before retrying.', 'Verifique o cadastro': 'Verify enrollment', 'Confira se o acesso foi cadastrado antes de continuar.': 'Check whether the credential was enrolled before continuing.', 'Acompanhamento indisponível': 'Enrollment monitoring unavailable', 'Confira a fechadura.': 'Check the lock.', 'Selecione o tipo de acesso e inicie o cadastro.': 'Select the credential type and start enrollment.', 'Tipo de acesso indisponível': 'Credential type unavailable', 'Confira o acompanhamento antes de continuar.': 'Check enrollment monitoring before continuing.', 'Aguardando primeira leitura': 'Waiting for first scan', 'Cinco leituras recebidas': 'Five scans received', 'Digital: {{ n }} de 5 leituras': 'Fingerprint: {{ n }} of 5 scans', 'Coloque o dedo no leitor. Próxima leitura: **{{ n + 1 }} de 5**.': 'Place your finger on the reader. Next scan: **{{ n + 1 }} of 5**.', 'Finalizando cadastro…': 'Finishing enrollment…', 'Digite o PIN': 'Enter the PIN', 'Confirme o PIN': 'Confirm the PIN', 'Digite sua senha no teclado da fechadura e confirme.': 'Enter your PIN on the lock keypad and confirm.', 'Digite **novamente a mesma senha** para confirmar.': 'Enter **the same PIN again** to confirm.', 'Confira pessoalmente se o acesso foi cadastrado antes de iniciar outro.': 'Check in person whether the credential was enrolled before starting another.'}
_PENDING_EN = {'Remoção de acesso pendente.': 'Credential removal pending.', 'Confira a fechadura antes de repetir.': 'Check the lock before retrying.', 'Finalizar remoção confirmada': 'Finalize confirmed removal', 'Exclusão de pessoa pendente.': 'Person deletion pending.', 'Finalizar exclusão confirmada': 'Finalize confirmed deletion', 'Alteração de permissões pendente.': 'Permission change pending.', 'name: Revisar cadastro\n': 'name: Review enrollment\n'}

def _generate(mapping, title="Intelbras MFR", admins=None, language=None, model_id=LEGACY_HA_MODEL_ID):
    """Private runtime copy; no persistent config file or user file is written."""
    import json
    content = render(adapt_dashboard((TEMPLATES / FILENAME).read_text(encoding='utf-8'), model_id), mapping)
    content = content.replace("title: Intelbras MFR\n", "title: " + json.dumps(title, ensure_ascii=False) + "\n", 1)
    if admins is not None:
        # Visibility is presentation only; the page and all write handlers
        # independently enforce administrator permissions.
        visible = [{"user": uid} for uid in admins] if admins else False
        content = content.replace("  path: ajustes\n", "  path: ajustes\n  visible: " + json.dumps(visible) + "\n", 1)
    if _english(language):
        for original, translated in _VIEW_TITLES_EN.items():
            content = content.replace(f"\n- title: {original}\n", f"\n- title: {translated}\n", 1)
        # The home warnings contain static prose; leave Jinja and all routes intact.
        home, separator, rest = content.partition("\n- title: People\n")
        if separator:
            for original, translated in _HOME_SUMMARY_EN.items():
                home = home.replace(original, translated)
            content = home + separator + rest
        people, separator, rest = content.partition("\n- title: Person\n")
        if separator:
            for original, translated in {"Resolver operação pendente": "Resolve pending operation", "Revisar cadastro pendente": "Review pending enrollment", "Acompanhar cadastro em andamento": "View enrollment progress"}.items():
                people = people.replace("name: " + original + "\n", "name: " + translated + "\n")
            content = people + separator + rest
        before, settings_marker, settings_rest = content.partition("\n- title: Settings\n")
        if settings_marker:
            settings, pending_marker, pending = settings_rest.partition("\n- title: Pending operations\n")
            if pending_marker:
                for original, translated in _SETTINGS_EN.items():
                    settings = settings.replace(original, translated)
                content = before + settings_marker + settings + pending_marker + pending
        before, marker, rest = content.partition("\n- title: Credential enrollment\n")
        if marker:
            enrollment, end, tail = rest.partition("\n- title: Settings\n")
            if end:
                for original, translated in _ENROLLMENT_EN.items():
                    enrollment = enrollment.replace(original, translated)
                content = before + marker + enrollment + end + tail
        before, marker, rest = content.partition("\n- title: Pending operations\n")
        if marker:
            pending, end, tail = rest.partition("\n- title: Temporary passwords\n")
            if end:
                for original, translated in _PENDING_EN.items():
                    pending = pending.replace(original, translated)
                content = before + marker + pending + end + tail
    folder = TemporaryDirectory(prefix='intelbras-mfr-dashboard-')
    path = Path(folder.name) / FILENAME
    try:
        path.write_text(content, encoding='utf-8')
    except BaseException:
        folder.cleanup()
        raise
    return folder, str(path)


class DashboardPresentation:
    def __init__(self, hass, entry_id, model_id=LEGACY_HA_MODEL_ID):
        self.hass = hass
        self.model_id = model_id
        self.entry_id = entry_id
        self.lock = asyncio.Lock()
        self.closed = False
        self.owned = None
        self.panel = None
        self.folder = None
        self.mapping = None
        self.result = {'state': 'not_initialized', 'ready': False}

    def _resources_ready(self):
        return all(self.hass.data.get(key) and self.hass.data.get(key + '_extra_js')
                   for key, *_ in RESOURCES)

    def _apis(self):
        # Lovelace does not offer a public backend dashboard registration API.
        # Isolate its internal registry and fail without changing any user panel.
        from homeassistant.components import frontend
        from homeassistant.components.lovelace.const import LOVELACE_DATA
        from homeassistant.components.lovelace.dashboard import LovelaceYAML
        from homeassistant.helpers import entity_registry as er
        return frontend, self.hass.data[LOVELACE_DATA].dashboards, LovelaceYAML, er

    def _set(self, state, *, ready=False, matches=False, can_remove=False):
        self.result = {'state': state, 'ready': ready,
                       'legacy_matches_template': matches,
                       'can_remove_yaml_declaration': can_remove}

    async def _evaluate(self, register):
        if self.closed:
            self._set('closed')
            return
        if ('frontend' not in self.hass.config.components or
                'lovelace' not in self.hass.config.components or
                getattr(self.hass.config, 'recovery_mode', False) or
                getattr(self.hass.config, 'safe_mode', False)):
            self._set('frontend_unavailable')
            return
        if not self._resources_ready():
            self._set('resources_unavailable')
            return
        folder = None
        try:
            frontend, dashboards, cls, er = self._apis()
            panels = self.hass.data.get(frontend.DATA_PANELS, {})
            existing = dashboards.get(SLUG)
            panel = panels.get(SLUG)
            if self.owned is not None and existing is self.owned and panel is self.panel:
                mapping = resolve_entities(er.async_get(self.hass), self.entry_id)
                if mapping != self.mapping:
                    self._set('reload_required')
                    return
                await self.owned.async_load(False)
                self._set('native', ready=True)
                return
            if self.owned is not None:
                self._set('reload_required')
                return
            legacy = (isinstance(existing, cls) and panel is not None and
                      getattr(panel, 'component_name', None) == 'lovelace' and
                      isinstance(existing.config, dict) and
                      existing.config.get('filename') == FILENAME and
                      existing.config.get('mode') == 'yaml')
            if self.model_id != LEGACY_HA_MODEL_ID and legacy:
                # A CBC user-owned YAML dashboard is not a managed migration target.
                self._set('slug_conflict')
                return
            if (existing is not None or panel is not None) and not legacy:
                self._set('slug_conflict')
                return
            mapping = resolve_entities(er.async_get(self.hass), self.entry_id)
            admins = sorted(u.id for u in await self.hass.auth.async_get_users()
                            if u.is_admin and u.is_active and not u.system_generated)
            language = None if legacy else getattr(self.hass.config, "language", None)
            sidebar_title = "Lock" if _english(language) else "Fechadura"
            folder, path = await self.hass.async_add_executor_job(
                _generate, mapping, device_name(self.hass.data.get(DOMAIN, {}).get("router")), admins, language, self.model_id)
            meta = {'mode': 'yaml', 'filename': path, 'title': sidebar_title,
                    'icon': 'mdi:lock-smart', 'show_in_sidebar': True,
                    'require_admin': False}
            candidate = cls(self.hass, SLUG, meta)
            # Use HA's own loader to validate before registering the panel.
            rendered = await candidate.async_load(True)
            if not isinstance(rendered, dict) or not rendered.get('views'):
                raise ValueError('Modelo de dashboard inválido')
            if legacy:
                current = await existing.async_load(True)
                if (dashboards.get(SLUG) is not existing or
                        self.hass.data.get(frontend.DATA_PANELS, {}).get(SLUG) is not panel or
                        resolve_entities(er.async_get(self.hass), self.entry_id) != mapping):
                    self._set('reload_required')
                    return
                # Do not advise removing a customized dashboard or sidebar metadata.
                same = (current == rendered and all(
                    existing.config.get(key, default) == default for key, default in
                    [('title', 'Fechadura'), ('icon', 'mdi:lock-smart'),
                     ('show_in_sidebar', True), ('require_admin', False)]))
                self._set('legacy_yaml', matches=same, can_remove=same)
                return
            if not register:
                self._set('not_registered')
                return
            # No await between checking, claiming and registering the slug.
            if resolve_entities(er.async_get(self.hass), self.entry_id) != mapping:
                self._set('reload_required')
                return
            if SLUG in dashboards or frontend.async_panel_exists(self.hass, SLUG):
                self._set('slug_conflict')
                return
            dashboards[SLUG] = candidate
            try:
                frontend.async_register_built_in_panel(
                    self.hass, 'lovelace', frontend_url_path=SLUG,
                    sidebar_title=sidebar_title, sidebar_icon='mdi:lock-smart',
                    require_admin=False, show_in_sidebar=True,
                    config={'mode': 'yaml'}, update=False)
            except Exception:
                if dashboards.get(SLUG) is candidate:
                    dashboards.pop(SLUG)
                raise
            self.owned = candidate
            self.panel = self.hass.data[frontend.DATA_PANELS][SLUG]
            self.folder, folder = folder, None
            self.mapping = mapping
            self._set('native', ready=True)
        except Exception:
            _LOGGER.exception('MFR: falha na preparação do dashboard nativo')
            self._set('preparation_failed')
        finally:
            if folder is not None:
                await self.hass.async_add_executor_job(folder.cleanup)

    async def ensure(self):
        async with self.lock:
            if (not self.closed and not self._resources_ready() and
                    not getattr(self.hass.config, 'safe_mode', False) and
                    not getattr(self.hass.config, 'recovery_mode', False)):
                from .alert_presentation import async_setup_alert_presentation
                try:
                    await async_setup_alert_presentation(self.hass)
                except Exception:
                    _LOGGER.exception('MFR: falha ao preparar recursos do dashboard')
            await self._evaluate(True)
            return self.snapshot()

    async def status(self):
        async with self.lock:
            await self._evaluate(False)
            return self.snapshot()

    def snapshot(self):
        return {'source': 'integration_dashboard', 'url_path': '/' + SLUG,
                'resources_ready': bool(self._resources_ready()), **self.result,
                'diagnostic_only': True}

    async def close(self):
        async with self.lock:
            self.closed = True
            try:
                if self.owned is not None:
                    frontend, dashboards, _, _ = self._apis()
                    # A different owner may have replaced either registration.
                    if dashboards.get(SLUG) is self.owned:
                        dashboards.pop(SLUG)
                        if self.hass.data.get(frontend.DATA_PANELS, {}).get(SLUG) is self.panel:
                            frontend.async_remove_panel(self.hass, SLUG)
            except Exception:
                _LOGGER.exception('MFR: falha ao remover dashboard nativo')
            finally:
                if self.folder is not None:
                    await self.hass.async_add_executor_job(self.folder.cleanup)
                    self.folder = None
                self.owned = self.panel = self.mapping = None
                self._set('closed')
