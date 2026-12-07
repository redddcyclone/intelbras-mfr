"""Conservative Registry persistence: preserve the HA envelope, never auto-restore."""
from __future__ import annotations

from copy import deepcopy
import json
import asyncio
import os
from pathlib import Path
import tempfile

from .const import STORAGE_KEY, STORAGE_VERSION
from .registry import Registry
from .group_registry_state import GroupRegistryState
from .model_catalog import LEGACY_HA_MODEL_ID


class RegistryStorageError(RuntimeError):
    """A missing, malformed or unverified Registry must not be overwritten."""


def _int(value, low=0, high=None):
    return type(value) is int and value >= low and (high is None or value <= high)


def _text(value):
    return isinstance(value, str)


def _fields(row, checks):
    return isinstance(row, dict) and all(k in row and test(row[k]) for k, test in checks.items())


def validate_data(data):
    """Validate required containers/identity fields, retaining old optional fields.

    Deliberately not a full business-rule validator: historic duplicate physical
    IDs and retired records are legitimate. Never repair or drop records here.
    """
    if isinstance(data, dict) and type(data.get('schema')) is int and data['schema'] == 2:
        try:
            GroupRegistryState(data.get('ieee_addr'), data)
        except (ValueError, TypeError, KeyError) as ex:
            raise RegistryStorageError('Invalid model-bound registry') from ex
        return data
    if (not isinstance(data, dict) or type(data.get('schema')) is not int
            or data['schema'] != 1 or not _int(data.get('generation'))
            or not isinstance(data.get('users'), dict)):
        raise RegistryStorageError('Estrutura principal do Registry invalida')
    from .registry_binding import KEY as BINDING_KEY
    if BINDING_KEY in data:
        from .router import normalize_ieee
        try:
            if normalize_ieee(data[BINDING_KEY]) != data[BINDING_KEY]:
                raise ValueError('IEEE não canônico')
        except ValueError as ex:
            raise RegistryStorageError('IEEE persistido inválido') from ex
    for key in ('credentials', 'operations', 'history'):
        if not isinstance(data.get(key), list):
            raise RegistryStorageError(f'Colecao obrigatoria invalida: {key}')
    for key in ('temporary_pins', 'user_snapshots'):
        if key in data and not isinstance(data[key], list):
            raise RegistryStorageError(f'Colecao invalida: {key}')
    if 'temporary_next_reference' in data and not _int(data['temporary_next_reference'], 1, 65536):
        raise RegistryStorageError('Contador de referencias temporarias invalido')
    gen = lambda v: _int(v, 0, data['generation'])
    ident = lambda v: _int(v, 1, 65535)
    state = lambda v: v in ('planned', 'confirmed', 'needs_restore', 'retired')
    for key, row in data['users'].items():
        if (not _fields(row, {'user_id': ident, 'name': _text, 'state': state, 'generation': gen})
                or key != str(row['user_id'])):
            raise RegistryStorageError('Registro de usuario invalido')
    from .user_id_lifecycle import valid_profile_id
    identities = [r["profile_id"] for r in data["users"].values() if "profile_id" in r]
    if any(not valid_profile_id(v) for v in identities) or len(identities) != len(set(identities)):
        raise RegistryStorageError("Identidade local de pessoa inválida")
    from .access_classifier import parse_time
    for row in data['users'].values():
        if 'ha_account_link' in row:
            link = row['ha_account_link']
            if (not isinstance(link, dict) or not valid_profile_id(link.get('account_id'))
                    or not valid_profile_id(row.get('profile_id')) or link.get('profile_id') != row['profile_id']
                    or type(link.get('generation')) is not int or link['generation'] != row['generation']
                    or parse_time(link.get('since')) is None or row['state'] not in ('planned', 'confirmed')):
                raise RegistryStorageError('Vínculo de conta inválido')
    released = data.get("released_user_ids", {})
    if not isinstance(released, dict) or any(not isinstance(k, str) or not k.isascii() or not k.isdecimal() or len(k) > 5 or not ident(int(k)) or k != str(int(k)) or k in data["users"] or not _int(v, 1) for k,v in released.items()):
        raise RegistryStorageError("Reserva temporária de ID inválida")
    record_ids = set()
    for collection in ('credentials', 'temporary_pins'):
        for row in data.get(collection, []):
            if not _fields(row, {'record_id': lambda v: _text(v) and bool(v),
                                  'credential_id': ident, 'generation': gen, 'state': state}):
                raise RegistryStorageError(f'Registro invalido em {collection}')
            if row['record_id'] in record_ids:
                raise RegistryStorageError('Identidade local de credencial duplicada')
            record_ids.add(row['record_id'])
            if collection == 'credentials':
                if (not _fields(row, {'user_id': ident, 'kind': lambda v: v in ('bio', 'pin'), 'label': _text})
                        or str(row['user_id']) not in data['users']):
                    raise RegistryStorageError('Credencial sem usuario ou modalidade valida')
            elif not _fields(row, {'reference_id': ident, 'mode': lambda v: v in ('one_time', 'scheduled')}):
                raise RegistryStorageError('Referencia ou modalidade temporaria invalida')
    op_ids = set()
    reserved_refs = [row['reference_id'] for row in data.get('temporary_pins', [])]
    for row in data['operations']:
        if not _fields(row, {'id': lambda v: _text(v) and bool(v), 'action': _text,
                              'user_id': lambda v: _int(v, 0, 65535), 'generation': gen,
                              'state': lambda v: v in ('queued', 'published', 'transport_accepted',
                                  'dispatch_uncertain', 'confirmed', 'failed', 'cancelled', 'inconclusive', 'reviewed_absent'),
                              'at': _text, 'updated_at': _text}):
            raise RegistryStorageError('Operacao invalida')
        if row['state'] in ('inconclusive', 'reviewed_absent'):
            from .temporary_recovery import ACTIONS
            if row['action'] not in ACTIONS:
                raise RegistryStorageError('Resultado de revisão inválido')
            if row['state'] == 'reviewed_absent' and (not _text(row.get('reviewed_by')) or not row['reviewed_by']):
                raise RegistryStorageError('Revisão sem administrador identificado')
        if row['id'] in op_ids:
            raise RegistryStorageError('Identidade de operacao duplicada')
        op_ids.add(row['id'])
        if 'enrollment_transaction' in row:
            from .enrollment_operation import valid_binding
            if not valid_binding(row):
                raise RegistryStorageError('Identidade transacional de cadastro inválida')
        if any(k in row for k in ('enrollment_pending', 'enrollment_review_required', 'enrollment_cancel_attempted')):
            from .enrollment_pending import valid_marker
            if not valid_marker(row):
                raise RegistryStorageError('Pendência de cadastro inválida')
        if 'enrollment_outcome' in row:
            from .enrollment_outcome import valid_outcome
            if not valid_outcome(row):
                raise RegistryStorageError('Desfecho de cadastro inválido')
        if row['action'].startswith('temporary_'):
            profile = row.get('profile')
            if not isinstance(profile, dict) or not ident(profile.get('reference_id')):
                raise RegistryStorageError('Operacao temporaria sem referencia valida')
            reserved_refs.append(profile['reference_id'])
    if 'enrollment_interlocks_version' in data and (type(data['enrollment_interlocks_version']) is not int or data['enrollment_interlocks_version'] != 1):
        raise RegistryStorageError('Versão dos bloqueios de cadastro inválida')
    if 'enrollment_operation_references' in data:
        from .enrollment_references import valid_references
        if not valid_references(data):
            raise RegistryStorageError('Referências de cadastro inválidas')
    if reserved_refs and data.get('temporary_next_reference', 0) <= max(reserved_refs):
        raise RegistryStorageError('Contador temporario pode reutilizar referencia anterior')
    for key in ('history', 'user_snapshots'):
        if any(not isinstance(row, dict) for row in data.get(key, [])):
            raise RegistryStorageError(f'Entrada invalida em {key}')
    return data


def _read(path):
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    try:
        envelope = json.loads(raw)
        if (not isinstance(envelope, dict) or envelope.get('key') != STORAGE_KEY
                or type(envelope.get('version')) is not int or envelope['version'] != STORAGE_VERSION
                or type(envelope.get('minor_version', 1)) is not int or envelope.get('minor_version', 1) != 1):
            raise RegistryStorageError('Envelope de armazenamento incompativel')
        validate_data(envelope.get('data'))
    except (ValueError, TypeError, UnicodeError) as ex:
        raise RegistryStorageError('JSON do Registry invalido') from ex
    return raw, envelope['data']


def _atomic_backup(path, raw):
    # Same-directory atomic replacement, private permissions. Never truncate
    # the previous backup if the new one cannot be written.
    fd, temp = tempfile.mkstemp(prefix=path.name + '.tmp.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        # Persist the rename on HA's Linux filesystem.
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _prepare(path, backup):
    disk = _read(path)
    if disk is None:
        if backup.exists() or any(path.parent.glob(path.name + '.corrupt.*')):
            raise RegistryStorageError('Registry principal ausente, mas existe evidencia de armazenamento anterior; restauracao manual obrigatoria')
        return None
    return disk[1]


def _checkpoint(path, backup, expected):
    disk = _read(path)
    if disk is None or disk[1] != expected:
        raise RegistryStorageError('Registry em disco ausente ou alterado; nao sobrescrever')
    _atomic_backup(backup, disk[0])


def _verify(path, expected):
    disk = _read(path)
    if disk is None or disk[1] != expected:
        raise RegistryStorageError('Gravacao do Registry nao confirmada em disco')


class RegistryPersistence:
    """Serialize via HA Store (atomic writes), verify against disk and checkpoint."""
    def __init__(self, hass, store, *, model_id=LEGACY_HA_MODEL_ID, ieee_addr=None):
        if model_id not in (LEGACY_HA_MODEL_ID, 'LC0001'):
            raise RegistryStorageError('Unsupported registry model')
        if model_id == 'LC0001':
            # Validate binding without opening or creating a file.
            GroupRegistryState(ieee_addr)
        self.model_id = model_id
        self.ieee_addr = ieee_addr
        self._lock = asyncio.Lock()
        self.hass = hass
        self.store = store
        self.path = Path(hass.config.path('.storage', STORAGE_KEY))
        self.backup = self.path.with_name(self.path.name + '.backup')
        self.committed = None
        self.fault = False
        self.group_commit_listeners = set()

    async def _io(self, fn, *args):
        return await self.hass.async_add_executor_job(fn, *args)

    def _check_binding(self, data):
        if data is None:
            return
        if self.model_id == LEGACY_HA_MODEL_ID:
            if data.get('schema') != 1:
                raise RegistryStorageError('Stored registry belongs to another model')
        elif (data.get('schema') != 2 or data.get('model_id') != self.model_id
              or data.get('ieee_addr') != self.ieee_addr):
            raise RegistryStorageError('Stored registry belongs to another model or IEEE')

    async def load(self):
        # Inspect before Store.async_load: HA may otherwise move corrupt JSON
        # aside and return None (indistinguishable from first installation).
        on_disk = await self._io(_prepare, self.path, self.backup)
        self._check_binding(on_disk)
        stored = await self.store.async_load()
        if stored != on_disk:
            raise RegistryStorageError('Leitura do HA diverge do arquivo Registry')
        if stored is None:
            # Genuine first install: create a durable empty database and marker.
            stored = (Registry().data if self.model_id == LEGACY_HA_MODEL_ID
                      else GroupRegistryState(self.ieee_addr).data)
            await self.store.async_save(deepcopy(stored))
            await self._io(_verify, self.path, stored)
        # Backup the exact validated envelope, even if no local edit occurs.
        await self._io(_checkpoint, self.path, self.backup, stored)
        self.committed = deepcopy(stored)
        if self.model_id == 'LC0001':
            return GroupRegistryState(self.ieee_addr, stored)
        repo = Registry(deepcopy(stored))
        from .user_id_lifecycle import initialize_identities
        identities_changed = initialize_identities(repo.data)
        labels_changed = repo.simplify_default_credential_labels()
        if identities_changed or labels_changed:
            await self.save(repo.data)
        return repo

    async def mutate_group(self, method, *args, **kwargs):
        """Commit a group operation before returning any result to a caller.

        No radio I/O here. Work on a copy of the last verified snapshot under
        one lock, and never publish or return uncommitted state.
        """
        allowed = {"create_group", "create_linked_group", "rename_group", "rename_credential", "set_credential_emergency", "set_account_link", "reserve_enroll", "reserve_delete",
                   "mark_uncertain", "confirm", "review_no_effect",
                   "reserve_temporal_create", "reserve_temporal_edit", "reserve_temporal_delete",
                   "review_temporal_inactive", "review_pending_temporal_inactive",
                   "reserve_group_delete", "review_factory_reset", "confirm_reset_reconciliation",
                   "confirm_mailbox_reconciliation", "reserve_enrollment_cancel", "prepare_factory_reset",
                   "prepare_inactive_review", "complete_inactive_review", "reserve_authorization_renewal"}
        async with self._lock:
            if self.model_id != 'LC0001' or self.committed is None or self.fault or method not in allowed:
                raise RegistryStorageError('Group registry unavailable')
            if self.committed.get("reset_preparation") is not None and method != "review_factory_reset":
                raise ValueError("Physical factory reset preparation active")
            if self.committed.get("inactive_review") is not None and method not in (
                    "complete_inactive_review", "prepare_factory_reset", "review_factory_reset"):
                raise ValueError("Inactivity cleanup requires reconciliation")
            candidate = GroupRegistryState(self.ieee_addr, self.committed)
            result = getattr(candidate, method)(*args, **kwargs)
            await self._save(candidate.data)
            # Synchronous observation of the durable commit on the HA loop.
            # Observers cannot affect the committed mutation or publish radio I/O.
            for listener in tuple(self.group_commit_listeners):
                try:
                    listener()
                except Exception:
                    self.group_commit_listeners.discard(listener)
            return result

    async def save(self, data):
        # Existing CBC callers use their existing external serialization.
        # Group callers must use mutate_group; never accept arbitrary snapshots.
        if self.model_id != LEGACY_HA_MODEL_ID:
            raise RegistryStorageError('Use transactional group mutation')
        async with self._lock:
            await self._save(data)

    async def _save(self, data):
        if self.fault:
            raise RegistryStorageError('Registry bloqueado apos falha de armazenamento; revisar e reiniciar')
        try:
            snapshot = deepcopy(data)
            validate_data(snapshot)
            self._check_binding(snapshot)
            # Keep the last verified version until the next successful save or
            # startup. Never rotate over it using an invalid main file.
            await self._io(_checkpoint, self.path, self.backup, self.committed)
            await self.store.async_save(snapshot)
            await self._io(_verify, self.path, snapshot)
            self.committed = snapshot
        except BaseException:
            self.fault = True
            raise

    def status(self):
        return {'status': 'fault' if self.fault else 'verified',
                'backup': 'previous_verified', 'automatic_restore': False}
