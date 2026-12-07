"""Documented MFR 3000 V smart-mode limits; local inventory, not a physical read."""
from datetime import datetime, timezone

from .model_catalog import LEGACY_HA_MODEL_ID, model_capabilities

# Current registry is still the 3000 V schema. Do not apply these limits to LC0001.
LIMITS = dict(model_capabilities(LEGACY_HA_MODEL_ID)['credential_limits'])
MESSAGES = {
    'bio': 'Limite de 100 digitais atingido. Exclua uma digital para cadastrar outra.',
    'pin': 'Limite de 100 PINs pessoais atingido. Exclua um PIN para cadastrar outro.',
    'temporary': 'Limite de 10 senhas temporárias atingido. Revogue uma senha ou aguarde sua validade terminar.',
}


def temporary_in_use(row, generation, at):
    # Expiry/consumption are local estimates of usability, not proof of physical
    # erasure or permission to reuse a reference. Include future schedules and
    # routines outside today's hours. Missing/invalid validity counts as occupied.
    return (row.get('generation') == generation and row.get('state') == 'confirmed'
            and not row.get('consumed_at') and
            (type(row.get('end_epoch')) is not int or row['end_epoch'] >= at))


def counts(data, at=None):
    at = int(datetime.now(timezone.utc).timestamp()) if at is None else at
    generation = data['generation']
    result = {key: 0 for key in LIMITS}
    for row in data['credentials']:
        kind = row.get('kind')
        if kind in ('bio', 'pin') and row.get('state') == 'confirmed' and row.get('generation') == generation:
            result[kind] += 1
    from .temporary_recovery import unresolved, uncertain_records
    uncertain = uncertain_records(data)
    result['temporary'] = sum(temporary_in_use(row, generation, at) or
                              (row['generation'] == generation and row['record_id'] in uncertain)
                              for row in data.get('temporary_pins', []))
    result['temporary'] += sum(op['action'] == 'temporary_create' for op in unresolved(data))
    return result


def limit_message(data, kind, at=None):
    if kind not in LIMITS:
        raise ValueError('Tipo de acesso inválido.')
    if counts(data, at)[kind] < LIMITS[kind]:
        return None
    if kind == 'temporary':
        from .temporary_recovery import unresolved
        if unresolved(data):
            return ('Limite de 10 senhas temporárias atingido. Algumas vagas continuam reservadas '
                    'porque não foi possível confirmar as alterações. Confira as senhas e o histórico.')
    return MESSAGES[kind]


def require_capacity(data, kind, at=None):
    message = limit_message(data, kind, at)
    if message:
        raise ValueError(message)
