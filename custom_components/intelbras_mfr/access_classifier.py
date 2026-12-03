"""Receive-only access classification."""
from datetime import datetime, timezone

METHODS = {'remote': 'Abertura remota', 'inside': 'Porta aberta por dentro', 'pin': 'PIN',
           'fingerprint': 'Digital', 'bio': 'Digital', 'biometric': 'Digital',
           'personal_pin': 'PIN', 'administrator_pin': 'Senha de administrador'}
KINDS = {'pin': 'pin', 'personal_pin': 'pin', 'fingerprint': 'bio', 'bio': 'bio', 'biometric': 'bio'}


def history_description(method, description):
    """Normalize legacy inside-opening labels for presentation without rewriting the journal."""
    if method == 'inside' and description in ('Botão interno', 'Fechadura aberta por dentro'):
        return METHODS['inside']
    return description


def positive(value):
    return value if type(value) is int and 1 <= value <= 65535 else 0


def parse_time(value):
    if not isinstance(value, str) or not 10 <= len(value) <= 50:
        return None
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return dt if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def classify(payload, ieee, inventory, temporary=None, *, now=None, zone=timezone.utc, max_age=3600):
    """No IO; inventory is the full verified Registry, never the sensor projection."""
    now = now or datetime.now(timezone.utc)
    p = payload if isinstance(payload, dict) else {}
    method = str(p.get('method', '')).lower()
    address = str(p.get('ieee_addr', '')).lower()
    observed = p.get('observed_at', '')
    dt = parse_time(observed)
    cid = positive(p.get('credential_id'))
    kind = KINDS.get(method, '')
    if not isinstance(payload, dict): validation = 'json_invalido'
    elif not ieee or address != ieee: validation = 'ieee_incorreto'
    elif p.get('event') != 'access': validation = 'nao_acesso'
    elif dt is None: validation = 'horario_invalido'
    elif not -300 <= (now - dt).total_seconds() <= max_age: validation = 'horario_fora_da_janela'
    else: validation = 'ok'
    matches = []
    if validation == 'ok' and kind and cid and inventory is not None:
        gen = inventory['generation']
        for c in inventory['credentials']:
            u = inventory['users'].get(str(c['user_id']))
            if (u and u['state'] == c['state'] == 'confirmed' and u['generation'] == c['generation'] == gen
                    and c['kind'] == kind and c['credential_id'] == cid
                    and (parse_time(c.get('created_at')) is None or dt >= parse_time(c.get('created_at')))):
                matches.append((u, c))
    uid, person, label, emergency = 0, 'Não identificado', '', False
    status = 'not_applicable'
    if kind:
        status = 'ambiguous' if len(matches) > 1 else 'unmatched'
        if len(matches) == 1:
            u, c = matches[0]
            uid, person = u['user_id'], u['name'].strip()
            label = str(c.get('label') or '').strip()[:64]
            status = 'identified'
            start = parse_time(c.get('emergency_since'))
            emergency = c.get('emergency') is True and start is not None and dt >= start
    temp = temporary if method == 'temporary_pin' and isinstance(temporary, dict) and validation == 'ok' else {}
    if method == 'temporary_pin':
        status = temp.get('status', 'unmatched')
        if status == 'identified':
            mode = 'Uso único' if temp.get('mode') == 'one_time' else 'Programada'
            desc = f'Senha temporária · {mode} · ' + (str(temp.get('label') or '').strip() or f"Ref #{positive(temp.get('reference_id'))}")
            ident = 'Senha temporária identificada de forma única pelo Registry no horário do evento.'
        elif status == 'ambiguous':
            desc = 'Senha temporária · Não identificada (IDs coincidentes)'
            ident = 'Senha temporária ambígua: mais de um cadastro compatível. Nenhum rótulo atribuído.'
        else:
            desc = 'Senha temporária · Não identificada'
            ident = 'Senha temporária sem correspondência única no Registry.'
    else:
        desc = METHODS.get(method, 'Método não identificado') + (f' #{cid}' if kind and cid else '')
        if status == 'ambiguous':
            desc += ' · Identidade ambígua (ID compartilhado)'
            ident = f'Credencial pessoal ambígua: ID presente em {len(matches)} cadastros. Nenhuma pessoa atribuída.'
        elif status == 'unmatched':
            desc += ' · Identidade não verificada'
            ident = 'Credencial pessoal sem correspondência confirmada na geração atual.'
        elif status == 'identified':
            if label: desc += ' · ' + label
            ident = 'Credencial pessoal identificada no Registry da geração atual (correspondência única).'
        else:
            ident = 'Método de acesso sem identificação individual de credencial.'
    stamp = (dt or now).astimezone(zone).strftime('%d/%m/%Y %H:%M:%S')
    suffix = (' | ' + person[:80] if uid else '') + (' | EMERGÊNCIA' if emergency else '')
    decision = dict(validation=validation, synthetic=p.get('source') == 'mfr_ha_v29_fixture',
                    key=f'{address}|{observed}|{method}|{cid}',
                    last_received=now.astimezone(zone).strftime('%d/%m/%Y %H:%M:%S'),
                    last_access=(stamp + ' | ' + desc + suffix)[:255], last_identification=ident[:255])
    event = dict(ieee_addr=address, observed_at=observed, received_at=now.astimezone(zone).isoformat(),
                 method=method, credential_kind=kind, credential_id=cid if kind or method == 'temporary_pin' else 0,
                 temporary_match_status=temp.get('status', 'unmatched') if method == 'temporary_pin' else '',
                 temporary_reference_id=positive(temp.get('reference_id')), temporary_record_id=temp.get('record_id', ''),
                 temporary_label=temp.get('label', ''), credential_label_snapshot=label,
                 credential_match_status=status, emergency_credential=emergency, credential_match_count=len(matches),
                 display_snapshot=desc, user_id=uid, person=person)
    return decision, event, stamp


