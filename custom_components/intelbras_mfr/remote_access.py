"""Short-lived local ownership of confirmed remote access requests."""
from datetime import datetime, timezone
import re
from uuid import uuid4

from .access_classifier import parse_time

WINDOW = 60
MAX_PENDING = 128


def valid_token(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{32}', value) is not None


def _pending(ctx, now):
    entries = ctx.setdefault('remote_access_intents', {})
    for token, row in list(entries.items()):
        if not 0 <= (now - row['sent_at']).total_seconds() <= WINDOW:
            del entries[token]
    return entries


def remember(ctx, ticket, account_id, sent_at, *, operation_id=None):
    """No account identity is sent to the broker or written to a pending store."""
    if not valid_token(account_id):
        return None
    entries = _pending(ctx, sent_at)
    if len(entries) >= MAX_PENDING:
        return None
    token = uuid4().hex if operation_id is None else operation_id
    if not valid_token(token) or token in entries:
        return None
    entries[token] = dict(ticket=dict(ticket), account_id=account_id, sent_at=sent_at, claim=None)
    return token


def actor_for(ctx, event, *, now=None):
    """Accept only the bridge's correlated remote event, never a nearby event."""
    if event.get('event') != 'access' or event.get('method') != 'remote':
        return None
    token = event.get('remote_operation_id')
    if not valid_token(token):
        return None
    now = now or datetime.now(timezone.utc)
    row = _pending(ctx, now).get(token)
    observed = parse_time(event.get('observed_at'))
    if row is None or observed is None or event.get('ieee_addr') != row['ticket']['ieee']:
        return None
    if not 0 <= (observed - row['sent_at']).total_seconds() <= WINDOW or (observed - now).total_seconds() > 2:
        return None
    try:
        ctx['router'].verify_ticket(row['ticket'])
    except ValueError:
        return None
    # A retry of the same event can recover a failed journal write. The
    # same token must never attribute a second physical access.
    claim = (event['ieee_addr'], event['observed_at'])
    if row['claim'] is not None and row['claim'] != claim:
        return None
    row['claim'] = claim
    return row['account_id']
