"""Dedicated access journal, independent of HA Recorder.

Only accepted access events may append. Logbook preserves earlier history and remains a fallback if the journal fails."""
import hashlib
import logging
import os
import sqlite3
import json
import re
from uuid import uuid4
from datetime import datetime
from contextlib import closing
from datetime import timezone
from pathlib import Path

from .access_classifier import METHODS, history_description, parse_time
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
EVENT = 'intelbras_mfr_access_history_changed'
PAGE_SIZE = 50
RECEIPTS = "CREATE TABLE IF NOT EXISTS access_receipts (event_key TEXT PRIMARY KEY, stored_at INTEGER NOT NULL)"
SCHEMA = '''CREATE TABLE access_history (
 id INTEGER PRIMARY KEY, event_key TEXT NOT NULL UNIQUE,
 observed_at TEXT NOT NULL, received_at TEXT NOT NULL,
 method TEXT NOT NULL, description TEXT NOT NULL,
 person TEXT NOT NULL, identification TEXT NOT NULL,
 emergency INTEGER NOT NULL CHECK(emergency IN (0,1)),
 ha_account_name TEXT NOT NULL DEFAULT '',
 assignment_scope TEXT, assignment_kind TEXT, assignment_slot INTEGER)'''
ASSIGNMENTS = """CREATE TABLE IF NOT EXISTS access_assignments (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, kind TEXT NOT NULL,
 slot INTEGER NOT NULL, profile_id TEXT NOT NULL, label TEXT NOT NULL,
 assigned_at TEXT NOT NULL, local_profile_id TEXT NOT NULL DEFAULT '',
 credential_label TEXT NOT NULL DEFAULT '', emergency_since TEXT,
 UNIQUE(scope,kind,slot))"""
ASSIGNMENT_KINDS = {"fingerprint": "bio", "bio": "bio", "biometric": "bio",
                    "pin": "pin", "personal_pin": "pin", "rfid": "rfid"}
ASSIGNMENT_LABELS = {"bio": "Digital", "pin": "PIN", "rfid": "Tag RFID"}


def assignment_context(ctx):
    """Identity namespace and current inventory; never inferred from history."""
    router = ctx.get("router")
    persistence = ctx.get("persistence")
    entry = ctx.get("entry_id")
    if (router is None or persistence is None or persistence.fault
            or not isinstance(entry, str) or not entry or not router.ieee):
        return None
    model, ieee = router.model_id, router.ieee
    from .model_catalog import model_capabilities
    capabilities = model_capabilities(model)
    if not capabilities:
        return None
    allowed = set(capabilities["credential_kinds"]) & set(ASSIGNMENT_LABELS)
    if capabilities["credential_identity"] == "group_kind_slot":
        data = persistence.committed
        if (not isinstance(data, dict) or data.get("model_id") != model
                or data.get("ieee_addr") != ieee or data.get("reset_preparation")
                or data.get("inactive_review")):
            return None
        from .reset_bridge import require_reconciled
        try:
            require_reconciled(data, int(datetime.now(timezone.utc).timestamp()*1000))
        except ValueError:
            return None
        registry = data["registry"]
        groups = registry["groups"]
        people = {g["profile_id"]: g["label"] for g in groups
                  if g["state"] == "local" and g["generation"] == registry["generation"]}
        slot_key, max_slot = "slot", 998
    elif capabilities["credential_identity"] == "user_and_credential":
        from .enrollment_confirmation import committed_registry
        registry = committed_registry(ctx["registry"], persistence) if "registry" in ctx else None
        if registry is None:
            return None
        people = {g["profile_id"]:g["name"] for g in registry["users"].values()
                  if g.get("profile_id") and g["state"] == "confirmed"
                  and g["generation"] == registry["generation"]}
        slot_key, max_slot = "credential_id", 65535
    else:
        return None
    # Retired records also block an imported mapping within the generation:
    # a reused physical slot must not resurrect an older local attribution.
    generation = registry["generation"]
    occupied = {(c["kind"], c.get(slot_key)) for c in registry["credentials"]
                if c["generation"] == generation}
    scope = hashlib.sha256(json.dumps([entry,model,ieee,generation],
                         separators=(",", ":")).encode()).hexdigest()
    return scope, people, occupied, max_slot, allowed


def assignment_identity(event, context):
    if context is None or event.get("credential_match_status") != "unmatched":
        return None
    scope, _, occupied, maximum, allowed = context
    kind = ASSIGNMENT_KINDS.get(event.get("method"))
    slot = event.get("credential_id")
    if kind not in allowed or type(slot) is not int or not 1 <= slot <= maximum or (kind, slot) in occupied:
        return None
    return scope, kind, slot


def assignment_label(value):
    if (not isinstance(value, str) or not 1 <= len(value.strip()) <= 80
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or re.search(r"(?<!\d)\d{6,12}(?!\d)", value)):
        raise ValueError("Invalid display name")
    return value.strip()



def project(event, key, account_name=""):
    observed, received = (parse_time(event.get(k)) for k in ('observed_at', 'received_at'))
    if observed is None or received is None or not isinstance(key, str) or not key:
        raise ValueError('Invalid accepted access')
    method = event.get('method')
    if method not in (*METHODS, 'temporary_pin', 'rfid', 'dynamic_pin'):
        method = 'unknown'
    identity = event.get('credential_match_status')
    if identity not in ('identified', 'unmatched', 'ambiguous', 'not_applicable'):
        identity = 'unmatched'
    return (hashlib.sha256(key.encode()).hexdigest(),
            observed.astimezone(timezone.utc).isoformat(timespec='microseconds'),
            received.astimezone(timezone.utc).isoformat(timespec='microseconds'), method,
            str(event.get('display_snapshot', ''))[:512],
            str(event.get('person', ''))[:128] if event.get('user_id') and identity == 'identified' else '',
            identity, int(event.get('emergency_credential') is True),
            account_name.strip()[:128] if isinstance(account_name, str) and (
                method == 'remote' or (identity == 'identified' and event.get('user_id')
                and event.get('credential_kind') in ('bio', 'pin', 'rfid')
                and event.get('credential_match_count') == 1)) else '')


class AccessHistory:
    def __init__(self, hass, ctx, path):
        self.hass, self.ctx, self.path = hass, ctx, Path(path)
        self.ready = False
        self.fault = False

    def active(self):
        return self.hass.data.get(DOMAIN) is self.ctx

    def _open(self):
        # Never silently create a new file if the initialized journal disappears.
        con = sqlite3.connect(self.path.resolve().as_uri() + '?mode=rw', uri=True, timeout=3)
        try:
            if con.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise ValueError('Unknown history schema')
            con.execute('SELECT id,event_key,observed_at,received_at,method,description,person,identification,emergency FROM access_history LIMIT 0')
            return con
        except Exception:
            con.close()
            raise

    def _initialize(self):
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            with closing(self._open()) as con:
                if con.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                    raise ValueError('History integrity check failed')
                # Add identity columns without attributing existing rows retroactively.
                with con:
                    con.execute('BEGIN IMMEDIATE')
                    columns = {row[1] for row in con.execute('PRAGMA table_info(access_history)')}
                    if 'ha_account_name' not in columns:
                        con.execute("ALTER TABLE access_history ADD COLUMN ha_account_name TEXT NOT NULL DEFAULT ''")
                    con.execute('SELECT ha_account_name FROM access_history LIMIT 0')
                    for name, kind in (("assignment_scope", "TEXT"), ("assignment_kind", "TEXT"), ("assignment_slot", "INTEGER")):
                        if name not in columns:
                            con.execute(f"ALTER TABLE access_history ADD COLUMN {name} {kind}")
                    con.execute(ASSIGNMENTS)
                    columns = {row[1] for row in con.execute("PRAGMA table_info(access_assignments)")}
                    for name, definition in (("local_profile_id", "TEXT NOT NULL DEFAULT ''"),
                            ("credential_label", "TEXT NOT NULL DEFAULT ''"), ("emergency_since", "TEXT")):
                        if name not in columns:
                            con.execute(f"ALTER TABLE access_assignments ADD COLUMN {name} {definition}")
                    # Preserve previous local names as stable, non-physical profiles.
                    for scope, label in con.execute("SELECT DISTINCT scope,label FROM access_assignments WHERE profile_id='' AND local_profile_id=''").fetchall():
                        con.execute("UPDATE access_assignments SET local_profile_id=? WHERE scope=? AND label=? AND profile_id='' AND local_profile_id=''",
                                    (uuid4().hex,scope,label))
                    # A migrated mapping also consumes its historical source links.
                    con.execute("""UPDATE access_history SET assignment_scope=NULL,assignment_kind=NULL,assignment_slot=NULL
                        WHERE identification='unmatched' AND EXISTS (SELECT 1 FROM access_assignments a
                        WHERE a.scope=access_history.assignment_scope AND a.kind=access_history.assignment_kind
                        AND a.slot=access_history.assignment_slot)""")
                    con.execute(RECEIPTS)
            return
        os.close(fd)
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute(SCHEMA)
            con.execute(ASSIGNMENTS)
            con.execute(RECEIPTS)
            con.execute('PRAGMA user_version=1')

    async def load(self):
        try:
            await self.hass.async_add_executor_job(self._initialize)
            self.ready = True
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal unavailable; legacy audit preserved')

    def _insert(self, row, identity=None, people=None, attribution=None):
        with closing(self._open()) as con, con:
            con.execute('BEGIN IMMEDIATE')
            con.execute("DELETE FROM access_receipts WHERE stored_at < CAST(strftime('%s','now') AS INTEGER)-172800")
            if con.execute('SELECT 1 FROM access_receipts WHERE event_key=?', (row[0],)).fetchone():
                return False
            if identity:
                mapping = con.execute("SELECT profile_id,label,assigned_at,credential_label,emergency_since,id FROM access_assignments WHERE scope=? AND kind=? AND slot=?", identity).fetchone()
                if mapping and row[1] >= mapping[2]:
                    profile, label, _, credential_label, emergency_since, record_id = mapping
                    person = (people or {}).get(profile) if profile else label
                    if person:
                        description = f"{ASSIGNMENT_LABELS[identity[1]]} #{identity[2]}"
                        if credential_label:
                            description += " · " + credential_label
                        emergency = bool(emergency_since and row[1] >= emergency_since)
                        row = (*row[:4], description, person, "assigned", int(emergency), "")
                        if attribution is not None:
                            attribution.update(person=person, display_snapshot=description,
                                credential_match_status="assigned", emergency_credential=emergency,
                                credential_match_count=1, assignment_id=record_id)
            inserted = con.execute('INSERT INTO access_history (event_key,observed_at,received_at,method,description,person,identification,emergency,ha_account_name,assignment_scope,assignment_kind,assignment_slot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key) DO NOTHING', (*row, *(identity or (None,None,None)))).rowcount
            con.execute("INSERT INTO access_receipts VALUES (?,CAST(strftime('%s','now') AS INTEGER))", (row[0],))
            return inserted == 1

    def _contains(self, key):
        digest = hashlib.sha256(key.encode()).hexdigest()
        with closing(self._open()) as con:
            return con.execute('SELECT 1 FROM access_receipts WHERE event_key=? UNION SELECT 1 FROM access_history WHERE event_key=?', (digest,digest)).fetchone() is not None

    async def contains(self, key):
        if not self.active() or not self.ready or self.fault:
            return None
        try:
            return await self.hass.async_add_executor_job(self._contains, key)
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access receipt lookup failed')
            return None

    async def append(self, event, key, account_name="", *, assignment_snapshot=None):
        if not self.active() or not self.ready or self.fault:
            return False
        context = assignment_context(self.ctx) if assignment_snapshot is not None else None
        if context != assignment_snapshot:
            context = None
        try:
            attribution = {}
            inserted = await self.hass.async_add_executor_job(self._insert, project(event, key, account_name),
                assignment_identity(event, context), context[1] if context else None, attribution)
            if inserted and attribution and self.active() and assignment_context(self.ctx) == context:
                event.update(attribution)
            return True
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal write failed; legacy audit preserved')
            return False
        finally:
            if self.active():
                try:
                    self.hass.bus.async_fire(EVENT)
                except Exception:
                    _LOGGER.exception('MFR: journal refresh failed')

    async def append_once(self, event, key, account_name="", *, assignment_snapshot=None):
        """True: new row; False: duplicate; None: unavailable or failed.

        Receipt and row are committed by the same SQLite transaction. Legacy
        append() keeps its existing contract for the CBC recovery path.
        """
        if not self.active() or not self.ready or self.fault:
            return None
        context = assignment_context(self.ctx) if assignment_snapshot is not None else None
        if context != assignment_snapshot:
            context = None
        try:
            attribution = {}
            inserted = await self.hass.async_add_executor_job(self._insert, project(event, key, account_name),
                assignment_identity(event, context), context[1] if context else None, attribution)
            if inserted and attribution and self.active() and assignment_context(self.ctx) == context:
                event.update(attribution)
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal write failed')
            return None
        if inserted and self.active():
            try:
                self.hass.bus.async_fire(EVENT)
            except Exception:
                _LOGGER.exception('MFR: journal refresh failed')
        return inserted

    def _read(self, before_id, context=None):
        with closing(self._open()) as con:
            con.row_factory = sqlite3.Row
            # One read snapshot for cursor, page and total, including when a
            # recovery batch or clear is committed concurrently.
            con.execute('BEGIN')
            sql = 'SELECT id,observed_at,received_at,method,description,person,identification,emergency,ha_account_name,event_key,assignment_scope,assignment_kind,assignment_slot FROM access_history'
            params = ()
            if before_id is not None:
                cursor = con.execute('SELECT observed_at,id FROM access_history WHERE id=?', (before_id,)).fetchone()
                if cursor is None:
                    return dict(rows=[], total=con.execute('SELECT count(*) FROM access_history').fetchone()[0], next_before_id=None)
                sql += ' WHERE (observed_at,id) < (?,?)'
                params = tuple(cursor)
            rows = [dict(r) for r in con.execute(sql + ' ORDER BY observed_at DESC,id DESC LIMIT ?', (*params, PAGE_SIZE + 1))]
            count = con.execute('SELECT count(*) FROM access_history').fetchone()[0]
            mappings = [dict(r) for r in con.execute(
                "SELECT id,kind,slot,profile_id,label,local_profile_id,credential_label,emergency_since FROM access_assignments WHERE scope=? ORDER BY label,kind,slot",
                (context[0],))] if context else []
        occupied = context[2] if context else set()
        people = context[1] if context else {}
        for m in mappings:
            m["person"] = people.get(m["profile_id"], m["label"]) if m["profile_id"] else m["label"]
            m["available"] = (m["kind"],m["slot"]) not in occupied and (not m["profile_id"] or m["profile_id"] in people)
        mapped = {(m["kind"],m["slot"]) for m in mappings}
        more = len(rows) > PAGE_SIZE
        rows = rows[:PAGE_SIZE]
        for row in rows:
            token = row.pop("event_key")
            scope = row.pop("assignment_scope")
            kind = row.pop("assignment_kind")
            slot = row.pop("assignment_slot")
            if (context and scope == context[0] and row["identification"] == "unmatched"
                    and kind in context[4] and type(slot) is int and 1 <= slot <= context[3]
                    and (kind,slot) not in occupied and (kind,slot) not in mapped):
                row["assignment_token"] = token
                row["assignment_slot"] = slot
            row['description'] = history_description(row['method'], row['description'])
            row['emergency'] = bool(row['emergency'])
            name = row.get('ha_account_name')
            if name:
                from .account_link import account_badge
                row['ha_account_badge'] = account_badge(name)
            else:
                row['ha_account_badge'] = ''
        return dict(rows=rows, total=count, next_before_id=rows[-1]['id'] if more else None,
                    assignments=mappings, assignment_people=[{"id":k,"name":v} for k,v in people.items()] +
                    [{"id":k,"name":v} for k,v in {m["local_profile_id"]:m["label"] for m in mappings
                      if not m["profile_id"] and m["local_profile_id"]}.items()])

    def _assign(self, row_id, token, profile_id, label, context):
        scope, people, occupied, maximum, allowed = context
        with closing(self._open()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            local_profile = ""
            if profile_id and profile_id in people:
                label = assignment_label(people[profile_id])
            elif profile_id:
                found = con.execute("SELECT DISTINCT label FROM access_assignments WHERE scope=? AND local_profile_id=? AND profile_id=''",(scope,profile_id)).fetchall()
                if len(found) != 1:
                    raise ValueError("Person changed")
                label = assignment_label(found[0][0])
                local_profile, profile_id = profile_id, ""
            else:
                label = assignment_label(label)
                # A new name is a separate person, not an inferred group.
                local_profile = uuid4().hex
            source = con.execute("""SELECT assignment_kind,assignment_slot FROM access_history
                WHERE id=? AND event_key=? AND assignment_scope=? AND identification='unmatched'""",
                (row_id,token,scope)).fetchone()
            if (source is None or source[0] not in allowed or type(source[1]) is not int
                    or not 1 <= source[1] <= maximum or tuple(source) in occupied):
                raise ValueError("Access no longer assignable")
            if con.execute("SELECT 1 FROM access_assignments WHERE scope=? AND kind=? AND slot=?",
                           (scope,*source)).fetchone():
                raise ValueError("Access already assigned")
            if con.execute("SELECT count(*) FROM access_assignments WHERE scope=?", (scope,)).fetchone()[0] >= 1000:
                raise ValueError("Assignment limit reached")
            con.execute("INSERT INTO access_assignments (id,scope,kind,slot,profile_id,label,assigned_at,local_profile_id) VALUES (?,?,?,?,?,?,?,?)",
                        (uuid4().hex,scope,*source,profile_id,label,datetime.now(timezone.utc).isoformat(timespec="microseconds"),local_profile))
            # Consume eligibility, not the historical event itself. Removing an
            # attribution later must not resurrect the old assignment link.
            con.execute("UPDATE access_history SET assignment_scope=NULL,assignment_kind=NULL,assignment_slot=NULL WHERE assignment_scope=? AND assignment_kind=? AND assignment_slot=?",
                        (scope,*source))
        return {"saved":True,"transmitted":False}

    def _unassign(self, assignment_id, scope):
        with closing(self._open()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("DELETE FROM access_assignments WHERE id=? AND scope=?",(assignment_id,scope)).rowcount != 1:
                raise ValueError("Assignment changed")
        return {"removed":True,"transmitted":False}

    def _edit_assignment(self, context, assignment_id, action, expected_label, label, expected_enabled, enabled):
        scope, people, occupied, _, allowed = context
        with closing(self._open()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT kind,slot,profile_id,label,local_profile_id,credential_label,emergency_since FROM access_assignments WHERE id=? AND scope=?",
                              (assignment_id,scope)).fetchone()
            if row is None:
                raise ValueError("Credential changed")
            kind, slot, profile, person, local, credential_label, emergency_since = row
            current_label = credential_label or f"{ASSIGNMENT_LABELS[kind]} {slot}"
            if action == "rename_person":
                if profile or not local or expected_label != person:
                    raise ValueError("Person changed")
                con.execute("UPDATE access_assignments SET label=? WHERE scope=? AND local_profile_id=? AND profile_id=''",
                            (assignment_label(label),scope,local))
            elif action == "rename":
                if expected_label != current_label:
                    raise ValueError("Credential changed")
                con.execute("UPDATE access_assignments SET credential_label=? WHERE id=? AND scope=?",
                            (assignment_label(label),assignment_id,scope))
            elif action == "emergency":
                if (kind not in allowed or (kind,slot) in occupied or (profile and profile not in people)
                        or type(enabled) is not bool or type(expected_enabled) is not bool
                        or bool(emergency_since) != expected_enabled):
                    raise ValueError("Credential unavailable or changed")
                since = (emergency_since or datetime.now(timezone.utc).isoformat(timespec="microseconds")) if enabled else None
                con.execute("UPDATE access_assignments SET emergency_since=? WHERE id=? AND scope=?",(since,assignment_id,scope))
            else:
                raise ValueError("Invalid local edit")
        return {"saved":True,"record_id":assignment_id,"transmitted":False,"emergency":enabled if action=="emergency" else bool(emergency_since)}

    def _merge_people(self, projection, context):
        values = projection["values"]
        generation = values["generation"]
        users = [dict(u, credentials=list(u["credentials"])) for u in values["users"]]
        by_profile = {u.get("profile_id"):u for u in users if u.get("status")=="confirmed" and u.get("generation")==generation}
        with closing(self._open()) as con:
            rows = con.execute("SELECT id,kind,slot,profile_id,label,local_profile_id,credential_label,emergency_since FROM access_assignments WHERE scope=? ORDER BY label,kind,slot",(context[0],)).fetchall()
        for record,kind,slot,profile,label,local,credential_label,since in rows:
            if kind not in context[4]:
                continue
            key = profile or local
            owner = by_profile.get(key)
            if owner is None:
                # Missing physical owner: display as a local-only person,
                # not a new physical group. No physical actions for this row.
                if not key:
                    continue
                owner = dict(id=int(key[:4],16)%65535+1,profile_id=key,generation=generation,
                             name=label,status="confirmed",local_only=True,local_name_editable=not bool(profile),credentials=[])
                by_profile[key] = owner
                users.append(owner)
            available = (kind,slot) not in context[2] and (not profile or profile in context[1])
            owner["credentials"].append(dict(id=slot,kind=kind,record_id=record,generation=generation,
                label=credential_label or f"{ASSIGNMENT_LABELS[kind]} {slot}",status="confirmed",
                imported=True,available=available,emergency=bool(since) and available))
        return {**projection,"values":{**values,"users":users}}

    async def merge_people(self, projection):
        context = assignment_context(self.ctx)
        if not self.ready or self.fault or not self.active() or context is None or not projection.get("available"):
            return projection
        return await self.hass.async_add_executor_job(self._merge_people,projection,context)

    async def change_assignment(self, *, row_id=None, token=None, profile_id="", label="", assignment_id=None,
                                action=None, expected_label="", expected_enabled=None, enabled=None):
        context = assignment_context(self.ctx)
        if not self.active() or not self.ready or self.fault or not self.hass.is_running or context is None:
            raise ValueError("Assignments unavailable")
        if assignment_id is None:
            if (type(row_id) is not int or row_id < 1 or not isinstance(token,str)
                    or not re.fullmatch(r"[a-f0-9]{64}",token) or not isinstance(profile_id,str)):
                raise ValueError("Invalid access reference")
            result = await self.hass.async_add_executor_job(self._assign,row_id,token,profile_id,label,context)
        else:
            if not isinstance(assignment_id,str) or not re.fullmatch(r"[a-f0-9]{32}",assignment_id):
                raise ValueError("Invalid assignment")
            if action is None:
                result = await self.hass.async_add_executor_job(self._unassign,assignment_id,context[0])
            else:
                result = await self.hass.async_add_executor_job(self._edit_assignment,context,assignment_id,action,expected_label,label,expected_enabled,enabled)
        if self.active():
            self.hass.bus.async_fire(EVENT)
            self.hass.bus.async_fire("intelbras_mfr_projection_changed")
        return result

    def _clear(self):
        with closing(self._open()) as con, con:
            # Preserve/refresh receipts for every known event before clearing
            # rows, even when the original receipt has already been pruned.
            # Only recent observations can still be replayed by the bridge.
            con.execute('BEGIN IMMEDIATE')
            con.execute("""INSERT INTO access_receipts(event_key,stored_at)
                SELECT event_key,CAST(strftime('%s','now') AS INTEGER)
                FROM access_history
                WHERE observed_at >= strftime('%Y-%m-%dT%H:%M:%S','now','-2 days')
                ON CONFLICT(event_key) DO UPDATE SET stored_at=excluded.stored_at""")
            # Do not erase recorder or the registry; only this dedicated journal.
            return con.execute('DELETE FROM access_history').rowcount

    async def clear(self):
        if not self.active() or not self.ready or self.fault or not self.hass.is_running:
            raise ValueError('Histórico indisponível')
        try:
            count = await self.hass.async_add_executor_job(self._clear)
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal clear failed')
            raise ValueError('Histórico indisponível') from None
        if self.active():
            self.hass.bus.async_fire(EVENT, {'cleared': True})
        return count

    async def snapshot(self, before_id=None):
        out = dict(available=False, state='unavailable', rows=[], total=0,
                   next_before_id=None, legacy_preserved=True, transmitted=False)
        if not self.active() or not self.hass.is_running:
            return out
        if not self.ready or self.fault:
            return {**out, 'state': 'storage_error'}
        if before_id is not None and (type(before_id) is not int or not 1 <= before_id <= 2**63-1):
            raise ValueError('Invalid cursor')
        try:
            page = await self.hass.async_add_executor_job(self._read, before_id, assignment_context(self.ctx))
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal read failed')
            return {**out, 'state': 'storage_error'}
        if not self.active() or not self.hass.is_running or self.fault:
            return out
        return {**out, **page, 'available': True, 'state': 'native'}
