"""Dedicated access journal, independent of HA Recorder.

Only accepted access events may append. Logbook preserves earlier history and remains a fallback if the journal fails."""
import hashlib
import logging
import os
import sqlite3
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
 ha_account_name TEXT NOT NULL DEFAULT '')'''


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
                    con.execute(RECEIPTS)
            return
        os.close(fd)
        with closing(sqlite3.connect(self.path)) as con, con:
            con.execute(SCHEMA)
            con.execute(RECEIPTS)
            con.execute('PRAGMA user_version=1')

    async def load(self):
        try:
            await self.hass.async_add_executor_job(self._initialize)
            self.ready = True
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal unavailable; legacy audit preserved')

    def _insert(self, row):
        with closing(self._open()) as con, con:
            con.execute('BEGIN IMMEDIATE')
            con.execute("DELETE FROM access_receipts WHERE stored_at < CAST(strftime('%s','now') AS INTEGER)-172800")
            if con.execute('SELECT 1 FROM access_receipts WHERE event_key=?', (row[0],)).fetchone():
                return False
            inserted = con.execute('INSERT INTO access_history (event_key,observed_at,received_at,method,description,person,identification,emergency,ha_account_name) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key) DO NOTHING', row).rowcount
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

    async def append(self, event, key, account_name=""):
        if not self.active() or not self.ready or self.fault:
            return False
        try:
            await self.hass.async_add_executor_job(self._insert, project(event, key, account_name))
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

    async def append_once(self, event, key, account_name=""):
        """True: new row; False: duplicate; None: unavailable or failed.

        Receipt and row are committed by the same SQLite transaction. Legacy
        append() keeps its existing contract for the CBC recovery path.
        """
        if not self.active() or not self.ready or self.fault:
            return None
        try:
            inserted = await self.hass.async_add_executor_job(self._insert, project(event, key, account_name))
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

    def _read(self, before_id):
        with closing(self._open()) as con:
            con.row_factory = sqlite3.Row
            # One read snapshot for cursor, page and total, including when a
            # recovery batch or clear is committed concurrently.
            con.execute('BEGIN')
            sql = 'SELECT id,observed_at,received_at,method,description,person,identification,emergency,ha_account_name FROM access_history'
            params = ()
            if before_id is not None:
                cursor = con.execute('SELECT observed_at,id FROM access_history WHERE id=?', (before_id,)).fetchone()
                if cursor is None:
                    return dict(rows=[], total=con.execute('SELECT count(*) FROM access_history').fetchone()[0], next_before_id=None)
                sql += ' WHERE (observed_at,id) < (?,?)'
                params = tuple(cursor)
            rows = [dict(r) for r in con.execute(sql + ' ORDER BY observed_at DESC,id DESC LIMIT ?', (*params, PAGE_SIZE + 1))]
            count = con.execute('SELECT count(*) FROM access_history').fetchone()[0]
        more = len(rows) > PAGE_SIZE
        rows = rows[:PAGE_SIZE]
        for row in rows:
            row['description'] = history_description(row['method'], row['description'])
            row['emergency'] = bool(row['emergency'])
            name = row.get('ha_account_name')
            if name:
                from .account_link import account_badge
                row['ha_account_badge'] = account_badge(name)
            else:
                row['ha_account_badge'] = ''
        return dict(rows=rows, total=count, next_before_id=rows[-1]['id'] if more else None)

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
            page = await self.hass.async_add_executor_job(self._read, before_id)
        except Exception:
            self.fault = True
            _LOGGER.exception('MFR: access journal read failed')
            return {**out, 'state': 'storage_error'}
        if not self.active() or not self.hass.is_running or self.fault:
            return out
        return {**out, **page, 'available': True, 'state': 'native'}
