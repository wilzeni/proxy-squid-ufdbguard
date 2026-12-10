"""Opaque server-side sessions and persistent login admission limits."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

CREDENTIALS_FILE = Path('/etc/proxy-manager/admin.json')
STATE_DIR = Path('/var/lib/proxy-manager/auth-state')
SESSION_COOKIE_NAME = 'proxy_session'
SESSION_MAX_AGE = 3600
IDLE_MAX_AGE = 900
LOGIN_WINDOW = 60
IP_LIMIT = 5
GLOBAL_LIMIT = 30
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}', re.ASCII)

class SessionStoreError(RuntimeError):
    pass


def credential_version(credentials):
    return hashlib.sha256(json.dumps([credentials['username'], credentials['password_hash']], ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()


def current_version():
    return credential_version(json.loads(CREDENTIALS_FILE.read_text(encoding='utf-8')))


def token_hash(token):
    if not isinstance(token, str) or TOKEN.fullmatch(token) is None:
        return None
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def _check_file(st, mode, directory=False):
    if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) or stat.S_IMODE(st.st_mode) != mode or st.st_uid != os.geteuid():
        raise SessionStoreError('Permissoes do estado de autenticacao invalidas.')
    if not directory and st.st_nlink != 1:
        raise SessionStoreError('Arquivo de estado invalido.')


@contextmanager
def _db(write=False):
    db = None
    try:
        _check_file(STATE_DIR.lstat(), 0o700, True)
        path = STATE_DIR / 'sessions.sqlite3'
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            _check_file(os.fstat(fd), 0o600)
        finally:
            os.close(fd)
        db = sqlite3.connect(path, timeout=2, isolation_level=None)
        db.execute('PRAGMA busy_timeout=2000')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, version TEXT NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS attempts (ip TEXT NOT NULL, at REAL NOT NULL)')
        if write:
            db.execute('BEGIN IMMEDIATE')
        yield db
        if write:
            db.commit()
    except (sqlite3.Error, OSError) as exc:
        raise SessionStoreError('Estado de autenticacao indisponivel.') from exc
    finally:
        if db is not None:
            db.close()  # rolls back an unfinished transaction


def reserve_login(ip):
    """Reserve ALL attempts before Argon2, atomically, including successful ones."""
    try:
        ip = ipaddress.ip_address(ip)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        ip = str(ip)
    except (ValueError, TypeError) as exc:
        raise SessionStoreError('Endereco do cliente invalido.') from exc
    with _db(write=True) as db:
        now = time.time()
        db.execute('DELETE FROM attempts WHERE at <= ?', (now - LOGIN_WINDOW,))
        total, = db.execute('SELECT COUNT(*) FROM attempts').fetchone()
        count, = db.execute('SELECT COUNT(*) FROM attempts WHERE ip=?', (ip,)).fetchone()
        if total >= GLOBAL_LIMIT or count >= IP_LIMIT:
            return False
        db.execute('INSERT INTO attempts VALUES (?, ?)', (ip, now))
        return True


def _purge(db, now, version):
    db.execute('DELETE FROM sessions WHERE created<=? OR last_seen<=? OR created>? OR last_seen>? OR version!=?', (now-SESSION_MAX_AGE, now-IDLE_MAX_AGE, now, now, version))


def create_session(version, old_token=None):
    """Version must come from the same credential snapshot used for password verification."""
    with _db(write=True) as db:
        now = time.time()
        if not hmac.compare_digest(version, current_version()):
            raise SessionStoreError('Credenciais alteradas durante autenticacao.')
        _purge(db, now, version)
        old = token_hash(old_token)
        if old:
            db.execute('DELETE FROM sessions WHERE digest=?', (old,))
        token = secrets.token_urlsafe(32)
        db.execute('INSERT INTO sessions VALUES (?, ?, ?, ?)', (token_hash(token), version, now, now))
        return token


def verify_session(token, *, activity=False):
    digest = token_hash(token)
    if not digest:
        return False
    try:
        with _db(write=activity) as db:
            now = time.time()
            version = current_version()
            row = db.execute('SELECT version, created, last_seen FROM sessions WHERE digest=?', (digest,)).fetchone()
            if row is None:
                return False
            v, created, last = row
            if not hmac.compare_digest(v, version) or not (created <= last <= now and now-created < SESSION_MAX_AGE and now-last < IDLE_MAX_AGE):
                return False
            if activity:
                db.execute('UPDATE sessions SET last_seen=? WHERE digest=?', (now, digest))
            return True
    except (SessionStoreError, OSError, ValueError, KeyError, TypeError):
        return False


def revoke_session(token):
    digest = token_hash(token)
    if digest:
        with _db(write=True) as db:
            db.execute('DELETE FROM sessions WHERE digest=?', (digest,))
