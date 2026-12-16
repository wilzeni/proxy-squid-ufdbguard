"""Request-level administrative audit; never record bodies, cookies or query strings."""
import ipaddress
import json
import logging
import os
import re
import time
import uuid

LOG = logging.getLogger('uvicorn.error')
CONFIG = re.compile(r'/api/(squid|ufdbguard)/config/(save|apply|rollback)', re.ASCII)
BLACKLIST = re.compile(r'/api/ufdbguard/blacklists/([A-Za-z_][A-Za-z0-9_-]{0,63})/(update|delete)', re.ASCII)


def classify(path):
    if path in ('/login', '/logout'):
        return ('auth.' + path[1:], None)
    if path == '/api/ufdbguard/blacklists/create':
        return ('blacklist.create', None)
    match = CONFIG.fullmatch(path)
    if match:
        return ('.'.join(match.groups()), None)
    match = BLACKLIST.fullmatch(path)
    if match:
        return ('blacklist.' + match[2], match[1])
    return (None, None)


def client_ip(scope):
    try:
        addr = ipaddress.ip_address(scope['client'][0])
        return str(addr.ipv4_mapped or addr) if isinstance(addr, ipaddress.IPv6Address) else str(addr)
    except (KeyError, IndexError, TypeError, ValueError):
        return 'unknown'


def outcome(action, status, location):
    if action == 'auth.login' and status == 303:
        if location == b'/':
            return 'login_accepted'
        if location == b'/login?error=1':
            return 'login_rejected'
    if action == 'auth.logout' and status == 303 and location == b'/login':
        return 'logout_response'
    if status is None or status >= 500:
        return 'unconfirmed'
    if status == 429:
        return 'rate_limited'
    if status >= 400:
        return 'rejected'
    if 200 <= status < 300:
        return 'response_success'
    return 'other_response'


def emit(event):
    # Journald adds the trusted service identity and wall-clock timestamp.
    # Logging must not turn a completed administrative operation into a false failure.
    try:
        LOG.info('PROXY_AUDIT %s', json.dumps(event, ensure_ascii=True, separators=(',', ':')))
    except Exception:
        # Best-effort alert independent of the failing logging handler.
        # Never include the event or exception, which could expose private data.
        try:
            os.write(2, b"PROXY_AUDIT_EMIT_FAILED\n")
        except OSError:
            # Even a closed stderr must not change the administrative result.
            return


class AdministrativeAudit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST':
            return await self.app(scope, receive, send)
        action, category = classify(scope['path'])
        if action is None:
            return await self.app(scope, receive, send)
        event = {'schema': 1, 'request_id': uuid.uuid4().hex, 'action': action,
                 'source_ip': client_ip(scope)}
        if category is not None:
            event['category'] = category
        start = time.monotonic()
        emit({**event, 'phase': 'start'})
        status = None
        location = None
        completed = False

        async def audited_send(message):
            nonlocal status, location, completed
            if message['type'] == 'http.response.start':
                status = message['status']
                location = next((v for k, v in message.get('headers', []) if k.lower() == b'location'), None)
            await send(message)
            if message['type'] == 'http.response.body' and not message.get('more_body', False):
                completed = True

        try:
            await self.app(scope, receive, audited_send)
        except BaseException:
            completed = False
            raise
        finally:
            emit({**event, 'phase': 'finish', 'http_status': status,
                  'result': outcome(action, status, location) if completed else 'unconfirmed',
                  'duration_ms': round((time.monotonic()-start)*1000)})
