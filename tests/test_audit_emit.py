"""Offline audit failure regression; no services or third-party dependencies."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'audit_emit_fixture', ROOT / 'proxy-manager/backend/services/audit.py'
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class AuditEmitTests(unittest.TestCase):
    def test_normal_emission(self):
        event = {'schema': 1, 'phase': 'finish'}
        with patch.object(audit.LOG, 'info') as info, patch.object(audit.os, 'write') as fallback:
            audit.emit(event)
        info.assert_called_once()
        self.assertEqual(info.call_args.args[0], 'PROXY_AUDIT %s')
        self.assertEqual(json.loads(info.call_args.args[1]), event)
        fallback.assert_not_called()

    def test_logging_failure_reports_fixed_marker_only(self):
        with patch.object(audit.LOG, 'info', side_effect=RuntimeError('PRIVATE_EXCEPTION')):
            with patch.object(audit.os, 'write') as fallback:
                audit.emit({'private': 'PRIVATE_EVENT'})
        fallback.assert_called_once_with(2, b'PROXY_AUDIT_EMIT_FAILED\n')

    def test_closed_stderr_does_not_raise(self):
        with patch.object(audit.LOG, 'info', side_effect=RuntimeError('logging failed')):
            with patch.object(audit.os, 'write', side_effect=OSError('stderr closed')) as fallback:
                audit.emit({'phase': 'finish'})
        fallback.assert_called_once_with(2, b'PROXY_AUDIT_EMIT_FAILED\n')


class AuditResponseTests(unittest.IsolatedAsyncioTestCase):
    async def test_logging_failure_preserves_completed_response(self):
        sent = []

        async def app(scope, receive, send):
            await send({'type': 'http.response.start', 'status': 200, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'OK'})

        async def receive():
            return {'type': 'http.request', 'body': b''}

        async def send(message):
            sent.append(message)

        scope = {'type': 'http', 'method': 'POST', 'path': '/api/squid/config/apply',
                 'client': ('192.0.2.1', 1234)}
        with patch.object(audit.LOG, 'info', side_effect=RuntimeError('logging failed')):
            with patch.object(audit.os, 'write', side_effect=OSError('stderr closed')) as fallback:
                await audit.AdministrativeAudit(app)(scope, receive, send)
        self.assertEqual(sent[0]['status'], 200)
        self.assertEqual(sent[1]['body'], b'OK')
        self.assertEqual(fallback.call_count, 2)
