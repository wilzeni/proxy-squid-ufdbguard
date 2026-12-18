"""Offline contract regression; no daemon, root or production files."""
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ROOT / 'proxy-manager/admin'
BACKEND = ROOT / 'proxy-manager/backend/services'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BusyContractTests(unittest.TestCase):
    def setUp(self):
        self.lock = load('lock_fixture', ADMIN / 'proxy_admin_lock.py')
        self.contract = load('contract_fixture', BACKEND / 'admin_contract.py')
        self.busy = self.lock.lock_busy_result()

    def test_lock_error_is_distinct(self):
        self.assertTrue(issubclass(self.lock.LockBusyError, TimeoutError))
        self.assertNotIsInstance(TimeoutError(), self.lock.LockBusyError)

    def test_confirmed_contention(self):
        body, status = self.contract.lock_busy_contract(self.busy)
        self.assertEqual(status, 503)
        self.assertEqual(body, self.busy)
        self.assertIsNot(body, self.busy)

    def test_normal_results_unchanged(self):
        for result in ({'ok': True}, {'ok': False, 'conflict': True},
                       {'ok': False, 'status_uncertain': True}):
            self.assertIsNone(self.contract.lock_busy_contract(result))

    def test_contradictory_or_nonboolean_flags(self):
        for key in self.busy:
            if key == 'error':
                continue
            for invalid in (not self.busy[key], 0, 1, None, 'false'):
                with self.subTest(key=key, invalid=invalid):
                    body, status = self.contract.lock_busy_contract({**self.busy, key: invalid})
                    self.assertEqual(status, 502)
                    self.assertIs(body['status_uncertain'], True)
                    self.assertIs(body['retry_allowed'], False)
                    self.assertNotIn('lock_busy', body)

    def test_missing_fields_and_extra_fields(self):
        for key in self.busy:
            if key == 'lock_busy':
                continue
            altered = dict(self.busy); del altered[key]
            with self.subTest(key=key):
                self.assertEqual(self.contract.lock_busy_contract(altered)[1], 502)
        self.assertEqual(self.contract.lock_busy_contract({**self.busy, 'disabled': True})[1], 502)
        self.assertEqual(self.contract.lock_busy_contract({**self.busy, 'error': 'other'})[1], 502)


class AdminDispatchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(sys.modules))
        # Avoid inheriting modules loaded with different fixture identities.
        for name in list(sys.modules):
            if name.startswith(('proxy_ufdb_', 'proxy_admin_lock', 'proxy_config_rollback')):
                sys.modules.pop(name, None)
        self.enterContext(patch.object(sys, 'path', [str(ADMIN), *sys.path]))
        real_lookup = pwd.getpwnam
        def lookup(name):
            if name in ('ufdb', 'web-admin'):
                return SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return real_lookup(name)
        self.enterContext(patch.object(pwd, 'getpwnam', side_effect=lookup))
        self.sq = load('squid_busy_fixture', ADMIN / 'proxy-squid-admin.py')
        self.uf = load('ufdb_busy_fixture', ADMIN / 'proxy-ufdb-admin.py')
        self.lock = sys.modules['proxy_admin_lock']
        self.enterContext(patch('subprocess.run', side_effect=AssertionError('No real commands')))

    def connection(self, payload):
        c = Mock()
        c.getsockopt.return_value = struct.pack('3i', os.getpid(), os.getuid(), os.getgid())
        c.makefile.return_value = io.BytesIO(json.dumps(payload).encode() + b'\n')
        return c

    def squid(self, action, operation, exc):
        h = object.__new__(self.sq.AdminHandler)
        h.request = self.connection(action)
        h.rfile = h.request.makefile.return_value
        h.send_response = Mock()
        with patch.object(self.sq, operation, side_effect=exc) as op:
            h.handle()
            op.assert_called_once()
        h.send_response.assert_called_once()
        return h.send_response.call_args.args[0]

    def ufdb(self, action, operation, exc):
        c = self.connection(action)
        with patch.object(self.uf, operation, side_effect=exc) as op:
            self.uf.handle_client(c)
            op.assert_called_once()
        c.sendall.assert_called_once()
        return json.loads(c.sendall.call_args.args[0])

    def test_squid_save_apply_rollback_and_status(self):
        for operation, payload in (
            ('save_config', {'action': 'save', 'content': 'x', 'expected_sha256': 'a'*64}),
            ('apply_config', {'action': 'apply', 'expected_sha256': 'a'*64}),
            ('save_config', {'action': 'rollback', 'expected_sha256': 'a'*64, 'previous_sha256': 'b'*64}),
            ('acquire_lock', {'action': 'rollback_status'}),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.squid(payload, operation, self.lock.LockBusyError()), self.lock.lock_busy_result())

    def test_ufdb_all_locking_actions(self):
        A = 'a'*64
        for operation, payload in (
            ('save_ufdb_config', {'action': 'save', 'content': 'x', 'expected_sha256': A}),
            ('apply_ufdb_config', {'action': 'apply', 'expected_sha256': A}),
            ('save_ufdb_config', {'action': 'rollback', 'expected_sha256': A, 'previous_sha256': 'b'*64}),
            ('exclusive_lock', {'action': 'rollback_status'}),
            ('update_existing_blacklist', {'action': 'blacklist_update', 'name': 'Example_Test', 'content': 'example.com\n', 'expected_sha256': A}),
            ('update_local_blacklist', {'action': 'blacklist_local_update', 'name': 'Example_Test', 'content': 'example.com\n', 'expected_sha256': A}),
            ('create_local_blacklist', {'action': 'blacklist_create', 'name': 'Example_Test', 'content': ''}),
            ('delete_local_blacklist', {'action': 'blacklist_delete', 'name': 'Example_Test', 'expected_sha256': A, 'expected_compiled_sha256': None, 'confirm': True}),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.ufdb(payload, operation, self.lock.LockBusyError()), self.lock.lock_busy_result())

    def test_generic_squid_timeout_is_uncertain(self):
        result = self.squid({'action': 'save'}, 'save_config', TimeoutError())
        self.assertIs(result['status_uncertain'], True)
        self.assertNotIn('lock_busy', result)

    def test_generic_delete_timeout_is_uncertain(self):
        result = self.ufdb({'action':'blacklist_delete', 'name':'Example_Test',
                            'expected_sha256':'a'*64, 'expected_compiled_sha256':None,
                            'confirm':True}, 'delete_local_blacklist', TimeoutError())
        self.assertIs(result['status_uncertain'], True)
        self.assertNotIn('lock_busy', result)

    def test_generic_ufdb_timeout_is_not_busy(self):
        c = self.connection({'action':'save','content':'x','expected_sha256':'a'*64})
        with patch.object(self.uf, 'save_ufdb_config', side_effect=TimeoutError()):
            with self.assertRaises(TimeoutError):
                self.uf.handle_client(c)
        c.sendall.assert_not_called()
