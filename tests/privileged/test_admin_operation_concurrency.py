"""Real process contention with disposable root-owned config and rollback state."""
import contextlib
import importlib.util
import multiprocessing as mp
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[2] / 'proxy-manager' / 'admin'
sys.path.insert(0, str(ADMIN))
import proxy_ufdb_save as uf
import proxy_ufdb_apply as ua
import proxy_ufdb_blacklist_journal as journal
import proxy_admin_lock as locks
from proxy_config_rollback import RollbackStore, digest
spec = importlib.util.spec_from_file_location('squid_operations_probe', ADMIN / 'proxy-squid-admin.py')
sq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sq)
DEFAULTS = {'squid': sq.LOCK_FILE, 'ufdb': uf.LOCK_PATH}
CTX = mp.get_context('fork')


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class OperationConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='proxy-e3-')))
        self.processes = []
        self.addCleanup(self.cleanup_processes)
        self.stack.enter_context(patch.object(subprocess, 'run', side_effect=AssertionError('No external commands allowed')))
        self.stack.enter_context(patch.object(locks, 'LOCK_TIMEOUT', 2.0))

    def cleanup_processes(self):
        for process, pipe in self.processes:
            if process.is_alive():
                process.terminate()
                process.join(2)
            if process.is_alive():
                process.kill()
                process.join(2)
            pipe.close()
            if not process.is_alive():
                process.close()

    def start(self, fn):
        rx, tx = CTX.Pipe(duplex=False)
        def child():
            rx.close()
            try:
                tx.send(('ok', fn()))
            except BaseException as exc:
                tx.send(('error', type(exc).__name__, str(exc)))
            finally:
                tx.close()
        process = CTX.Process(target=child)
        process.start()
        tx.close()
        self.processes.append((process, rx))
        return process, rx

    def result(self, pair, *, error=None):
        process, pipe = pair
        self.assertTrue(pipe.poll(10), 'Child result timeout')
        result = pipe.recv()
        process.join(3)
        self.assertEqual(process.exitcode, 0)
        if error:
            self.assertEqual(result[:2], ('error', error), result)
            return
        self.assertEqual(result[0], 'ok', result)
        return result[1]

    def setup_service(self, service):
        self.service = service
        self.runtime = self.base / 'run' / ('proxy-' + service + '-admin')
        self.state = self.base / 'var/lib' / ('proxy-' + service + '-admin')
        for path in (self.runtime, self.state):
            path.mkdir(parents=True, mode=0o700)
        self.lock = self.base / str(DEFAULTS[service]).lstrip('/')
        self.assertIn(self.lock.parent, (self.runtime, self.state))
        self.conf = self.base / 'config'
        self.store = RollbackStore(self.state)
        if service == 'squid':
            self.a, self.b, self.c = [('http_port %d\n' % n).encode() for n in (3128, 3129, 3130)]
            self.stack.enter_context(patch.multiple(sq, SQUID_CONF=self.conf, LOCK_FILE=self.lock, ROLLBACK=self.store))
        else:
            self.a = b'category Example {\n domainlist "Example/domains"\n}\nacl {\n default {\n pass !Example any\n }\n}\n'
            self.b = self.a.replace(b'!Example', b'Example')
            self.c = self.a.replace(b'pass !Example any', b'pass any')
            self.stack.enter_context(patch.multiple(uf, CONFIG_PATH=self.conf, LOCK_PATH=self.lock, ROLLBACK=self.store))
            original_pending = journal.pending_transaction
            self.stack.enter_context(patch.object(journal, 'pending_transaction', side_effect=lambda _: original_pending(self.state)))
        self.conf.write_bytes(self.a)
        self.conf.chmod(0o644)

    def acquire(self):
        return sq.acquire_lock() if self.service == 'squid' else uf.exclusive_lock()

    def save(self, data, expected, validator=None, rollback=None):
        def valid(_): return {'ok': True, 'valid': True}
        validator = validator or valid
        content = None if data is None else data.decode()
        if self.service == 'squid':
            with patch.object(sq, 'validate_config', validator):
                return sq.save_config(content, expected, rollback_sha256=rollback)
        return uf.save_ufdb_config(content, expected, validator, rollback_sha256=rollback)

    def stale_apply(self, expected):
        def forbidden(_): raise AssertionError('Stale apply must not validate or reload')
        if self.service == 'squid':
            with patch.object(sq, 'validate_config', forbidden):
                return sq.apply_config(expected)
        return ua.apply_ufdb_config(expected, forbidden)

    def contention(self, service, operation):
        self.setup_service(service)
        if operation == 'rollback':
            self.assertTrue(self.save(self.b, digest(self.a))['saved'])
            old, new = self.b, self.c
        else:
            old, new = self.a, self.b
        expected = digest(old)
        entered, release, attempting = CTX.Event(), CTX.Event(), CTX.Event()
        def validate(_):
            entered.set()
            if not release.wait(8):
                raise RuntimeError('Validator gate timeout')
            return {'ok': True, 'valid': True}
        first = self.start(lambda: self.save(new, expected, validate))
        try:
            self.assertTrue(entered.wait(5), 'First writer did not enter validation')
            def contender():
                # Signal immediately before the actual common flock acquisition.
                original = locks.acquire_admin_lock
                def observed(path):
                    attempting.set()
                    return original(path)
                with patch.object(locks, 'acquire_admin_lock', observed):
                    if operation == 'apply':
                        return self.stale_apply(expected)
                    if operation == 'rollback':
                        return self.save(None, expected, rollback=digest(self.a))
                    return self.save(self.c, expected)
            second = self.start(contender)
            self.assertTrue(attempting.wait(5), 'Contender did not reach lock')
            self.assertFalse(second[1].poll(0.1), 'Contender returned while first writer held lock')
        finally:
            release.set()
        result = self.result(first)
        self.assertIs(result.get('saved'), True, result)
        conflict = self.result(second)
        self.assertIs(conflict.get('ok'), False, conflict)
        self.assertIs(conflict.get('conflict'), True, conflict)
        self.assertEqual(self.conf.read_bytes(), new)
        self.assertEqual(self.store.previous(new, digest(old)), old)
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o644)

    def timeout_preserves_state(self, service):
        self.setup_service(service)
        with self.acquire():
            with patch.object(locks, 'LOCK_TIMEOUT', 0.2):
                second = self.start(lambda: self.save(self.b, digest(self.a)))
                self.result(second, error='LockBusyError')
        self.assertEqual(self.conf.read_bytes(), self.a)
        self.assertFalse(self.store.path.exists())
        self.assertTrue(self.save(self.b, digest(self.a))['saved'])

    def lifecycle(self, service):
        self.setup_service(service)
        def probe():
            try:
                with self.acquire():
                    return 'acquired'
            except TimeoutError:
                return 'busy'
        with self.acquire():
            # Model systemd removing/recreating RuntimeDirectory while a
            # cooperating external process still holds the old descriptor.
            shutil.rmtree(self.runtime)
            self.runtime.mkdir(mode=0o700)
            with patch.object(locks, 'LOCK_TIMEOUT', 0.2):
                observed = self.result(self.start(probe))
            self.assertEqual(observed, 'busy', 'Runtime recreation split the lock inode')
        self.assertEqual(self.result(self.start(probe)), 'acquired')

    def test_squid_concurrent_save(self): self.contention('squid', 'save')
    def test_ufdb_concurrent_save(self): self.contention('ufdb', 'save')
    def test_squid_concurrent_stale_apply(self): self.contention('squid', 'apply')
    def test_ufdb_concurrent_stale_apply(self): self.contention('ufdb', 'apply')
    def test_squid_concurrent_stale_rollback(self): self.contention('squid', 'rollback')
    def test_ufdb_concurrent_stale_rollback(self): self.contention('ufdb', 'rollback')
    def test_squid_timeout_preserves_state(self): self.timeout_preserves_state('squid')
    def test_ufdb_timeout_preserves_state(self): self.timeout_preserves_state('ufdb')
    def test_squid_runtime_recreation(self): self.lifecycle('squid')
    def test_ufdb_runtime_recreation(self): self.lifecycle('ufdb')
