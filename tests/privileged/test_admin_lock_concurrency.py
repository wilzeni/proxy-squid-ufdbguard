"""Administrative lock probe. Real flock, isolated fixtures, no daemons."""
import contextlib
import importlib.util
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADMIN = HERE.parents[1] / 'proxy-manager' / 'admin'
sys.path.insert(0, str(ADMIN))
import proxy_ufdb_save as uf
spec = importlib.util.spec_from_file_location('squid_lock_probe', ADMIN / 'proxy-squid-admin.py')
sq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sq)


def configure(base):
    info = base.lstat()
    if (not base.name.startswith('proxy-lock-e1-') or base.is_symlink()
            or info.st_uid != 0 or info.st_mode & 0o777 != 0o700):
        raise RuntimeError('Fixture insegura')
    uf.LOCK_PATH = base / 'ufdb.lock'
    sq.LOCK_FILE = base / 'squid.lock'


@contextlib.contextmanager
def acquire(service):
    if service == 'ufdb':
        with uf.exclusive_lock():
            yield
    elif service == 'squid':
        with sq.acquire_lock():
            yield
    else:
        raise ValueError('Servico invalido')


def child(base, service):
    configure(base)
    os.write(1, b'READY\n')
    with acquire(service):
        os.write(1, b'ACQUIRED\n')
        if os.read(0, 1) != b'X':
            raise RuntimeError('Controle do processo encerrado')
    os.write(1, b'RELEASED\n')


@unittest.skipUnless(os.geteuid() == 0, "Requires root-owned temporary fixtures")
class LockTests(unittest.TestCase):
    def setUp(self):
        self.old_ufdb, self.old_squid = uf.LOCK_PATH, sq.LOCK_FILE
        temp = tempfile.TemporaryDirectory(prefix='proxy-lock-e1-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        configure(self.base)
        self.addCleanup(setattr, uf, 'LOCK_PATH', self.old_ufdb)
        self.addCleanup(setattr, sq, 'LOCK_FILE', self.old_squid)

    def stop_child(self, proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()

    def start_child(self, service):
        proc = subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                 '--child', str(self.base), service],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self.stop_child, proc)
        self.marker(proc, b'READY\n')
        return proc

    def marker(self, proc, expected):
        data = b''
        end = time.monotonic() + 5
        while not data.endswith(b'\n'):
            left = end - time.monotonic()
            self.assertGreater(left, 0, 'Timeout aguardando ' + repr(expected))
            ready, _, _ = select.select([proc.stdout], [], [], left)
            self.assertTrue(ready, 'Timeout aguardando ' + repr(expected))
            chunk = os.read(proc.stdout.fileno(), 1)
            if not chunk:
                self.fail('Filho encerrou antes de ' + repr(expected))
            data += chunk
        self.assertEqual(data, expected)

    def blocked(self, proc):
        ready, _, _ = select.select([proc.stdout], [], [], 0.35)
        self.assertFalse(ready, 'Lock permitiu entrada simultanea ou filho falhou')
        self.assertIsNone(proc.poll())

    def finish(self, proc):
        proc.stdin.write(b'X')
        self.marker(proc, b'RELEASED\n')
        self.assertEqual(proc.wait(timeout=5), 0)

    def serialize(self, service):
        with acquire(service):
            proc = self.start_child(service)
            self.blocked(proc)
        self.marker(proc, b'ACQUIRED\n')
        self.finish(proc)

    def test_squid_serialization(self): self.serialize('squid')
    def test_ufdb_serialization(self): self.serialize('ufdb')

    def release_after_kill(self, service):
        holder = self.start_child(service)
        self.marker(holder, b'ACQUIRED\n')
        waiter = self.start_child(service)
        self.blocked(waiter)
        holder.kill()
        self.assertEqual(holder.wait(timeout=5), -signal.SIGKILL)
        self.marker(waiter, b'ACQUIRED\n')
        self.finish(waiter)

    def test_squid_release_after_sigkill(self): self.release_after_kill('squid')
    def test_ufdb_release_after_sigkill(self): self.release_after_kill('ufdb')

    def release_after_exception(self, service):
        with self.assertRaisesRegex(RuntimeError, 'synthetic'):
            with acquire(service):
                raise RuntimeError('synthetic')
        proc = self.start_child(service)
        self.marker(proc, b'ACQUIRED\n')
        self.finish(proc)

    def test_squid_release_after_exception(self): self.release_after_exception('squid')
    def test_ufdb_release_after_exception(self): self.release_after_exception('ufdb')

    def test_independent_locks(self):
        for first, second in [('squid', 'ufdb'), ('ufdb', 'squid')]:
            with self.subTest(first=first), acquire(first):
                proc = self.start_child(second)
                self.marker(proc, b'ACQUIRED\n')
                self.finish(proc)

    def rejects_symlink(self, service):
        target = self.base / 'target'
        target.write_bytes(b'untouched')
        (self.base / (service + '.lock')).symlink_to(target)
        with self.assertRaises(OSError):
            with acquire(service):
                self.fail('Symlink aceito')
        self.assertEqual(target.read_bytes(), b'untouched')

    def test_squid_rejects_symlink(self): self.rejects_symlink('squid')
    def test_ufdb_rejects_symlink(self): self.rejects_symlink('ufdb')


    def reject_metadata(self, service, scenario):
        path = self.base / (service + '.lock')
        path.touch(mode=0o600)
        if scenario == 'mode':
            path.chmod(0o644)
        elif scenario == 'owner':
            os.chown(path, 65534, 65534)
        elif scenario == 'hardlink':
            os.link(path, self.base / 'other')
        before = path.lstat()
        with self.assertRaises(ValueError):
            with acquire(service):
                pass
        after = path.lstat()
        self.assertEqual((before.st_ino, before.st_mode, before.st_uid, before.st_nlink),
                         (after.st_ino, after.st_mode, after.st_uid, after.st_nlink))

    def test_squid_rejects_mode(self): self.reject_metadata('squid', 'mode')
    def test_ufdb_rejects_mode(self): self.reject_metadata('ufdb', 'mode')
    def test_squid_rejects_owner(self): self.reject_metadata('squid', 'owner')
    def test_ufdb_rejects_owner(self): self.reject_metadata('ufdb', 'owner')
    def test_squid_rejects_hardlink(self): self.reject_metadata('squid', 'hardlink')
    def test_ufdb_rejects_hardlink(self): self.reject_metadata('ufdb', 'hardlink')

    def reject_fifo(self, service):
        os.mkfifo(self.base / (service + '.lock'), 0o600)
        with self.assertRaises(ValueError):
            with acquire(service):
                pass

    def test_squid_rejects_fifo(self): self.reject_fifo('squid')
    def test_ufdb_rejects_fifo(self): self.reject_fifo('ufdb')

    def test_untrusted_parent(self):
        for service in ('squid', 'ufdb'):
            with self.subTest(service=service):
                self.base.chmod(0o777)
                try:
                    with self.assertRaises(ValueError):
                        with acquire(service):
                            pass
                    self.assertFalse((self.base / (service + '.lock')).exists())
                finally:
                    self.base.chmod(0o700)

    def test_parent_symlink(self):
        target = self.base / 'real'
        target.mkdir(mode=0o700)
        link = self.base / 'alias'
        link.symlink_to(target, target_is_directory=True)
        with patch.object(sq, 'LOCK_FILE', link / 'squid.lock'), patch.object(uf, 'LOCK_PATH', link / 'ufdb.lock'):
            for service in ('squid', 'ufdb'):
                with self.subTest(service=service), self.assertRaises(OSError):
                    with acquire(service):
                        pass
        self.assertEqual(list(target.iterdir()), [])

    def bounded_wait(self, service):
        import proxy_admin_lock as lock_module
        proc = self.start_child(service)
        self.marker(proc, b'ACQUIRED\n')
        start = time.monotonic()
        with patch.object(lock_module, 'LOCK_TIMEOUT', 0.15):
            with self.assertRaises(TimeoutError):
                with acquire(service):
                    self.fail('Entered busy lock')
        self.assertGreaterEqual(time.monotonic() - start, 0.14)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertIsNone(proc.poll())
        self.finish(proc)
        with acquire(service):
            pass

    def test_squid_bounded_wait(self): self.bounded_wait('squid')
    def test_ufdb_bounded_wait(self): self.bounded_wait('ufdb')

    def test_path_replaced_while_waiting(self):
        import proxy_admin_lock as lock_module
        import fcntl
        path = self.base / 'squid.lock'
        original_flock = fcntl.flock
        def replace_then_lock(fd, flags):
            path.rename(self.base / 'previous')
            path.touch(mode=0o600)
            return original_flock(fd, flags)
        with patch.object(lock_module.fcntl, 'flock', side_effect=replace_then_lock):
            with self.assertRaises(ValueError):
                with acquire('squid'):
                    pass
        self.assertNotEqual(path.stat().st_ino, (self.base / 'previous').stat().st_ino)

    def test_failed_acquisition_does_not_leak_fds(self):
        path = self.base / 'ufdb.lock'
        path.touch(mode=0o600)
        path.chmod(0o644)
        before = len(os.listdir('/proc/self/fd'))
        for _ in range(20):
            with self.assertRaises(ValueError):
                with acquire('ufdb'):
                    pass
        self.assertEqual(len(os.listdir('/proc/self/fd')), before)


if __name__ == '__main__':
    if os.geteuid() != 0:
        sys.exit('Exige snapshot root isolado')
    if len(sys.argv) == 4 and sys.argv[1] == '--child':
        child(Path(sys.argv[2]), sys.argv[3])
    elif len(sys.argv) == 1:
        unittest.main(verbosity=2)
    else:
        sys.exit('Argumentos invalidos')
