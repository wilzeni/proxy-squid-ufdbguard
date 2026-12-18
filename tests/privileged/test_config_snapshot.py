"""Root-owned disposable fixtures for the two administrative config readers."""
import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[2] / 'proxy-manager/admin'
sys.path.insert(0, str(ADMIN))
import proxy_ufdb_save as uf

spec = importlib.util.spec_from_file_location('squid_snapshot_fixture', ADMIN / 'proxy-squid-admin.py')
sq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sq)


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class ConfigSnapshotTests(unittest.TestCase):
    def exercise(self, scenario):
        for module, attribute, reader in (
            (sq, 'SQUID_CONF', sq.read_current_config),
            (uf, 'CONFIG_PATH', uf.read_snapshot),
        ):
            with self.subTest(reader=reader.__name__), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'config'
                with patch.object(module, attribute, path):
                    scenario(path, reader, module.MAX_CONFIG_SIZE)

    @staticmethod
    def write(path, data=b'fixture\n'):
        path.write_bytes(data)
        path.chmod(0o644)

    def test_regular_file(self):
        def scenario(path, reader, limit):
            self.write(path)
            content, info = reader()
            self.assertEqual(content, b'fixture\n')
            self.assertEqual(info.st_ino, path.stat().st_ino)
            self.assertEqual(info.st_size, len(content))
        self.exercise(scenario)

    def test_fifo_rejected_without_blocking(self):
        def scenario(path, reader, limit):
            os.mkfifo(path, 0o644)
            def timed_out(*args):
                raise TimeoutError('Reader blocked on FIFO')
            previous = signal.signal(signal.SIGALRM, timed_out)
            signal.alarm(2)
            try:
                with self.assertRaises(ValueError):
                    reader()
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
        self.exercise(scenario)

    def test_hardlink_rejected(self):
        def scenario(path, reader, limit):
            self.write(path)
            os.link(path, path.with_name('alias'))
            with self.assertRaises(ValueError):
                reader()
        self.exercise(scenario)

    def test_symlink_rejected(self):
        def scenario(path, reader, limit):
            target = path.with_name('target')
            self.write(target)
            path.symlink_to(target)
            with self.assertRaises(OSError):
                reader()
        self.exercise(scenario)

    def test_wrong_mode_and_owner_rejected(self):
        def scenario(path, reader, limit):
            self.write(path)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                reader()
            path.chmod(0o644)
            os.chown(path, 65534, 0)
            with self.assertRaises(ValueError):
                reader()
        self.exercise(scenario)

    def test_size_limit(self):
        def scenario(path, reader, limit):
            self.write(path, b'x' * limit)
            self.assertEqual(len(reader()[0]), limit)
            self.write(path, b'x' * (limit + 1))
            with self.assertRaises(ValueError):
                reader()
        self.exercise(scenario)

    def test_replacement_with_identical_bytes_rejected(self):
        def scenario(path, reader, limit):
            self.write(path)
            replacement = path.with_name('replacement')
            self.write(replacement)
            real_stat = os.stat
            def replace_at_stat(candidate, *args, **kwargs):
                if candidate == path:
                    os.replace(replacement, path)
                return real_stat(candidate, *args, **kwargs)
            with patch.object(os, 'stat', side_effect=replace_at_stat):
                with self.assertRaises(ValueError):
                    reader()
        self.exercise(scenario)

    def test_inplace_change_rejected(self):
        def scenario(path, reader, limit):
            self.write(path)
            real_fstat = os.fstat
            calls = 0
            def mutate_at_fstat(fd):
                nonlocal calls
                calls += 1
                if calls == 2:
                    path.write_bytes(b'changed\n')
                    os.utime(path, ns=(1, 1))
                return real_fstat(fd)
            with patch.object(os, 'fstat', side_effect=mutate_at_fstat):
                with self.assertRaises(ValueError):
                    reader()
        self.exercise(scenario)
