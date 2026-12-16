"""Exercise compiler-output validation through the actual compile entrypoint."""
import importlib
import os
from pathlib import Path
import pwd
import signal
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager/admin'


class CompileReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lookup = pwd.getpwnam

        def account(name):
            if name == 'ufdb':
                return SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return lookup(name)

        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]), \
                patch.object(pwd, 'getpwnam', side_effect=account):
            cls.mod = importlib.import_module('proxy_ufdb_blacklist_update')

    def setUp(self):
        # Keep all real I/O in a caller-owned temporary directory. Simulate only
        # the root chown and native compiler, never run the real ufdbGenTable.
        self.chown = self.enterContext(patch.object(self.mod.os, 'chown'))
        self.fchown = self.enterContext(patch.object(self.mod.os, 'fchown'))
        self.enterContext(patch.object(self.mod, 'UID', os.getuid()))
        self.enterContext(patch.object(self.mod, 'GID', os.getgid()))
        self.enterContext(patch.dict(self.mod._read_compiled.__globals__,
                                    UID=os.getuid(), GID=os.getgid()))
        self.enterContext(patch.object(self.mod, '_classify_compiler_output',
                                      return_value='fixture notice'))

    def compile(self, write_output):
        def compiler(args, **kwargs):
            self.assertEqual(args[0], self.mod.GEN)
            self.assertEqual(kwargs['user'], os.getuid())
            self.assertEqual(kwargs['group'], os.getgid())
            self.assertEqual(kwargs['extra_groups'], [])
            self.assertFalse(kwargs.get('shell', False))
            source = Path(args[args.index('-d') + 1])
            output = Path(args[args.index('-o') + 1])
            self.assertEqual(source.read_bytes(), b'example.test\n')
            self.assertEqual(output.parent, source.parent / 'output')
            self.assertEqual(stat.S_IMODE(source.parent.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(output.parent.stat().st_mode), 0o730)
            self.chown.assert_any_call(source.parent, 0, os.getgid())
            self.chown.assert_any_call(output.parent, 0, os.getgid())
            self.fchown.assert_called_once()
            self.assertEqual(self.fchown.call_args.args[1:], (0, os.getgid()))
            write_output(source, output)
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        with patch.object(self.mod.subprocess, 'run', side_effect=compiler):
            return self.mod._compile_temp('Example_Fixture', b'example.test\n')

    def test_regular_output(self):
        def write(source, output):
            output.write_bytes(b'fixture table')
            output.chmod(0o644)
        self.assertEqual(self.compile(write), (b'fixture table', 'fixture notice'))

    def test_hardlinked_output(self):
        with self.assertRaises(ValueError):
            self.compile(os.link)

    def test_fifo_output(self):
        def timed_out(*args):
            raise TimeoutError('compiler output reader blocked')
        previous = signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(2)
        try:
            with self.assertRaises(ValueError):
                self.compile(lambda source, output: os.mkfifo(output, 0o644))
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)

    def test_wrong_mode_output(self):
        def write(source, output):
            output.write_bytes(b'fixture table')
            output.chmod(0o666)
        with self.assertRaises(ValueError):
            self.compile(write)

    def test_replaced_output(self):
        real_stat = os.stat

        def write(source, output):
            output.write_bytes(b'fixture table')
            output.chmod(0o644)
            replacement = output.with_name('replacement')
            replacement.write_bytes(b'changed')
            replacement.chmod(0o644)

        def replace_at_stat(path, *args, **kwargs):
            if isinstance(path, Path) and path.name == 'domains.ufdb':
                replacement = path.with_name('replacement')
                os.replace(replacement, path)
            return real_stat(path, *args, **kwargs)

        with patch.object(self.mod.os, 'stat', side_effect=replace_at_stat):
            with self.assertRaises(ValueError):
                self.compile(write)


if __name__ == '__main__':
    unittest.main()
