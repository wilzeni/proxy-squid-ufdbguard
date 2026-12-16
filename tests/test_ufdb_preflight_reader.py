"""Preflight output reader regression using only disposable local files."""
import importlib.util
import os
from pathlib import Path
import pwd
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[1] / "proxy-manager/admin"


class PreflightReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lookup = pwd.getpwnam

        def account(name):
            if name == "ufdb":
                return SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return lookup(name)

        with patch.dict(sys.modules), patch.object(sys, "path", [str(ADMIN), *sys.path]), \
                patch.object(pwd, "getpwnam", side_effect=account):
            spec = importlib.util.spec_from_file_location(
                "preflight_reader_fixture", ADMIN / "proxy_ufdb_blacklist_preflight.py")
            cls.mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.mod)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.category = self.root / "Example_Fixture"
        self.category.mkdir()
        self.compiled = self.category / "domains.ufdb"
        self.source = self.category / "domains"
        self.enterContext(patch.object(self.mod, "ROOT", self.root))
        self.enterContext(patch.object(self.mod, "_check_blacklist_directory_acl"))

    def write(self, path, data=b"fixture", mode=0o644):
        path.write_bytes(data)
        path.chmod(mode)

    def reject_fifo(self, path, reader):
        os.mkfifo(path, 0o644)

        def timed_out(*args):
            raise TimeoutError("FIFO read blocked")

        old = signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(2)
        try:
            with self.assertRaises(ValueError):
                reader()
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)

    def test_regular_compiled_output(self):
        self.write(self.compiled)
        self.assertEqual(self.mod._read_compiled(self.compiled), b"fixture")

    def test_empty_and_oversized_compiled_output(self):
        for data in (b"", b"x" * (self.mod.LIMIT * 8 + 1)):
            with self.subTest(size=len(data)):
                self.write(self.compiled, data)
                with self.assertRaises(ValueError):
                    self.mod._read_compiled(self.compiled)

    def test_wrong_mode_and_identity(self):
        self.write(self.compiled, mode=0o666)
        with self.assertRaises(ValueError):
            self.mod._read_compiled(self.compiled)
        self.compiled.chmod(0o644)
        for field in ("UID", "GID"):
            with self.subTest(field=field), patch.object(self.mod, field, getattr(self.mod, field) + 1):
                with self.assertRaises(ValueError):
                    self.mod._read_compiled(self.compiled)

    def test_compiled_fifo(self):
        self.reject_fifo(self.compiled, lambda: self.mod._read_compiled(self.compiled))

    def test_compiled_symlink(self):
        self.write(self.source)
        self.compiled.symlink_to(self.source)
        with self.assertRaises(OSError):
            self.mod._read_compiled(self.compiled)

    def test_compiled_hardlink(self):
        self.write(self.source)
        os.link(self.source, self.compiled)
        with self.assertRaises(ValueError):
            self.mod._read_compiled(self.compiled)

    def test_compiled_replaced_before_final_path_check(self):
        self.write(self.compiled)
        replacement = self.category / "replacement"
        self.write(replacement, b"changed")
        real_stat = os.stat

        def replace_at_stat(path, *args, **kwargs):
            if path == self.compiled:
                os.replace(replacement, self.compiled)
            return real_stat(path, *args, **kwargs)

        with patch.object(self.mod.os, "stat", side_effect=replace_at_stat):
            with self.assertRaises(ValueError):
                self.mod._read_compiled(self.compiled)

    def test_source_fifo(self):
        self.reject_fifo(self.source, lambda: self.mod.read_domains(self.category.name))

    def test_source_hardlink(self):
        self.write(self.source)
        os.link(self.source, self.compiled)
        with self.assertRaises(ValueError):
            self.mod.read_domains(self.category.name)

    def test_regular_source(self):
        self.write(self.source)
        data, _ = self.mod.read_domains(self.category.name)
        self.assertEqual(data, b"fixture")
