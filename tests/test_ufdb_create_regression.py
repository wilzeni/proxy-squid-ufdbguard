"""Regression tests for local blacklist creation, without real daemon or root."""
import contextlib
import hashlib
import importlib
import os
from pathlib import Path
import pwd
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager/admin'
NAME = 'Example_New'
SOURCE = b'# comment\nexample.com\nexample.org\n'
BINARY = b'synthetic table, not a native UFDB file'
CONFIG = b'# test configuration\n'


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CreateModuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real_lookup = pwd.getpwnam

        def lookup(name):
            if name == 'ufdb':
                return types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return real_lookup(name)

        # Import the actual production modules with a disposable service identity.
        # Restore module cache and search path to avoid contaminating other tests.
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]), \
                patch.object(pwd, 'getpwnam', side_effect=lookup):
            cls.create = importlib.import_module('proxy_ufdb_blacklist_create')


class PreparationTests(CreateModuleTests):
    def test_valid_names_and_length_boundary(self):
        for name in ('_local', 'Example-Blocklist_1', 'A' * 64):
            with self.subTest(name=name):
                self.assertEqual(self.create.validate_name(name), name)

    def test_invalid_and_reserved_names(self):
        for name in ('', '1name', '../escape', '/tmp/list', 'a/b', 'a\\b', 'a.b',
                     'a\n', 'a\x00', 'éxample', 'A' * 65, None, 1,
                     'checked', 'UNRESOLVED', 'Error', 'LICENSE-STATUS', 'Cache'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.create.validate_name(name)

    def test_empty_creation_does_not_compile(self):
        with patch.object(self.create, '_compile_temp') as compiler:
            self.assertEqual(self.create.prepare_blacklist(NAME, ''), (b'', b'', ''))
            compiler.assert_not_called()

    def test_invalid_content_does_not_compile(self):
        with patch.object(self.create, '_compile_temp') as compiler:
            for content in (None, b'example.com', '# comment\n', 'localhost',
                            'example.com\r\n', 'example.com\x00', 'https://u:p@example.com'):
                with self.subTest(content=content), self.assertRaises(ValueError):
                    self.create.prepare_blacklist(NAME, content)
            compiler.assert_not_called()

    def test_valid_content_uses_original_bytes(self):
        with patch.object(self.create, '_compile_temp', return_value=(BINARY, 'notice')) as compiler:
            self.assertEqual(self.create.prepare_blacklist(NAME, SOURCE.decode()),
                             (SOURCE, BINARY, 'notice'))
            compiler.assert_called_once_with(NAME, SOURCE)


class CreationFilesystemTests(CreateModuleTests):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='proxy-create-test-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'blacklists'
        self.root.mkdir(mode=0o755)
        self.root.chmod(0o755)
        for attr, value in [('ROOT', self.root), ('UID', os.getuid()), ('GID', os.getgid())]:
            p = patch.object(self.create, attr, value)
            p.start()
            self.addCleanup(p.stop)

    def make_category(self, source=SOURCE, binary=BINARY):
        category = self.root / NAME
        category.mkdir()
        category.chmod(0o775)
        for name, data in [('domains', source), ('domains.ufdb', binary)]:
            if name == 'domains.ufdb' and not data:
                continue
            path = category / name
            path.write_bytes(data)
            path.chmod(0o644)
        return category

    def test_config_reference_is_case_insensitive(self):
        with self.assertRaises(FileExistsError):
            self.create.check_available_name(NAME, b'category example_new { }\n')
        self.create.check_available_name(NAME, b'category Example_New_Suffix { }\n')

    def test_existing_entry_is_case_insensitive(self):
        (self.root / NAME.lower()).write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            self.create.check_available_name(NAME, CONFIG)
        self.assertEqual((self.root / NAME.lower()).read_bytes(), b'keep')

    def test_root_mode_and_symlink_rejected(self):
        self.root.chmod(0o777)
        with self.assertRaises(ValueError):
            self.create.check_available_name(NAME, CONFIG)
        self.root.chmod(0o755)
        link = self.root.parent / 'link'
        link.symlink_to(self.root, target_is_directory=True)
        with patch.object(self.create, 'ROOT', link), self.assertRaises(OSError):
            self.create.check_available_name(NAME, CONFIG)

    def test_verify_nonempty_and_empty_publication(self):
        folder = self.make_category()
        self.create.verify_new_blacklist(NAME, SOURCE, BINARY)
        (folder / 'domains').write_bytes(b'')
        (folder / 'domains.ufdb').unlink()
        self.create.verify_new_blacklist(NAME, b'', b'')

    def test_verify_rejects_changed_bytes_and_extra_file(self):
        folder = self.make_category()
        (folder / 'domains').write_bytes(b'x' * len(SOURCE))
        with self.assertRaises(ValueError):
            self.create.verify_new_blacklist(NAME, SOURCE, BINARY)
        (folder / 'domains').write_bytes(SOURCE)
        (folder / 'unexpected').touch()
        with self.assertRaises(ValueError):
            self.create.verify_new_blacklist(NAME, SOURCE, BINARY)

    def test_verify_rejects_mode_hardlink_and_symlink(self):
        folder = self.make_category()
        source = folder / 'domains'
        source.chmod(0o666)
        with self.assertRaises(ValueError):
            self.create.verify_new_blacklist(NAME, SOURCE, BINARY)
        source.chmod(0o644)
        other = self.root / 'other'
        os.link(source, other)
        with self.assertRaises(ValueError):
            self.create.verify_new_blacklist(NAME, SOURCE, BINARY)
        source.unlink()
        source.symlink_to(other)
        with self.assertRaises(OSError):
            self.create.verify_new_blacklist(NAME, SOURCE, BINARY)
        self.assertEqual(other.read_bytes(), SOURCE)

    def test_worker_contract_without_launching_worker(self):
        def run(args, **kwargs):
            self.assertEqual(args[:4], ['/usr/bin/python3', '-B', '-c', self.create.WORKER])
            self.assertEqual(args[-1], NAME)
            fd = int(args[-2])
            self.assertEqual(kwargs['pass_fds'], (fd,))
            self.assertEqual(os.fstat(fd).st_ino, self.root.stat().st_ino)
            self.assertEqual(kwargs['input'], struct.pack('!Q', len(SOURCE)) + SOURCE + BINARY)
            self.assertEqual((kwargs['user'], kwargs['group']), (os.getuid(), os.getgid()))
            self.assertEqual(kwargs['extra_groups'], [])
            self.assertEqual(kwargs['timeout'], 20)
            return subprocess.CompletedProcess(args, 0)

        with patch.object(self.create.subprocess, 'run', side_effect=run) as worker:
            self.create.publish_new(self.root, NAME, SOURCE, BINARY)
            worker.assert_called_once()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_worker_failure_mapping(self):
        for code, error in ((10, FileExistsError), (1, RuntimeError)):
            with self.subTest(code=code), patch.object(self.create.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], code)), self.assertRaises(error):
                self.create.publish_new(self.root, NAME, SOURCE, BINARY)


class CreationOrchestratorTests(CreateModuleTests):
    def setUp(self):
        # Mock every external boundary before invoking the real orchestrator.
        self.info = types.SimpleNamespace(st_dev=1, st_ino=2, st_size=len(CONFIG),
                                          st_mtime_ns=3, st_ctime_ns=4)
        self.evidence = (digest(CONFIG), 'daemon-state')
        self.confirm = Mock(return_value=self.evidence)
        local = types.ModuleType('proxy_ufdb_blacklist_local')
        local.confirm_inactive = self.confirm
        p = patch.dict(sys.modules, {local.__name__: local})
        p.start()
        self.addCleanup(p.stop)
        mocks = {'exclusive_lock': Mock(side_effect=contextlib.nullcontext),
                 'pending_transaction': Mock(return_value=False),
                 'read_snapshot': Mock(return_value=(CONFIG, self.info)),
                 'check_available_name': Mock(),
                 'prepare_blacklist': Mock(return_value=(SOURCE, BINARY, 'notice')),
                 'publish_new': Mock(), 'verify_new_blacklist': Mock()}
        for attr, mock in mocks.items():
            p = patch.object(self.create, attr, mock)
            p.start()
            self.addCleanup(p.stop)
            setattr(self, attr, mock)

    def call(self, name=NAME, content=SOURCE.decode()):
        return self.create.create_local_blacklist(name, content)

    def assert_rejected_before_publication(self, result):
        self.assertIs(result['ok'], False)
        self.assertIs(result['created'], False)
        self.assertIs(result['applied'], False)
        self.publish_new.assert_not_called()
        self.verify_new_blacklist.assert_not_called()

    def assert_uncertain(self, result):
        self.assertIs(result['ok'], False)
        self.assertIsNone(result['created'])
        self.assertIs(result['applied'], False)
        self.assertIs(result['status_uncertain'], True)
        self.assertIs(result['retry_allowed'], False)
        self.publish_new.assert_called_once()

    def test_invalid_request_never_locks(self):
        for name, content in (('../escape', ''), (NAME, None)):
            with self.subTest(name=name, content=content):
                self.assert_rejected_before_publication(self.call(name, content))
        self.exclusive_lock.assert_not_called()

    def test_pending_or_unreadable_journal_blocks_creation(self):
        for error in (None, OSError('journal unavailable')):
            with self.subTest(error=error):
                self.pending_transaction.return_value = True
                self.pending_transaction.side_effect = error
                result = self.call()
                self.assert_rejected_before_publication(result)
                self.assertIs(result['recovery_required'], True)
                self.assertIs(result['retry_allowed'], False)
        self.read_snapshot.assert_not_called()
        self.prepare_blacklist.assert_not_called()

    def test_name_conflict_blocks_preparation(self):
        self.check_available_name.side_effect = FileExistsError('already exists')
        result = self.call()
        self.assert_rejected_before_publication(result)
        self.assertIs(result['conflict'], True)
        self.assertIs(result['retry_allowed'], False)
        self.prepare_blacklist.assert_not_called()

    def test_inactive_evidence_must_match_config(self):
        self.confirm.return_value = ('0' * 64, 'daemon-state')
        result = self.call()
        self.assert_rejected_before_publication(result)
        self.assertIs(result['conflict'], True)
        self.prepare_blacklist.assert_not_called()

    def test_config_change_during_preparation_blocks_publication(self):
        self.read_snapshot.side_effect = [(CONFIG, self.info), (CONFIG + b'# changed\n', self.info)]
        result = self.call()
        self.assert_rejected_before_publication(result)
        self.assertIs(result['conflict'], True)

    def test_daemon_change_during_preparation_blocks_publication(self):
        self.confirm.side_effect = [self.evidence, (digest(CONFIG), 'changed')]
        result = self.call()
        self.assert_rejected_before_publication(result)
        self.assertIs(result['conflict'], True)

    def test_compiler_failure_blocks_publication(self):
        self.prepare_blacklist.side_effect = ValueError('invalid compilation')
        self.assert_rejected_before_publication(self.call())

    def test_worker_collision_returns_conflict_not_uncertainty(self):
        self.publish_new.side_effect = FileExistsError('collision')
        result = self.call()
        self.assertIs(result['created'], False)
        self.assertIs(result['conflict'], True)
        self.assertIs(result['retry_allowed'], False)
        self.verify_new_blacklist.assert_not_called()

    def test_worker_error_reports_uncertainty(self):
        self.publish_new.side_effect = subprocess.TimeoutExpired('worker', 20)
        self.assert_uncertain(self.call())
        self.verify_new_blacklist.assert_not_called()

    def test_verification_failure_reports_uncertainty(self):
        self.verify_new_blacklist.side_effect = ValueError('different bytes')
        self.assert_uncertain(self.call())

    def test_daemon_change_after_publication_reports_uncertainty(self):
        self.confirm.side_effect = [self.evidence, self.evidence, (digest(CONFIG), 'changed')]
        self.assert_uncertain(self.call())
        self.verify_new_blacklist.assert_called_once_with(NAME, SOURCE, BINARY)

    def test_config_change_after_publication_reports_uncertainty(self):
        self.read_snapshot.side_effect = [(CONFIG, self.info), (CONFIG, self.info),
                                          (CONFIG + b'# changed\n', self.info)]
        self.assert_uncertain(self.call())

    def test_success_reports_hashes_and_no_reload(self):
        result = self.call()
        self.assertIs(result['ok'], True)
        self.assertIs(result['created'], True)
        for key in ('configured', 'applied', 'reload_executed'):
            self.assertIs(result[key], False)
        self.assertIs(result['compiled'], True)
        self.assertEqual(result['domains_count'], 2)
        self.assertEqual(result['sha256'], digest(SOURCE))
        self.assertEqual(result['compiled_sha256'], digest(BINARY))
        self.assertEqual(result['category'], NAME)
        self.publish_new.assert_called_once_with(self.create.ROOT, NAME, SOURCE, BINARY)
        self.verify_new_blacklist.assert_called_once_with(NAME, SOURCE, BINARY)

    def test_empty_creation_reports_no_compiled_table(self):
        self.prepare_blacklist.return_value = (b'', b'', '')
        result = self.call(content='')
        self.assertIs(result['created'], True)
        self.assertIs(result['compiled'], False)
        self.assertIsNone(result['compiled_sha256'])
        self.assertEqual(result['domains_count'], 0)
        self.assertEqual(result['sha256'], digest(b''))
        self.assertIs(result['reload_executed'], False)
        self.publish_new.assert_called_once_with(self.create.ROOT, NAME, b'', b'')


if __name__ == '__main__':
    unittest.main()
