"""Offline deletion contracts. No real daemon, service identity or production paths.

Filesystem tests use disposable directories and the current user. The privilege
transition and durable root-owned backup are tested separately from this suite.
"""
import contextlib
import hashlib
import importlib
import os
from pathlib import Path
import pwd
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager/admin'
NAME = 'Example_Delete'
SOURCE = b'example.com\n'
BINARY = b'synthetic compiled table'
CONFIG = b'# fixture config\n'
OP_ID = 'a' * 32
TEMP = '.proxy-delete-' + OP_ID
EVIDENCE = (hashlib.sha256(CONFIG).hexdigest(), 'fixture')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def info(inode=1):
    return types.SimpleNamespace(st_dev=1, st_ino=inode, st_size=12,
                                 st_mtime_ns=10, st_ctime_ns=20)


def snapshot(source=SOURCE, binary=BINARY, inode=2):
    return {'source': source, 'binary': binary, 'identity': (1, 10, 1, 11),
            'source_info': info(inode),
            'binary_info': info(3) if binary is not None else None}


class DeleteModuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real_lookup = pwd.getpwnam

        def lookup(name):
            if name == 'ufdb':
                return types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return real_lookup(name)

        # Keep production modules isolated from the other regression suites.
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]), \
                patch.object(pwd, 'getpwnam', side_effect=lookup):
            cls.delete = importlib.import_module('proxy_ufdb_blacklist_delete')
            cls.modules = {name: sys.modules[name] for name in (
                'proxy_ufdb_save', 'proxy_ufdb_blacklist_loaded',
                'proxy_ufdb_blacklist_update')}

    def stub(self, module, **values):
        stack = self.enterContext(contextlib.ExitStack())
        parent = Mock()
        for name, value in values.items():
            mock = stack.enter_context(patch.object(module, name, return_value=value))
            parent.attach_mock(mock, name)
        return parent


class DeletePreflightTests(DeleteModuleTests):
    def setUp(self):
        self.before = snapshot()
        self.m = self.stub(self.delete, pending_transaction=False,
                           confirm_inactive=EVIDENCE, read_local_snapshot=self.before)

    def run_preflight(self, name=NAME, sha=digest(SOURCE), compiled=digest(BINARY)):
        return self.delete.preflight_delete(name, sha, compiled)

    def test_invalid_name_and_hashes_rejected_before_journal(self):
        for name, sha, compiled in (('../escape', digest(SOURCE), digest(BINARY)),
                                    ('cache', digest(SOURCE), digest(BINARY)),
                                    (NAME, None, digest(BINARY)),
                                    (NAME, 'A' * 64, digest(BINARY)),
                                    (NAME, digest(SOURCE), 'bad')):
            with self.subTest(name=name, sha=sha, compiled=compiled), self.assertRaises(ValueError):
                self.run_preflight(name, sha, compiled)
        self.m.pending_transaction.assert_not_called()
        self.m.read_local_snapshot.assert_not_called()

    def test_pending_journal_blocks_state_check(self):
        self.m.pending_transaction.return_value = True
        with self.assertRaises(RuntimeError):
            self.run_preflight()
        self.m.confirm_inactive.assert_not_called()
        self.m.read_local_snapshot.assert_not_called()

    def test_unconfirmed_state_blocks_snapshot(self):
        self.m.confirm_inactive.side_effect = ValueError('loaded category')
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.m.read_local_snapshot.assert_not_called()

    def test_both_hashes_must_match(self):
        for sha, binary in (('0' * 64, digest(BINARY)), (digest(SOURCE), '0' * 64),
                            (digest(SOURCE), None)):
            with self.subTest(sha=sha, binary=binary), self.assertRaises(ValueError):
                self.run_preflight(sha=sha, compiled=binary)

    def test_empty_category_requires_absent_binary_hash(self):
        self.m.read_local_snapshot.return_value = snapshot(b'', None)
        self.assertEqual(self.run_preflight(sha=digest(b''), compiled=None),
                         (EVIDENCE, self.m.read_local_snapshot.return_value))
        with self.assertRaises(ValueError):
            self.run_preflight(sha=digest(b''), compiled=digest(BINARY))

    def test_revalidation_rejects_changed_state_or_file_identity(self):
        self.m.confirm_inactive.return_value = ('changed',)
        with self.assertRaises(RuntimeError):
            self.delete.revalidate_delete(NAME, EVIDENCE, self.before)
        self.m.read_local_snapshot.assert_not_called()
        self.m.confirm_inactive.return_value = EVIDENCE
        self.m.read_local_snapshot.return_value = snapshot(inode=99)
        with self.assertRaises(RuntimeError):
            self.delete.revalidate_delete(NAME, EVIDENCE, self.before)

    def test_preflight_and_revalidation_accept_matching_snapshot(self):
        self.assertEqual(self.run_preflight(), (EVIDENCE, self.before))
        self.assertIsNone(self.delete.revalidate_delete(NAME, EVIDENCE, self.before))


class ConfiguredEvidenceTests(DeleteModuleTests):
    def setUp(self):
        self.enterContext(patch.dict(sys.modules, self.modules))
        self.evidence = {'confirmed': True, 'config_sha256': digest(CONFIG),
                         'categories': [NAME, 'Other'], 'pid': 123,
                         'invocation_id': 'fixture', 'reload_started': 'fixture-time'}
        self.save = self.stub(self.modules['proxy_ufdb_save'], read_snapshot=(CONFIG, info()))
        self.update = self.stub(self.modules['proxy_ufdb_blacklist_update'],
                                _expected_reload_categories={NAME, 'Other'})
        self.loaded = self.stub(self.modules['proxy_ufdb_blacklist_loaded'],
                                confirm_loaded_categories=self.evidence)

    def test_category_must_be_configured(self):
        self.update._expected_reload_categories.return_value = {'Other'}
        with self.assertRaises(ValueError):
            self.delete.confirm_configured_state(NAME)
        self.loaded.confirm_loaded_categories.assert_not_called()

    def test_unconfirmed_or_mismatched_evidence_rejected(self):
        for changes in ({'confirmed': False}, {'confirmed': 1},
                        {'config_sha256': '0' * 64}, {'categories': [NAME]},
                        {'categories': [NAME, 'Other', 'Unexpected']}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.loaded.confirm_loaded_categories.return_value = dict(self.evidence, **changes)
                self.delete.confirm_configured_state(NAME)

    def test_config_replacement_detected_even_with_same_bytes(self):
        self.save.read_snapshot.side_effect = [(CONFIG, info()), (CONFIG, info(9))]
        with self.assertRaises(ValueError):
            self.delete.confirm_configured_state(NAME)

    def test_valid_evidence_contains_config_identity_and_categories(self):
        self.assertEqual(self.delete.confirm_configured_state(NAME),
                         (digest(CONFIG), 1, 1, 20, 10, 123, 'fixture',
                          'fixture-time', (NAME, 'Other')))


class FilesystemFixture(DeleteModuleTests):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix='proxy-delete-test-'))
        self.root = Path(tmp) / 'blacklists'
        self.root.mkdir()
        self.root.chmod(0o755)
        self.category = self.root / NAME
        self.category.mkdir()
        self.category.chmod(0o775)
        for filename, data in [('domains', SOURCE), ('domains.ufdb', BINARY)]:
            path = self.category / filename
            path.write_bytes(data)
            path.chmod(0o644)
        for attr, value in [('ROOT', self.root), ('UID', os.getuid()), ('GID', os.getgid())]:
            self.enterContext(patch.object(self.delete, attr, value))
        self.root_fd = os.open(self.root, self.delete.DIR_FLAGS)
        self.addCleanup(os.close, self.root_fd)
        self.directory_fd = os.open(self.category, self.delete.DIR_FLAGS)
        self.addCleanup(os.close, self.directory_fd)
        self.before = self.capture()

    def capture(self):
        root, category = self.root.stat(), self.category.stat()
        source = self.category / 'domains'
        binary = self.category / 'domains.ufdb'
        return {'source': source.read_bytes(), 'source_info': source.stat(),
                'binary': binary.read_bytes() if binary.exists() else None,
                'binary_info': binary.stat() if binary.exists() else None,
                'identity': (root.st_dev, root.st_ino, category.st_dev, category.st_ino)}


class DeleteFilesystemTests(FilesystemFixture):
    def test_directory_identity_and_permissions_checked(self):
        self.delete.verify_named_directory(self.root_fd, NAME, self.directory_fd, self.before)
        self.category.chmod(0o777)
        with self.assertRaises(RuntimeError):
            self.delete.verify_named_directory(self.root_fd, NAME, self.directory_fd, self.before)
        self.category.chmod(0o775)
        self.root.chmod(0o777)
        with self.assertRaises(RuntimeError):
            self.delete.verify_root(self.root_fd, self.before)

    def test_changed_source_or_extra_file_rejected(self):
        self.delete.verify_directory_pair(self.directory_fd, self.before)
        (self.category / 'extra').touch()
        with self.assertRaises(RuntimeError):
            self.delete.verify_directory_pair(self.directory_fd, self.before)
        (self.category / 'extra').unlink()
        (self.category / 'domains').write_bytes(b'other.example\n')
        with self.assertRaises(RuntimeError):
            self.delete.verify_directory_pair(self.directory_fd, self.before)

    def test_noreplace_collision_preserves_both_directories(self):
        destination = self.root / TEMP
        destination.mkdir()
        with self.assertRaises(FileExistsError):
            self.delete.rename_noreplace(self.root_fd, NAME, self.root_fd, TEMP)
        self.assertEqual((self.category / 'domains').read_bytes(), SOURCE)
        self.assertTrue(destination.is_dir())

    def test_move_and_remove_only_expected_files(self):
        # Execute filesystem operations as the current test user, not a forked worker.
        with patch.object(self.delete, 'run_as_ufdb', side_effect=lambda operation: operation()):
            self.delete.move_to_temporary(self.root_fd, self.directory_fd, NAME, TEMP, self.before)
            self.assertFalse(self.category.exists())
            self.assertEqual((self.root / TEMP / 'domains').read_bytes(), SOURCE)
            self.delete.remove_temporary(self.root_fd, self.directory_fd, TEMP, self.before)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_remove_refuses_unexpected_files_without_unlinking_pair(self):
        with patch.object(self.delete, 'run_as_ufdb', side_effect=lambda operation: operation()):
            self.delete.move_to_temporary(self.root_fd, self.directory_fd, NAME, TEMP, self.before)
            moved = self.root / TEMP
            (moved / 'extra').touch()
            with self.assertRaises(RuntimeError):
                self.delete.remove_temporary(self.root_fd, self.directory_fd, TEMP, self.before)
        self.assertEqual((moved / 'domains').read_bytes(), SOURCE)
        self.assertEqual((moved / 'domains.ufdb').read_bytes(), BINARY)


class DeleteOrchestratorTests(FilesystemFixture):
    def setUp(self):
        super().setUp()
        self.m = self.stub(self.delete, exclusive_lock=contextlib.nullcontext(),
                           pending_transaction=False, confirm_inactive=EVIDENCE,
                           confirm_configured_state=EVIDENCE, read_local_snapshot=self.before,
                           create_delete_backup={'operation_id': OP_ID, 'temporary_name': TEMP},
                           move_to_temporary=None, remove_temporary=None,
                           require_absent=None, archive_delete_backup='deleted-' + OP_ID)

    def run_delete(self, **kwargs):
        return self.delete.delete_local_blacklist(NAME, digest(SOURCE), digest(BINARY), **kwargs)

    def assert_failed_phase(self, result, phase, uncertain):
        self.assertFalse(result['ok'])
        self.assertFalse(result['deleted'])
        self.assertFalse(result['reload_executed'])
        self.assertEqual(result['phase'], phase)
        self.assertIs(result['status_uncertain'], uncertain)
        self.assertTrue(result['recovery_required'])
        self.m.archive_delete_backup.assert_not_called()

    def test_nonboolean_risk_confirmation_rejected_before_lock(self):
        for value in (None, 1, 'true'):
            with self.subTest(value=value):
                self.assertFalse(self.run_delete(confirm_configured=value)['ok'])
        self.m.exclusive_lock.assert_not_called()
        self.m.create_delete_backup.assert_not_called()

    def test_default_path_blocks_loaded_category(self):
        self.m.confirm_inactive.side_effect = ValueError('configured category')
        result = self.run_delete()
        self.assertFalse(result['ok'])
        self.assertFalse(result['status_uncertain'])
        self.m.confirm_configured_state.assert_not_called()
        self.m.create_delete_backup.assert_not_called()
        self.m.move_to_temporary.assert_not_called()

    def test_stale_hash_blocks_backup(self):
        result = self.delete.delete_local_blacklist(NAME, digest(SOURCE), '0' * 64)
        self.assertFalse(result['ok'])
        self.m.create_delete_backup.assert_not_called()
        self.m.move_to_temporary.assert_not_called()

    def test_pending_journal_blocks_backup(self):
        self.m.pending_transaction.return_value = True
        self.assertFalse(self.run_delete()['ok'])
        self.m.confirm_inactive.assert_not_called()
        self.m.create_delete_backup.assert_not_called()

    def test_backup_failure_prevents_move(self):
        self.m.create_delete_backup.side_effect = OSError('fixture backup failure')
        self.assert_failed_phase(self.run_delete(), 'backup', False)
        self.m.move_to_temporary.assert_not_called()
        self.m.remove_temporary.assert_not_called()

    def test_state_change_after_backup_prevents_move(self):
        self.m.confirm_inactive.side_effect = [EVIDENCE, ('changed',)]
        self.assert_failed_phase(self.run_delete(), 'revalidation', False)
        self.m.move_to_temporary.assert_not_called()
        self.m.remove_temporary.assert_not_called()

    def test_move_failure_reports_uncertainty(self):
        self.m.move_to_temporary.side_effect = OSError('fixture move failure')
        self.assert_failed_phase(self.run_delete(), 'move', True)
        self.m.remove_temporary.assert_not_called()
        self.m.move_to_temporary.assert_called_once()

    def test_state_change_after_move_prevents_removal(self):
        self.m.confirm_inactive.side_effect = [EVIDENCE, EVIDENCE, ('changed',)]
        self.assert_failed_phase(self.run_delete(), 'post_move', True)
        self.m.remove_temporary.assert_not_called()

    def test_remove_failure_preserves_recovery_state(self):
        self.m.remove_temporary.side_effect = OSError('fixture removal failure')
        self.assert_failed_phase(self.run_delete(), 'remove', True)
        self.m.remove_temporary.assert_called_once()

    def test_final_state_change_prevents_archive(self):
        self.m.confirm_inactive.side_effect = [EVIDENCE] * 3 + [('changed',)]
        self.assert_failed_phase(self.run_delete(), 'final_validation', True)
        self.m.remove_temporary.assert_called_once()

    def test_archive_failure_reports_uncertainty_without_retry(self):
        self.m.archive_delete_backup.side_effect = OSError('fixture archive failure')
        result = self.run_delete()
        self.assertFalse(result['ok'])
        self.assertEqual(result['phase'], 'archive')
        self.assertTrue(result['status_uncertain'])
        self.assertTrue(result['recovery_required'])
        self.assertFalse(result['reload_executed'])
        self.m.move_to_temporary.assert_called_once()
        self.m.remove_temporary.assert_called_once()
        self.m.archive_delete_backup.assert_called_once()

    def test_success_backup_before_move_remove_then_archive(self):
        result = self.run_delete()
        self.assertTrue(result['ok'])
        self.assertTrue(result['deleted'])
        self.assertTrue(result['backup_created'])
        self.assertFalse(result['configured'])
        self.assertFalse(result['configuration_cleanup_required'])
        self.assertFalse(result['applied'])
        self.assertFalse(result['reload_executed'])
        self.assertFalse(result['reload_required'])
        self.assertFalse(result['recovery_required'])
        self.assertEqual(result['backup_name'], 'deleted-' + OP_ID)
        self.assertEqual(result['sha256'], digest(SOURCE))
        self.assertEqual(result['compiled_sha256'], digest(BINARY))
        operations = [c[0] for c in self.m.mock_calls if c[0] in (
            'create_delete_backup', 'move_to_temporary', 'remove_temporary', 'archive_delete_backup')]
        self.assertEqual(operations, ['create_delete_backup', 'move_to_temporary',
                                      'remove_temporary', 'archive_delete_backup'])

    def test_explicit_configured_confirmation_records_cleanup_required(self):
        result = self.run_delete(confirm_configured=True)
        self.assertTrue(result['ok'])
        self.assertTrue(result['configured'])
        self.assertTrue(result['configuration_cleanup_required'])
        self.assertFalse(result['applied'])
        self.assertFalse(result['reload_executed'])
        self.assertFalse(result['reload_required'])
        self.m.confirm_inactive.assert_not_called()
        self.assertEqual(self.m.confirm_configured_state.call_count, 4)
        backed_up = self.m.create_delete_backup.call_args.args[2]
        self.assertIs(backed_up['configured_at_delete'], True)
        self.assertEqual(backed_up['config_sha256_at_delete'], EVIDENCE[0])
