"""Local recovery command orchestration; all live-service calls are mocked."""
import contextlib
import hashlib
import importlib.util
import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

MODULE = Path(__file__).resolve().parents[1] / 'proxy-manager/admin/proxy-ufdb-recover.py'
spec = importlib.util.spec_from_file_location('recovery_command', MODULE)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


def digest(value):
    return hashlib.sha256(value).hexdigest()


class RecoveryCommandTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name) / 'state'
        self.base.mkdir(mode=0o700)
        self.root = Path(temp.name) / 'blacklists'
        self.root.mkdir(mode=0o755)
        self.category = self.root / 'Example'
        self.category.mkdir(mode=0o775)
        self.category.chmod(0o775)
        self.events = []
        self.name = 'Example'
        self.source = b'example.com\n'
        self.binary = b'fixture compiled bytes'
        self.meta = {'name': self.name, 'source_sha256': digest(self.source),
                     'binary_sha256': digest(self.binary), 'source_uid': 65534,
                     'source_gid': 65534, 'source_mode': 0o644, 'binary_uid': 65534,
                     'binary_gid': 65534, 'binary_mode': 0o644}
        self.j = Mock()
        self.j._present.side_effect = lambda p: os.path.lexists(p)
        self.j.digest.side_effect = digest
        self.j.recover_transaction.side_effect = self.restore
        self.j.clear_transaction.side_effect = lambda base: self.events.append('clear')
        self.s = Mock()
        self.s.exclusive_lock.side_effect = self.lock
        self.s.read_snapshot.return_value = (b'configured data', 'version')
        self.s.same_version.return_value = True
        self.u = Mock(ROOT=self.root, JOURNAL_DIR=self.base, UID=65534, GID=65534)
        self.u._expected_reload_categories.return_value = {self.name}
        self.u._service_active.return_value = True
        self.u._reload_and_check.side_effect = self.reload
        self.local = Mock()
        self.local.confirm_inactive.return_value = ('stable evidence',)
        self.local.read_local_snapshot.return_value = {'source': self.source, 'binary': self.binary}
        self.delete = Mock()
        self.preflight = Mock()
        self.deps = SimpleNamespace(journal=self.j, update=self.u, save=self.s,
                                    local=self.local, deletion=self.delete, preflight=self.preflight)
        patcher = patch.object(cli, 'inspect_pending', return_value=('update', self.meta))
        self.inspect = patcher.start()
        self.addCleanup(patcher.stop)

    @contextlib.contextmanager
    def lock(self):
        self.events.append('lock')
        try:
            yield
        finally:
            self.events.append('unlock')

    def restore(self, base, root):
        self.events.append('restore')
        self.assertEqual(base, self.base)
        self.assertEqual(root, self.root)
        return {'ok': True, 'restored': True, 'category': self.name}

    def reload(self):
        self.events.append('reload')
        return {'confirmed': True}

    def run_action(self, *args):
        return cli.execute(cli.parser().parse_args(args), self.deps)

    def pending(self):
        (self.base / 'pending').mkdir(mode=0o700)

    def clearing(self):
        (self.base / 'clearing').mkdir(mode=0o700)

    def assert_no_mutation(self):
        self.j.recover_transaction.assert_not_called()
        self.j.clear_transaction.assert_not_called()
        self.u._reload_and_check.assert_not_called()
        self.delete.recover_delete.assert_not_called()

    def test_nonroot_rejected_before_import(self):
        with patch.object(cli.os, 'geteuid', return_value=1000), \
             patch.object(cli, 'load_dependencies') as load, \
             patch('sys.stderr', new=io.StringIO()):
            self.assertEqual(cli.main(['status']), 1)
        load.assert_not_called()

    def test_uninstalled_copy_rejected(self):
        with patch.object(cli.os, 'geteuid', return_value=0), \
             patch.object(cli.sys, 'flags', SimpleNamespace(isolated=1)):
            with self.assertRaisesRegex(RuntimeError, 'installed copy'):
                cli.check_installed_boundary()

    def test_mutations_require_confirmation(self):
        for args in [('restore-update', self.name), ('resume-clear',), ('recover-delete', 'a' * 32)]:
            with self.subTest(args=args), patch('sys.stderr', new=io.StringIO()):
                with self.assertRaises(SystemExit):
                    cli.parser().parse_args(args)
        self.assert_no_mutation()

    def test_status_idle_no_mutation(self):
        self.assertEqual(self.run_action('status'), {'ok': True, 'state': 'idle'})
        self.assertEqual(self.events, ['lock', 'unlock'])
        self.assert_no_mutation()

    def test_status_update_discloses_only_metadata(self):
        self.pending()
        result = self.run_action('status')
        self.assertEqual(result['state'], 'pending-update')
        self.assertEqual(result['source_sha256'], digest(self.source))
        self.assertEqual(set(result), {'ok', 'state', 'category', 'source_sha256', 'binary_sha256'})
        self.assert_no_mutation()

    def test_status_delete_operation_id(self):
        self.pending()
        self.inspect.return_value = ('delete', dict(self.meta, category=self.name, operation_id='a' * 32))
        result = self.run_action('status')
        self.assertEqual((result['state'], result['operation_id']), ('pending-delete', 'a' * 32))
        self.assert_no_mutation()

    def test_status_validates_clearing_without_cleanup(self):
        self.clearing()
        self.j._open_pending.side_effect = lambda base, name: os.open(base / name, os.O_RDONLY | os.O_DIRECTORY)
        self.assertEqual(self.run_action('status')['state'], 'clearing')
        self.j._remaining_clear_files.assert_called_once()
        self.assert_no_mutation()

    def test_configured_restore_reload_then_clear_under_lock(self):
        self.pending()
        result = self.run_action('restore-update', self.name, '--confirm')
        self.assertEqual(self.events, ['lock', 'restore', 'reload', 'clear', 'unlock'])
        self.assertTrue(result['reload_confirmed'])
        self.local.confirm_inactive.assert_not_called()

    def test_reload_failure_preserves_pending(self):
        self.pending()
        self.u._reload_and_check.side_effect = OSError('reload failed')
        with self.assertRaises(OSError):
            self.run_action('restore-update', self.name, '--confirm')
        self.j.clear_transaction.assert_not_called()
        self.u._reload_and_check.assert_called_once()
        self.assertTrue((self.base / 'pending').is_dir())

    def test_negative_reload_evidence_does_not_clear(self):
        self.pending()
        self.u._reload_and_check.side_effect = lambda: {'confirmed': False}
        with self.assertRaisesRegex(RuntimeError, 'Reload not confirmed'):
            self.run_action('restore-update', self.name, '--confirm')
        self.j.clear_transaction.assert_not_called()

    def test_inactive_configured_service_blocks_before_restore(self):
        self.pending()
        self.u._service_active.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'inactive'):
            self.run_action('restore-update', self.name, '--confirm')
        self.assert_no_mutation()

    def test_changed_config_after_restore_blocks_reload_and_clear(self):
        self.pending()
        self.s.read_snapshot.side_effect = [(b'configured data', 'v1'), (b'configured data', 'v1'), (b'changed', 'v2')]
        with self.assertRaisesRegex(RuntimeError, 'Configuration changed'):
            self.run_action('restore-update', self.name, '--confirm')
        self.j.recover_transaction.assert_called_once()
        self.u._reload_and_check.assert_not_called()
        self.j.clear_transaction.assert_not_called()

    def test_local_restore_verifies_pair_and_inactive_evidence_without_reload(self):
        self.pending()
        self.u._expected_reload_categories.return_value = {'Other'}
        result = self.run_action('restore-update', self.name, '--confirm')
        self.assertFalse(result['reload_executed'])
        self.assertEqual(self.events, ['lock', 'restore', 'clear', 'unlock'])
        self.assertEqual(self.local.confirm_inactive.call_count, 2)
        self.u._reload_and_check.assert_not_called()

    def test_local_changed_evidence_preserves_pending(self):
        self.pending()
        self.u._expected_reload_categories.return_value = {'Other'}
        self.local.confirm_inactive.side_effect = [('before',), ('after',)]
        with self.assertRaisesRegex(RuntimeError, 'Daemon evidence changed'):
            self.run_action('restore-update', self.name, '--confirm')
        self.j.clear_transaction.assert_not_called()
        self.u._reload_and_check.assert_not_called()

    def test_local_pair_hash_mismatch_preserves_pending(self):
        self.pending()
        self.u._expected_reload_categories.return_value = {'Other'}
        self.local.read_local_snapshot.return_value = {'source': b'bad', 'binary': self.binary}
        with self.assertRaisesRegex(RuntimeError, 'pair differs'):
            self.run_action('restore-update', self.name, '--confirm')
        self.j.clear_transaction.assert_not_called()

    def test_wrong_category_or_delete_journal_refused(self):
        self.pending()
        with self.assertRaisesRegex(RuntimeError, 'does not match'):
            self.run_action('restore-update', 'Other', '--confirm')
        self.inspect.return_value = ('delete', dict(self.meta, category=self.name))
        with self.assertRaisesRegex(RuntimeError, 'does not match'):
            self.run_action('restore-update', self.name, '--confirm')
        self.assert_no_mutation()

    def test_symlink_category_refused(self):
        self.pending()
        self.category.rmdir()
        self.category.symlink_to(self.base, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'Unsafe blacklist directory'):
            self.run_action('restore-update', self.name, '--confirm')
        self.assert_no_mutation()

    def test_unsafe_backup_mode_refused(self):
        self.pending()
        self.meta['source_mode'] = 0o777
        with self.assertRaisesRegex(RuntimeError, 'outside recovery policy'):
            self.run_action('restore-update', self.name, '--confirm')
        self.assert_no_mutation()

    def test_clear_cannot_discard_pending(self):
        self.pending()
        with self.assertRaisesRegex(RuntimeError, 'must not be discarded'):
            self.run_action('resume-clear', '--confirm')
        self.assert_no_mutation()

    def test_clearing_can_resume_without_restore_or_reload(self):
        self.clearing()
        with self.assertRaisesRegex(RuntimeError, 'No recoverable'):
            self.run_action('restore-update', self.name, '--confirm')
        result = self.run_action('resume-clear', '--confirm')
        self.assertTrue(result['resumed'])
        self.j.clear_transaction.assert_called_once_with(self.base)
        self.j.recover_transaction.assert_not_called()
        self.u._reload_and_check.assert_not_called()

    def test_idle_clear_retries_parent_sync(self):
        self.assertFalse(self.run_action('resume-clear', '--confirm')['resumed'])
        self.j.clear_transaction.assert_called_once_with(self.base)
        self.assertEqual(self.events, ['lock', 'clear', 'unlock'])

    def test_conflicting_states_fail_closed(self):
        self.pending()
        self.clearing()
        for args in [('status',), ('resume-clear', '--confirm'), ('restore-update', self.name, '--confirm')]:
            with self.assertRaisesRegex(RuntimeError, 'Conflicting journal states'):
                self.run_action(*args)
        self.assert_no_mutation()

    def test_delete_delegates_to_existing_internal_lock(self):
        self.delete.recover_delete.return_value = {'ok': True}
        self.assertTrue(self.run_action('recover-delete', 'a' * 32, '--confirm')['ok'])
        self.delete.recover_delete.assert_called_once_with('a' * 32, confirm=True)
        self.s.exclusive_lock.assert_not_called()

    def test_invalid_identifiers_rejected_before_lock(self):
        for args in [('restore-update', '../bad', '--confirm'), ('recover-delete', 'bad', '--confirm')]:
            with self.assertRaises(RuntimeError):
                self.run_action(*args)
        self.s.exclusive_lock.assert_not_called()
        self.assert_no_mutation()
