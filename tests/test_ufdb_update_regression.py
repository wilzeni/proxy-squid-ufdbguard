"""Offline regression contracts for local and configured blacklist updates.

All administrative side effects are mocked; no daemon, journal or root needed.
"""
import contextlib
import hashlib
import importlib
import os
from pathlib import Path
import pwd
import subprocess
import sys
import types
import unittest
from unittest.mock import Mock, patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager/admin'
NAME = 'Example_Update'
OLD = b'example.com\n'
NEW = b'# comment\nexample.org\n'
OLD_BINARY = b'synthetic old table'
NEW_BINARY = b'synthetic new table'
CONFIG = b'# fixture config\n'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def info(inode=1):
    return types.SimpleNamespace(st_dev=1, st_ino=inode, st_size=12,
                                 st_mtime_ns=10, st_ctime_ns=20)


def snapshot(source=OLD, binary=OLD_BINARY, inode=2):
    return {'source': source, 'binary': binary, 'identity': (1, 10, 1, 11),
            'source_info': info(inode), 'binary_info': info(3) if binary is not None else None}


class ModuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real_lookup = pwd.getpwnam

        def lookup(name):
            if name == 'ufdb':
                return types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            return real_lookup(name)

        # Same isolated import strategy as the creation regression suite.
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]), \
                patch.object(pwd, 'getpwnam', side_effect=lookup):
            cls.local = importlib.import_module('proxy_ufdb_blacklist_local')
            cls.configured = importlib.import_module('proxy_ufdb_blacklist_update')

    def stub(self, module, **values):
        stack = self.enterContext(contextlib.ExitStack())
        parent = Mock()
        for name, value in values.items():
            mock = stack.enter_context(patch.object(module, name, return_value=value))
            parent.attach_mock(mock, name)
        return parent


class InactiveEvidenceTests(ModuleTests):
    def setUp(self):
        self.evidence = {'confirmed': True, 'config_sha256': digest(CONFIG),
                         'categories': ['Another'], 'pid': 123,
                         'invocation_id': 'fixture', 'reload_started': 'fixture-time'}
        self.m = self.stub(self.local, read_snapshot=(CONFIG, info()),
                           confirm_loaded_categories=self.evidence)

    def test_config_reference_blocks_daemon_check(self):
        self.m.read_snapshot.return_value = (b'category example_update { }', info())
        with self.assertRaises(ValueError):
            self.local.confirm_inactive(NAME)
        self.m.confirm_loaded_categories.assert_not_called()

    def test_unconfirmed_loaded_or_mismatched_evidence_rejected(self):
        for changes in ({'confirmed': False}, {'confirmed': 1},
                        {'categories': [NAME.lower()]}, {'config_sha256': '0' * 64}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.m.confirm_loaded_categories.return_value = dict(self.evidence, **changes)
                self.local.confirm_inactive(NAME)

    def test_config_replacement_rejected_even_with_same_bytes(self):
        self.m.read_snapshot.side_effect = [(CONFIG, info()), (CONFIG, info(9))]
        with self.assertRaises(ValueError):
            self.local.confirm_inactive(NAME)

    def test_confirmed_evidence_contains_identity(self):
        self.assertEqual(self.local.confirm_inactive(NAME),
                         (digest(CONFIG), 1, 1, 20, 10, 123, 'fixture', 'fixture-time', ('Another',)))


class LocalUpdateTests(ModuleTests):
    def setUp(self):
        self.before = snapshot()
        self.after = snapshot(NEW, NEW_BINARY, 8)
        self.m = self.stub(self.local, exclusive_lock=contextlib.nullcontext(),
                           pending_transaction=False, confirm_inactive=('fixture',),
                           read_local_snapshot=self.before,
                           prepare_blacklist=(NEW, NEW_BINARY, 'notice'),
                           begin_transaction=None, publish_local_pair={'ok': True},
                           clear_transaction=None)
        self.m.read_local_snapshot.side_effect = [self.before] * 3 + [self.after]

    def run_update(self, content=NEW.decode(), sha=digest(OLD), name=NAME):
        return self.local.update_local_blacklist(name, content, sha)

    def assert_no_publication(self):
        self.m.begin_transaction.assert_not_called()
        self.m.publish_local_pair.assert_not_called()
        self.m.clear_transaction.assert_not_called()

    def assert_uncertain(self, result):
        self.assertFalse(result['ok'])
        self.assertIsNone(result['saved'])
        self.assertTrue(result['status_uncertain'])
        self.assertTrue(result['recovery_required'])
        self.assertFalse(result['retry_allowed'])
        self.assertFalse(result['reload_executed'])
        self.m.clear_transaction.assert_not_called()

    def test_invalid_request_never_locks(self):
        for name, content, sha in (('../bad', NEW.decode(), digest(OLD)),
                                   (NAME, None, digest(OLD)), (NAME, NEW.decode(), 'invalid')):
            with self.subTest(name=name, sha=sha):
                self.assertFalse(self.run_update(content, sha, name)['ok'])
        self.m.exclusive_lock.assert_not_called()
        self.assert_no_publication()

    def test_pending_or_unreadable_journal_blocks_update(self):
        self.m.pending_transaction.return_value = True
        for failure in (None, OSError('fixture')):
            self.m.pending_transaction.side_effect = failure
            result = self.run_update()
            self.assertFalse(result['ok'])
            self.assertTrue(result['recovery_required'])
            self.assertFalse(result['retry_allowed'])
        self.m.confirm_inactive.assert_not_called()
        self.assert_no_publication()

    def test_stale_hash_and_unchanged_source_do_not_write(self):
        result = self.run_update(sha='0' * 64)
        self.assertFalse(result['ok'])
        self.assertTrue(result['conflict'])
        result = self.run_update(OLD.decode())
        self.assertTrue(result['ok'])
        self.assertTrue(result['unchanged'])
        self.assertFalse(result['saved'])
        self.m.prepare_blacklist.assert_not_called()
        self.assert_no_publication()

    def test_compiler_failure_does_not_begin_journal(self):
        self.m.prepare_blacklist.side_effect = ValueError('fixture')
        self.assertFalse(self.run_update()['ok'])
        self.assert_no_publication()

    def test_daemon_change_during_prepare_blocks_publication(self):
        self.m.confirm_inactive.side_effect = [('fixture',), ('changed',)]
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['conflict'])
        self.assert_no_publication()

    def test_snapshot_replacement_during_prepare_blocks_publication(self):
        self.m.read_local_snapshot.side_effect = [self.before, snapshot(inode=9)]
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['conflict'])
        self.assert_no_publication()

    def test_journal_failure_blocks_publication(self):
        self.m.begin_transaction.side_effect = OSError('fixture')
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['recovery_required'])
        self.assertFalse(result['retry_allowed'])
        self.m.publish_local_pair.assert_not_called()
        self.m.clear_transaction.assert_not_called()

    def test_change_after_journal_preserves_recovery_state(self):
        self.m.confirm_inactive.side_effect = [('fixture',)] * 2 + [('changed',)]
        self.assert_uncertain(self.run_update())
        self.m.begin_transaction.assert_called_once()
        self.m.publish_local_pair.assert_not_called()

    def test_failed_publication_preserves_journal(self):
        self.m.publish_local_pair.return_value = {'ok': False}
        self.assert_uncertain(self.run_update())
        self.m.begin_transaction.assert_called_once()

    def test_post_publication_mismatch_preserves_journal(self):
        self.m.read_local_snapshot.side_effect = [self.before] * 4
        self.assert_uncertain(self.run_update())
        self.m.publish_local_pair.assert_called_once()

    def test_clear_failure_reports_saved_but_recovery_required(self):
        self.m.clear_transaction.side_effect = OSError('fixture')
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['saved'])
        self.assertTrue(result['recovery_required'])
        self.assertFalse(result['retry_allowed'])
        self.assertEqual(result['sha256'], digest(NEW))
        self.assertFalse(result['reload_executed'])

    def test_success_journals_before_publish_and_clears_after(self):
        result = self.run_update()
        self.assertTrue(result['ok'])
        self.assertTrue(result['saved'])
        self.assertTrue(result['compiled'])
        for field in ('applied', 'configured', 'reload_executed', 'reload_required'):
            self.assertFalse(result[field])
        self.assertEqual(result['sha256'], digest(NEW))
        self.assertEqual(result['compiled_sha256'], digest(NEW_BINARY))
        self.assertEqual(result['domains_count'], 1)
        self.m.begin_transaction.assert_called_once_with(self.local.JOURNAL_DIR,
            self.local.ROOT / NAME, digest(OLD), allow_missing_binary=True)
        self.m.publish_local_pair.assert_called_once_with(self.local.ROOT, NAME, NEW,
            NEW_BINARY, digest(OLD), digest(OLD_BINARY), self.local.UID, self.local.GID)
        names = [c[0] for c in self.m.mock_calls]
        self.assertLess(names.index('begin_transaction'), names.index('publish_local_pair'))
        self.assertLess(names.index('publish_local_pair'), names.index('clear_transaction'))

    def test_empty_update_passes_absent_binary(self):
        self.m.prepare_blacklist.return_value = (b'', b'', '')
        self.m.read_local_snapshot.side_effect = [self.before] * 3 + [snapshot(b'', None, 8)]
        result = self.run_update('')
        self.assertTrue(result['ok'])
        self.assertFalse(result['compiled'])
        self.assertIsNone(result['compiled_sha256'])
        self.assertEqual(result['domains_count'], 0)
        self.m.publish_local_pair.assert_called_once_with(self.local.ROOT, NAME, b'', None,
            digest(OLD), digest(OLD_BINARY), self.local.UID, self.local.GID)


class ConfiguredUpdateTests(ModuleTests):
    def setUp(self):
        self.old_pair = (OLD, info(2), OLD_BINARY, info(3))
        self.m = self.stub(self.configured, exclusive_lock=contextlib.nullcontext(),
            pending_transaction=False, read_snapshot=(CONFIG, info()),
            require_configured_tables=None, verify_configured_content='token',
            permitted_category=True, _safe_source_and_binary=self.old_pair,
            _service_active=True, _compile_temp=(NEW_BINARY, 'notice'),
            recheck_configured_content=None, begin_transaction=None,
            publish_pair={'ok': True}, _reload_and_check={'warnings': []},
            recover_transaction={'restored': True}, clear_transaction=None)

    def run_update(self, content=NEW.decode(), sha=digest(OLD), name=NAME):
        return self.configured.update_existing_blacklist(name, content, sha)

    def assert_no_publication(self):
        for name in ('begin_transaction', 'publish_pair', '_reload_and_check',
                     'recover_transaction', 'clear_transaction'):
            getattr(self.m, name).assert_not_called()

    def test_invalid_request_rejected_before_lock(self):
        for name, content, sha in (('../bad', NEW.decode(), digest(OLD)),
                                   (NAME, '', digest(OLD)), (NAME, NEW.decode(), 'bad')):
            with self.subTest(name=name, content=content, sha=sha):
                self.assertFalse(self.run_update(content, sha, name)['ok'])
        self.m.exclusive_lock.assert_not_called()
        self.assert_no_publication()

    def test_pending_journal_blocks_update(self):
        self.m.pending_transaction.return_value = True
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['recovery_required'])
        self.m.read_snapshot.assert_not_called()
        self.assert_no_publication()

    def test_unapproved_category_blocks_update(self):
        self.m.permitted_category.return_value = False
        self.assertFalse(self.run_update()['ok'])
        self.m._safe_source_and_binary.assert_not_called()
        self.assert_no_publication()

    def test_unchanged_content_does_not_compile_or_reload(self):
        result = self.run_update(OLD.decode())
        self.assertTrue(result['ok'])
        self.assertTrue(result['unchanged'])
        self.assertFalse(result['saved'])
        self.m._compile_temp.assert_not_called()
        self.assert_no_publication()

    def test_inactive_service_blocks_update(self):
        self.m._service_active.return_value = False
        self.assertFalse(self.run_update()['ok'])
        self.m._compile_temp.assert_not_called()
        self.assert_no_publication()

    def test_compiler_timeout_blocks_update(self):
        self.m._compile_temp.side_effect = subprocess.TimeoutExpired('fixture', 1)
        self.assertFalse(self.run_update()['ok'])
        self.assert_no_publication()

    def test_binary_replacement_during_compile_blocks_update(self):
        self.m._safe_source_and_binary.side_effect = [self.old_pair, (OLD, info(2), OLD_BINARY, info(9))]
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['conflict'])
        self.assert_no_publication()

    def test_integrity_recheck_failure_blocks_update(self):
        self.m.recheck_configured_content.side_effect = ValueError('fixture')
        self.assertFalse(self.run_update()['ok'])
        self.assert_no_publication()

    def test_journal_failure_prevents_publication(self):
        self.m.begin_transaction.side_effect = OSError('fixture')
        self.m.pending_transaction.side_effect = [False, True]
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['recovery_required'])
        self.m.publish_pair.assert_not_called()
        self.m._reload_and_check.assert_not_called()

    def test_reload_failure_preserves_journal_without_retry(self):
        self.m._reload_and_check.side_effect = RuntimeError('fixture')
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['saved'])
        self.assertFalse(result['applied'])
        self.assertFalse(result['reload_confirmed'])
        self.assertTrue(result['status_uncertain'])
        self.assertTrue(result['recovery_required'])
        self.m._reload_and_check.assert_called_once()
        self.m.recover_transaction.assert_not_called()
        self.m.clear_transaction.assert_not_called()

    def test_success_confirms_reload_and_clears_journal(self):
        result = self.run_update()
        for field in ('ok', 'saved', 'applied', 'reload_confirmed'):
            self.assertTrue(result[field])
        self.assertEqual(result['sha256'], digest(NEW))
        self.assertEqual(result['compiled_sha256'], digest(NEW_BINARY))
        self.m.begin_transaction.assert_called_once_with(self.configured.JOURNAL_DIR,
            self.configured.ROOT / NAME, digest(OLD))
        self.m.publish_pair.assert_called_once_with(self.configured.ROOT / NAME, NEW,
            NEW_BINARY, digest(OLD), self.configured.UID, self.configured.GID)
        names = [c[0] for c in self.m.mock_calls]
        for a, b in zip(('recheck_configured_content', 'begin_transaction', 'publish_pair', '_reload_and_check'),
                        ('begin_transaction', 'publish_pair', '_reload_and_check', 'clear_transaction')):
            self.assertLess(names.index(a), names.index(b))
        self.m.recover_transaction.assert_not_called()

    def test_clear_failure_does_not_revert_applied_update(self):
        self.m.clear_transaction.side_effect = OSError('fixture')
        result = self.run_update()
        self.assertFalse(result['ok'])
        self.assertTrue(result['saved'])
        self.assertTrue(result['applied'])
        self.assertTrue(result['recovery_required'])
        self.m._reload_and_check.assert_called_once()
        self.m.recover_transaction.assert_not_called()


if __name__ == '__main__':
    unittest.main()
