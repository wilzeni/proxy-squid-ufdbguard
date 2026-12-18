"""Privileged archive reconciliation with disposable filesystem fixtures."""
import os
import unittest
from unittest.mock import patch

import test_ufdb_delete_faults as faults
import test_ufdb_delete_journal as fixtures


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class ArchiveReconciliationTests(unittest.TestCase):
    setUpClass = classmethod(fixtures.DeleteJournalTests.setUpClass.__func__)
    setUp = fixtures.DeleteJournalTests.setUp
    capture = fixtures.DeleteJournalTests.capture
    begin = fixtures.DeleteJournalTests.begin
    recover = fixtures.DeleteJournalTests.recover
    assert_archive = fixtures.DeleteJournalTests.assert_archive
    assert_pending = fixtures.DeleteJournalTests.assert_pending
    same_inode = staticmethod(faults.DeleteFaultTests.same_inode)
    inject = faults.DeleteFaultTests.inject
    category_fds = faults.DeleteFaultTests.category_fds
    move = faults.DeleteFaultTests.move
    remove = faults.DeleteFaultTests.remove

    def state_sync_fault(self):
        return self.inject(os, 'fsync', lambda fd: self.same_inode(fd, self.state))

    def archive_after_fault(self, route):
        self.begin()
        if route != 'cancelled':
            self.move()
        if route == 'direct':
            self.remove()
        with self.state_sync_fault():
            with self.assertRaises(OSError):
                if route == 'direct':
                    self.delete.archive_delete_backup(self.meta, self.before)
                else:
                    self.recover()
        return self.assert_archive('cancelled' if route == 'cancelled' else 'deleted')

    def assert_retry(self, archive, outcome):
        before = archive.stat()
        self.worker.reset_mock()
        with patch.object(self.delete, 'rename_noreplace',
                          side_effect=AssertionError('Retry must not rename')):
            for _ in range(2):
                result = self.recover()
                self.assertTrue(result['ok'])
                self.assertEqual(result['outcome'], outcome)
                self.assertEqual(result['backup_name'], archive.name)
                self.assertFalse(result['reload_executed'])
        self.worker.assert_not_called()
        self.assert_archive(outcome)
        after = archive.stat()
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        self.assertFalse(self.temporary.exists())

    def test_retry_direct_archive_after_fsync_error(self):
        self.assert_retry(self.archive_after_fault('direct'), 'deleted')

    def test_retry_recovery_archive_after_fsync_error(self):
        self.assert_retry(self.archive_after_fault('recovery'), 'deleted')

    def test_retry_cancelled_archive_after_fsync_error(self):
        self.assert_retry(self.archive_after_fault('cancelled'), 'cancelled')
        self.assertEqual(self.capture()['source'], self.before['source'])

    def test_repeated_sync_failure_does_not_report_success(self):
        archive = self.archive_after_fault('direct')
        with self.state_sync_fault():
            with self.assertRaises(OSError):
                self.recover()
        self.assert_archive('deleted')
        self.assert_retry(archive, 'deleted')

    def test_corrupted_archive_rejected(self):
        archive = self.archive_after_fault('direct')
        (archive / 'domains').write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'Conflito'):
            self.recover()
        self.assertEqual((archive / 'domains').read_bytes(), b'corrupt')
        self.assertFalse(self.pending.exists())

    def test_conflicting_archives_rejected(self):
        archive = self.archive_after_fault('direct')
        other = self.state / ('cancelled-' + self.op)
        other.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, 'conflitantes'):
            self.recover()
        self.assertTrue(other.is_dir())
        self.assertTrue(archive.is_dir())

    def test_other_pending_transaction_not_bypassed(self):
        archive = self.archive_after_fault('cancelled')
        self.delete.create_delete_backup(self.state, fixtures.NAME, self.capture())
        pending_metadata = (self.pending / 'delete.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'conflitantes'):
            self.recover()
        self.assertTrue(archive.is_dir())
        self.assertEqual((self.pending / 'delete.json').read_bytes(), pending_metadata)

    def test_recreated_category_rejected(self):
        archive = self.archive_after_fault('direct')
        self.category.mkdir()
        os.chown(self.category, fixtures.UID, fixtures.GID)
        self.category.chmod(0o775)
        for name, value in (('domains', self.before['source']),
                            ('domains.ufdb', self.before['binary'])):
            path = self.category / name
            path.write_bytes(value)
            os.chown(path, fixtures.UID, fixtures.GID)
            path.chmod(0o644)
        # Even if the filesystem reuses the original inode, the outcome differs.
        with self.assertRaises(RuntimeError):
            self.recover()
        self.assertTrue(self.category.is_dir())
        self.assertTrue(archive.is_dir())

    def test_symlink_archive_rejected(self):
        archive = self.archive_after_fault('direct')
        moved = self.state / 'unrelated-backup'
        archive.rename(moved)
        archive.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(OSError):
            self.recover()
        self.assertTrue(archive.is_symlink())
        self.assertTrue(moved.is_dir())

    def test_root_sync_required_before_archiving(self):
        self.begin()
        self.move()
        self.remove()
        with self.inject(os, 'fsync', lambda fd: self.same_inode(fd, self.root)):
            with self.assertRaises(OSError):
                self.recover()
        self.assert_pending()
        self.assertEqual(self.recover()['outcome'], 'deleted')
        self.assert_archive('deleted')

    def test_update_clearing_blocks_archive_reconciliation(self):
        archive = self.archive_after_fault('direct')
        clearing = self.state / 'clearing'
        clearing.mkdir(mode=0o700)
        self.worker.reset_mock()
        with self.assertRaisesRegex(RuntimeError, 'Finalizacao'):
            self.recover()
        self.worker.assert_not_called()
        self.assertTrue(clearing.is_dir())
        self.assertTrue(archive.is_dir())
