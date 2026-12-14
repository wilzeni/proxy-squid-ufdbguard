"""Deletion fault injection using the established privileged temporary fixtures.

Only the selected filesystem call fails. Daemon, lock and worker are stubbed
by test_ufdb_delete_journal; real ownership, rename and other I/O are retained.
"""
import contextlib
import errno
import os
import unittest
from unittest.mock import patch

import test_ufdb_delete_journal as fixtures


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class DeleteFaultTests(unittest.TestCase):
    # Reuse fixture helpers without inheriting or duplicating the 18 baseline tests.
    setUpClass = classmethod(fixtures.DeleteJournalTests.setUpClass.__func__)
    setUp = fixtures.DeleteJournalTests.setUp
    capture = fixtures.DeleteJournalTests.capture
    begin = fixtures.DeleteJournalTests.begin
    read_pending = fixtures.DeleteJournalTests.read_pending
    recover = fixtures.DeleteJournalTests.recover
    assert_archive = fixtures.DeleteJournalTests.assert_archive
    assert_pending = fixtures.DeleteJournalTests.assert_pending

    @staticmethod
    def same_inode(fd, path):
        if fd is None:
            return False
        try:
            a, b = os.fstat(fd), path.stat()
        except FileNotFoundError:
            return False
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)

    @contextlib.contextmanager
    def inject(self, module, method, matches, code=errno.EIO):
        original = getattr(module, method)
        hits = []

        def wrapped(*args, **kwargs):
            if matches(*args, **kwargs) and not hits:
                hits.append(True)
                raise OSError(code, 'injected fixture failure')
            return original(*args, **kwargs)

        with patch.object(module, method, side_effect=wrapped):
            yield
        self.assertEqual(len(hits), 1)

    @contextlib.contextmanager
    def category_fds(self, path):
        root_fd = os.open(self.root, self.delete.DIR_FLAGS)
        try:
            directory_fd = os.open(path, self.delete.DIR_FLAGS)
            try:
                yield root_fd, directory_fd
            finally:
                os.close(directory_fd)
        finally:
            os.close(root_fd)

    def move(self):
        with self.category_fds(self.category) as (root_fd, directory_fd):
            self.delete.move_to_temporary(root_fd, directory_fd, fixtures.NAME,
                                          self.temporary.name, self.before)

    def remove(self):
        with self.category_fds(self.temporary) as (root_fd, directory_fd):
            self.delete.remove_temporary(root_fd, directory_fd,
                                         self.temporary.name, self.before)

    def assert_original(self, original):
        actual = self.capture()
        for field in ('source', 'binary', 'identity'):
            self.assertEqual(actual[field], original[field])
        for field in ('source_info', 'binary_info'):
            a, b = actual[field], original[field]
            for attr in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                         'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'):
                self.assertEqual(getattr(a, attr), getattr(b, attr))

    def assert_recovered(self, outcome):
        self.assertEqual(self.recover()['outcome'], outcome)
        self.assertFalse(self.temporary.exists())
        self.assert_archive(outcome)
        self.assertEqual(self.category.exists(), outcome == 'cancelled')

    def test_d01_backup_open_enospc_preserves_original(self):
        original = self.capture()
        def matches(path, flags, *args, **kwargs):
            return (path == 'domains' and flags & os.O_CREAT
                    and self.same_inode(kwargs.get('dir_fd'), self.pending))
        with self.inject(os, 'open', matches, errno.ENOSPC):
            with self.assertRaises(OSError) as caught:
                self.delete.create_delete_backup(self.state, fixtures.NAME, original)
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.assert_original(original)
        self.assertEqual(list(self.pending.iterdir()), [])
        with self.assertRaises(FileExistsError):
            self.delete.create_delete_backup(self.state, fixtures.NAME, original)

    def test_d02_backup_initial_state_fsync_failure_blocks_retry(self):
        original = self.capture()
        with self.inject(os, 'fsync', lambda fd: self.same_inode(fd, self.state)):
            with self.assertRaises(OSError):
                self.delete.create_delete_backup(self.state, fixtures.NAME, original)
        self.assert_original(original)
        self.assertEqual(list(self.pending.iterdir()), [])
        with self.assertRaises(FileExistsError):
            self.delete.create_delete_backup(self.state, fixtures.NAME, original)

    def test_d03_backup_binary_fsync_failure_preserves_original(self):
        original = self.capture()
        with self.inject(os, 'fsync', lambda fd: self.same_inode(fd, self.pending / 'domains.ufdb')):
            with self.assertRaises(OSError):
                self.delete.create_delete_backup(self.state, fixtures.NAME, original)
        self.assert_original(original)
        self.assertEqual({p.name for p in self.pending.iterdir()},
                         {'domains', 'domains.ufdb', 'delete.json'})
        self.assertEqual((self.pending / 'domains').read_bytes(), fixtures.SOURCE)
        self.assertEqual((self.pending / 'domains.ufdb').read_bytes(), fixtures.BINARY)
        with self.assertRaises(FileExistsError):
            self.delete.create_delete_backup(self.state, fixtures.NAME, original)

    def test_d04_move_rename_failure_allows_cancel(self):
        self.begin()
        with self.inject(self.delete, 'rename_noreplace',
                         lambda a, name, b, dest: name == fixtures.NAME):
            with self.assertRaises(OSError):
                self.move()
        self.assert_original(self.before)
        self.assert_pending()
        self.assert_recovered('cancelled')

    def test_d05_move_fsync_failure_allows_recovery(self):
        self.begin()
        with self.inject(os, 'fsync', lambda fd: self.same_inode(fd, self.root)):
            with self.assertRaises(OSError):
                self.move()
        self.assertFalse(self.category.exists())
        self.assertTrue(self.temporary.is_dir())
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_d06_remove_second_unlink_failure_allows_recovery(self):
        self.begin()
        self.move()
        with self.inject(os, 'unlink', lambda path, **kw: path == 'domains'
                         and self.same_inode(kw.get('dir_fd'), self.temporary)):
            with self.assertRaises(OSError):
                self.remove()
        self.assertEqual({p.name for p in self.temporary.iterdir()}, {'domains'})
        self.assertEqual((self.temporary / 'domains').read_bytes(), fixtures.SOURCE)
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_d07_remove_rmdir_failure_allows_recovery(self):
        self.begin()
        self.move()
        with self.inject(os, 'rmdir', lambda path, **kw: path == self.temporary.name
                         and self.same_inode(kw.get('dir_fd'), self.root)):
            with self.assertRaises(OSError):
                self.remove()
        self.assertTrue(self.temporary.is_dir())
        self.assertEqual(list(self.temporary.iterdir()), [])
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_d08_archive_rename_failure_allows_recovery(self):
        self.begin()
        self.move()
        self.remove()
        with self.inject(self.delete, 'rename_noreplace',
                         lambda a, name, b, dest: name == 'pending'):
            with self.assertRaises(OSError):
                self.delete.archive_delete_backup(self.meta, self.before)
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_d09_recovery_second_unlink_failure_allows_retry(self):
        self.begin()
        self.move()
        with self.inject(os, 'unlink', lambda path, **kw: path == 'domains.ufdb'
                         and self.same_inode(kw.get('dir_fd'), self.temporary)):
            with self.assertRaises(OSError):
                self.recover()
        self.assertEqual({p.name for p in self.temporary.iterdir()}, {'domains.ufdb'})
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_d10_recovery_archive_rename_failure_allows_retry(self):
        self.begin()
        self.move()
        with self.inject(self.delete, 'rename_noreplace',
                         lambda a, name, b, dest: name == 'pending'):
            with self.assertRaises(OSError):
                self.recover()
        self.assertFalse(self.temporary.exists())
        self.assert_pending()
        self.assert_recovered('deleted')
