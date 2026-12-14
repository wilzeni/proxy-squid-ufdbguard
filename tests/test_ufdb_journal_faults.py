"""Deterministic update-journal creation faults on disposable filesystem fixtures.

Inject errors before selected syscalls, not by filling disks or touching services.
Successful recovery here proves readability, not persistence after a power loss.
"""
import errno
import importlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager' / 'admin'
OLD_SOURCE = b'old.example.test\n'
OLD_BINARY = b'old-table\x00\x01'
NEW_SOURCE = b'new.example.test\n'
NEW_BINARY = b'new-table\x00\x02'
SOURCE = 'old-domains'
BINARY = 'old-domains.ufdb'
META = 'metadata.json'
COMPLETE = {SOURCE, BINARY, META}


def file_identity(info):
    return info.st_dev, info.st_ino


def snapshot(directory):
    result = {}
    for path in directory.iterdir():
        info = path.lstat()
        result[path.name] = (
            path.read_bytes(), file_identity(info), info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode), info.st_nlink, info.st_mtime_ns,
            info.st_ctime_ns,
        )
    return result


def same_inode(fd, path):
    try:
        return file_identity(os.fstat(fd)) == file_identity(path.lstat())
    except FileNotFoundError:
        return False


class JournalCreationFaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]):
            cls.journal = importlib.import_module('proxy_ufdb_blacklist_journal')

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='proxy-journal-fault-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name) / 'journal'
        self.base.mkdir(mode=0o700)
        self.base.chmod(0o700)
        self.pending = self.base / 'pending'
        self.root = Path(temp.name) / 'blacklists'
        self.root.mkdir()
        self.category = self.root / 'Rule_Fault_Test'
        self.category.mkdir()
        self.source = self.category / 'domains'
        self.binary = self.category / 'domains.ufdb'
        self.write(self.source, OLD_SOURCE, 0o640)
        self.write(self.binary, OLD_BINARY, 0o644)
        self.missing_binary = False

    @staticmethod
    def write(path, content, mode):
        path.write_bytes(content)
        path.chmod(mode)

    def begin(self):
        return self.journal.begin_transaction(
            self.base, self.category, self.journal.digest(OLD_SOURCE),
            allow_missing_binary=self.missing_binary,
        )

    def recover(self):
        return self.journal.recover_transaction(self.base, self.root)

    def pending_snapshot(self):
        info = self.pending.lstat()
        return (file_identity(info), info.st_uid, info.st_gid,
                stat.S_IMODE(info.st_mode), snapshot(self.pending))

    def exercise_fault(self, operation, target, code, expected_files):
        original = snapshot(self.category)
        real_mkdir, real_open, real_fsync = os.mkdir, os.open, os.fsync
        hits = []

        def fail():
            hits.append((operation, target))
            raise OSError(code, 'injected fixture failure')

        def injected_mkdir(path, *args, **kwargs):
            if operation == 'mkdir' and path == self.pending:
                fail()
            return real_mkdir(path, *args, **kwargs)

        def injected_open(path, flags, *args, **kwargs):
            directory_fd = kwargs.get('dir_fd')
            if (operation == 'open' and path == target and flags & os.O_CREAT
                    and directory_fd is not None and same_inode(directory_fd, self.pending)):
                fail()
            return real_open(path, flags, *args, **kwargs)

        def injected_fsync(fd):
            if (operation == 'fsync' and same_inode(fd, target)
                    and (target != self.base or self.pending.exists())):
                fail()
            return real_fsync(fd)

        with patch.object(self.journal.os, 'mkdir', side_effect=injected_mkdir), \
                patch.object(self.journal.os, 'open', side_effect=injected_open), \
                patch.object(self.journal.os, 'fsync', side_effect=injected_fsync):
            with self.assertRaises(OSError) as caught:
                self.begin()

        self.assertEqual(caught.exception.errno, code)
        self.assertEqual(hits, [(operation, target)])
        self.assertEqual(snapshot(self.category), original)

        if expected_files is None:
            self.assertFalse(self.journal.pending_transaction(self.base))
            self.assertEqual(list(self.base.iterdir()), [])
            self.assertTrue(self.begin()['journal_created'])
            self.assertEqual(snapshot(self.category), original)
            return

        self.assertTrue(self.journal.pending_transaction(self.base))
        self.assertEqual(set(p.name for p in self.pending.iterdir()), expected_files)
        pending_info = self.pending.lstat()
        self.assertTrue(stat.S_ISDIR(pending_info.st_mode))
        self.assertEqual(pending_info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(pending_info.st_mode), 0o700)
        for path in self.pending.iterdir():
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(info.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual(info.st_nlink, 1)
        if SOURCE in expected_files:
            self.assertEqual((self.pending / SOURCE).read_bytes(), OLD_SOURCE)
        if BINARY in expected_files:
            self.assertEqual((self.pending / BINARY).read_bytes(), OLD_BINARY)

        evidence = self.pending_snapshot()
        with self.assertRaises(RuntimeError):
            self.begin()
        self.assertEqual(self.pending_snapshot(), evidence)
        self.assertEqual(snapshot(self.category), original)

        complete = COMPLETE - {BINARY} if self.missing_binary else COMPLETE
        if expected_files != complete:
            with self.assertRaises((OSError, ValueError)):
                self.recover()
            self.assertEqual(snapshot(self.category), original)
        else:
            # The synthetic fsync failure does not erase data from the page cache.
            self.write(self.source, NEW_SOURCE, 0o600)
            self.write(self.binary, NEW_BINARY, 0o600)
            self.assertTrue(self.recover()['restored'])
            self.assertEqual(self.source.read_bytes(), OLD_SOURCE)
            self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o640)
            if self.missing_binary:
                self.assertFalse(self.binary.exists())
                self.assertEqual(set(p.name for p in self.category.iterdir()), {'domains'})
            else:
                self.assertEqual(self.binary.read_bytes(), OLD_BINARY)
                self.assertEqual(stat.S_IMODE(self.binary.stat().st_mode), 0o644)
                self.assertEqual(set(p.name for p in self.category.iterdir()), {'domains', 'domains.ufdb'})
            for name, saved in original.items():
                info = (self.category / name).stat()
                self.assertEqual((info.st_uid, info.st_gid), saved[2:4])
        self.assertTrue(self.journal.pending_transaction(self.base))
        self.assertEqual(self.pending_snapshot(), evidence)

    def test_control_without_fault(self):
        original = snapshot(self.category)
        self.assertTrue(self.begin()['journal_created'])
        self.assertEqual(set(p.name for p in self.pending.iterdir()), COMPLETE)
        self.assertEqual(snapshot(self.category), original)

    def test_f01_mkdir_enospc_allows_retry(self):
        self.exercise_fault('mkdir', self.pending, errno.ENOSPC, None)

    def test_f02_source_open_enospc_preserves_empty_pending(self):
        self.exercise_fault('open', SOURCE, errno.ENOSPC, set())

    def test_f03_binary_open_eacces_preserves_source(self):
        self.exercise_fault('open', BINARY, errno.EACCES, {SOURCE})

    def test_f04_metadata_open_edquot_preserves_pair(self):
        self.exercise_fault('open', META, errno.EDQUOT, {SOURCE, BINARY})

    def test_f05_source_fsync_eio_preserves_source(self):
        self.exercise_fault('fsync', self.pending / SOURCE, errno.EIO, {SOURCE})

    def test_f06_binary_fsync_eio_preserves_pair(self):
        self.exercise_fault('fsync', self.pending / BINARY, errno.EIO, {SOURCE, BINARY})

    def test_f07_metadata_fsync_eio_readable_journal_recovers(self):
        self.exercise_fault('fsync', self.pending / META, errno.EIO, COMPLETE)

    def test_f08_pending_fsync_eio_readable_journal_recovers(self):
        self.exercise_fault('fsync', self.pending, errno.EIO, COMPLETE)

    def test_f09_base_fsync_eio_readable_journal_recovers(self):
        self.exercise_fault('fsync', self.base, errno.EIO, COMPLETE)

    def test_f10_metadata_open_enospc_without_binary(self):
        self.binary.unlink()
        self.missing_binary = True
        self.exercise_fault('open', META, errno.ENOSPC, {SOURCE})


if __name__ == '__main__':
    unittest.main(verbosity=2)
