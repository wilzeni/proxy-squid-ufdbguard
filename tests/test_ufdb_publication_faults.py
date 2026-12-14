"""Publication and recovery faults on disposable filesystem fixtures.

Real filesystem operations except one targeted syscall error per scenario.
No daemon, administrative lock, service identity or real storage failure.
"""
import contextlib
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
NAME = 'Rule_Fault_Publication'
OLD_SOURCE = b'old.example.test\n'
OLD_BINARY = b'old-table\x00\x01'
NEW_SOURCE = b'new.example.test\n'
NEW_BINARY = b'new-table\x00\x02'


def identity(info):
    return info.st_dev, info.st_ino


def same_inode(fd, path):
    return fd is not None and identity(os.fstat(fd)) == identity(path.lstat())


def snapshot(directory):
    result = {}
    for path in directory.iterdir():
        info = path.lstat()
        result[path.name] = (path.read_bytes(), identity(info), info.st_uid,
                             info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink,
                             info.st_mtime_ns, info.st_ctime_ns)
    return result


class PublicationFaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]):
            cls.publish = importlib.import_module('proxy_ufdb_blacklist_publish')
            cls.journal = importlib.import_module('proxy_ufdb_blacklist_journal')

    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix='proxy-publication-fault-'))
        self.base = Path(tmp) / 'journal'
        self.root = Path(tmp) / 'blacklists'
        self.category = self.root / NAME
        self.pending = self.base / 'pending'
        for path, mode in ((self.base, 0o700), (self.root, 0o755), (self.category, 0o775)):
            path.mkdir()
            path.chmod(mode)
        self.source = self.category / 'domains'
        self.binary = self.category / 'domains.ufdb'
        self.uid, self.gid = os.geteuid(), os.getegid()
        self.write_pair(OLD_SOURCE, OLD_BINARY)

    def write_pair(self, source, binary):
        self.source.write_bytes(source)
        self.source.chmod(0o644)
        if binary is None:
            self.binary.unlink(missing_ok=True)
        else:
            self.binary.write_bytes(binary)
            self.binary.chmod(0o644)

    def begin(self, source=OLD_SOURCE, missing=False):
        self.assertTrue(self.journal.begin_transaction(
            self.base, self.category, self.publish.digest(source),
            allow_missing_binary=missing)['journal_created'])
        return self.evidence()

    def evidence(self):
        return identity(self.pending.stat()), snapshot(self.pending)

    def assert_evidence(self, evidence):
        self.assertTrue(self.journal.pending_transaction(self.base))
        self.assertEqual(self.evidence(), evidence)

    def assert_pair(self, source, binary):
        expected = {'domains': source}
        if binary is not None:
            expected['domains.ufdb'] = binary
        self.assertEqual(set(p.name for p in self.category.iterdir()), set(expected))
        for name, data in expected.items():
            path = self.category / name
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual((info.st_uid, info.st_gid), (self.uid, self.gid))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
            self.assertEqual(info.st_nlink, 1)

    @contextlib.contextmanager
    def inject(self, operation, predicate, *, nth=1, code=errno.EIO):
        real = getattr(os, operation)
        matches = 0
        failures = 0

        def wrapped(*args, **kwargs):
            nonlocal matches, failures
            if predicate(*args, **kwargs):
                matches += 1
                if matches == nth:
                    failures += 1
                    raise OSError(code, 'injected fixture failure')
            return real(*args, **kwargs)

        with patch.object(os, operation, side_effect=wrapped):
            yield
        self.assertEqual(failures, 1, 'fault must be reached exactly once')

    def replace_to(self, target):
        return lambda src, dst, **kw: dst == target and same_inode(kw.get('dst_dir_fd'), self.category)

    def unlink_at(self, directory, target):
        return lambda name, **kw: name == target and same_inode(kw.get('dir_fd'), directory)

    def configured(self):
        return self.publish.publish_pair(self.category, NEW_SOURCE, NEW_BINARY,
                                         self.publish.digest(OLD_SOURCE), self.uid, self.gid)

    def local(self, source=NEW_SOURCE, binary=NEW_BINARY):
        return self.publish.publish_local_pair(
            self.root, NAME, source, binary, self.publish.digest(OLD_SOURCE),
            self.publish.digest(OLD_BINARY), self.uid, self.gid)

    def recover(self, evidence, source=OLD_SOURCE, binary=OLD_BINARY):
        result = self.journal.recover_transaction(self.base, self.root)
        self.assertTrue(result['restored'])
        self.assertTrue(result['reload_required'])
        self.assert_pair(source, binary)
        self.assert_evidence(evidence)

    def test_c01_configured_stage_open_enospc_preserves_original(self):
        evidence = self.begin()
        original = snapshot(self.category)
        def is_stage(path, flags, *args, **kw):
            return (str(path).startswith('.proxy-bl-') and flags & os.O_CREAT
                    and same_inode(kw.get('dir_fd'), self.category))
        with self.inject('open', is_stage, nth=2, code=errno.ENOSPC):
            with self.assertRaises(OSError) as caught:
                self.configured()
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.assertEqual(snapshot(self.category), original)
        self.assert_evidence(evidence)

    def test_c02_configured_first_replace_failure_preserves_pair(self):
        evidence = self.begin()
        original = snapshot(self.category)
        with self.inject('replace', self.replace_to('domains'), code=errno.EACCES):
            with self.assertRaisesRegex(RuntimeError, 'arquivos anteriores restaurados'):
                self.configured()
        self.assertEqual(snapshot(self.category), original)
        self.assert_evidence(evidence)

    def test_c03_configured_second_replace_failure_rolls_back(self):
        evidence = self.begin()
        with self.inject('replace', self.replace_to('domains.ufdb')):
            with self.assertRaisesRegex(RuntimeError, 'arquivos anteriores restaurados'):
                self.configured()
        self.assert_pair(OLD_SOURCE, OLD_BINARY)
        self.assert_evidence(evidence)

    def test_c04_configured_directory_fsync_failure_rolls_back(self):
        evidence = self.begin()
        with self.inject('fsync', lambda fd: same_inode(fd, self.category)):
            with self.assertRaisesRegex(RuntimeError, 'arquivos anteriores restaurados'):
                self.configured()
        self.assert_pair(OLD_SOURCE, OLD_BINARY)
        self.assert_evidence(evidence)

    def test_c05_local_first_replace_failure_preserves_pair(self):
        evidence = self.begin()
        original = snapshot(self.category)
        with self.inject('replace', self.replace_to('domains'), code=errno.EACCES):
            with self.assertRaises(OSError) as caught:
                self.local()
        self.assertEqual(caught.exception.errno, errno.EACCES)
        self.assertEqual(snapshot(self.category), original)
        self.assert_evidence(evidence)

    def test_c06_local_second_replace_failure_recovers_mixed_pair(self):
        evidence = self.begin()
        with self.inject('replace', self.replace_to('domains.ufdb')):
            with self.assertRaises(OSError):
                self.local()
        self.assert_pair(NEW_SOURCE, OLD_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence)

    def test_c07_local_unlink_failure_recovers_mixed_pair(self):
        evidence = self.begin()
        with self.inject('unlink', self.unlink_at(self.category, 'domains.ufdb'), code=errno.EACCES):
            with self.assertRaises(OSError):
                self.local(b'', None)
        self.assert_pair(b'', OLD_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence)

    def test_c08_local_directory_fsync_failure_recovers_pair(self):
        evidence = self.begin()
        with self.inject('fsync', lambda fd: same_inode(fd, self.category)):
            with self.assertRaises(OSError):
                self.local()
        self.assert_pair(NEW_SOURCE, NEW_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence)

    def test_c09_recovery_second_replace_failure_allows_retry(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        with self.inject('replace', self.replace_to('domains.ufdb')):
            with self.assertRaises(OSError):
                self.journal.recover_transaction(self.base, self.root)
        self.assert_pair(OLD_SOURCE, NEW_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence)

    def test_c10_recovery_unlink_failure_allows_retry(self):
        self.write_pair(b'', None)
        evidence = self.begin(b'', missing=True)
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        with self.inject('unlink', self.unlink_at(self.category, 'domains.ufdb'), code=errno.EACCES):
            with self.assertRaises(OSError):
                self.journal.recover_transaction(self.base, self.root)
        self.assert_pair(b'', NEW_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence, b'', None)

    def test_c11_recovery_directory_fsync_failure_allows_retry(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        with self.inject('fsync', lambda fd: same_inode(fd, self.category)):
            with self.assertRaises(OSError):
                self.journal.recover_transaction(self.base, self.root)
        self.assert_pair(OLD_SOURCE, OLD_BINARY)
        self.assert_evidence(evidence)
        self.recover(evidence)

    def test_c12_clear_first_unlink_failure_preserves_journal(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        original = snapshot(self.category)
        clearing = self.base / 'clearing'
        with self.inject('unlink', self.unlink_at(clearing, 'old-domains')):
            with self.assertRaises(OSError):
                self.journal.clear_transaction(self.base)
        self.assertFalse(self.pending.exists())
        self.assertTrue(self.journal.pending_transaction(self.base))
        self.assertEqual((identity(clearing.stat()), snapshot(clearing)), evidence)
        self.assertEqual(snapshot(self.category), original)
        self.journal.clear_transaction(self.base)
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.assertEqual(snapshot(self.category), original)


if __name__ == '__main__':
    unittest.main(verbosity=2)
