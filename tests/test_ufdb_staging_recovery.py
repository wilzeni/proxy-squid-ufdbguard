"""Recovery of reserved staging files, and descriptor lifetime on cleanup faults."""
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
NAME = 'Rule_Staging_Test'
OLD_SOURCE, OLD_BINARY = b'old.example.test\n', b'old-table\x00\x01'
NEW_SOURCE, NEW_BINARY = b'new.example.test\n', b'new-table\x00\x02'
PREFIX = '.proxy-bl-'


class StagingRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]):
            cls.publish = importlib.import_module('proxy_ufdb_blacklist_publish')
            cls.journal = importlib.import_module('proxy_ufdb_blacklist_journal')

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='proxy-stage-fault-')))
        self.base, self.root = self.work / 'journal', self.work / 'blacklists'
        self.category = self.root / NAME
        self.pending = self.base / 'pending'
        for path, mode in ((self.base, 0o700), (self.root, 0o755), (self.category, 0o775)):
            path.mkdir(); path.chmod(mode)
        self.write_pair(OLD_SOURCE, OLD_BINARY)

    def write_pair(self, source, binary):
        for name, data in (('domains', source), ('domains.ufdb', binary)):
            path = self.category / name
            path.write_bytes(data); path.chmod(0o644)

    def begin(self):
        self.journal.begin_transaction(self.base, self.category, self.publish.digest(OLD_SOURCE))
        return {p.name: p.read_bytes() for p in self.pending.iterdir()}

    def evidence(self, before):
        self.assertTrue(self.journal.pending_transaction(self.base))
        self.assertEqual({p.name: p.read_bytes() for p in self.pending.iterdir()}, before)

    def pair(self, source, binary):
        self.assertEqual((self.category / 'domains').read_bytes(), source)
        self.assertEqual((self.category / 'domains.ufdb').read_bytes(), binary)

    def residual(self, n=1, mode=0o644):
        path = self.category / (PREFIX + f'{n:032x}')
        path.write_bytes(b'disposable staging')
        path.chmod(mode)
        return path

    def names(self):
        return sorted(p.name for p in self.category.iterdir() if p.name.startswith(PREFIX))

    def recover(self):
        return self.journal.recover_transaction(self.base, self.root)

    def configured(self):
        return self.publish.publish_pair(self.category, NEW_SOURCE, NEW_BINARY,
                                         self.publish.digest(OLD_SOURCE), os.geteuid(), os.getegid())

    def local(self):
        return self.publish.publish_local_pair(self.root, NAME, NEW_SOURCE, NEW_BINARY,
                                               self.publish.digest(OLD_SOURCE), self.publish.digest(OLD_BINARY),
                                               os.geteuid(), os.getegid())

    def test_begin_rejects_preexisting_reserved_name(self):
        residual = self.residual()
        with self.assertRaises(ValueError):
            self.begin()
        self.assertFalse(self.pending.exists())
        self.assertTrue(residual.exists())
        self.pair(OLD_SOURCE, OLD_BINARY)

    def test_configured_double_failure_recovers_without_residue(self):
        evidence = self.begin()
        real = os.replace
        calls = []
        def replace(src, dst, **kw):
            calls.append(dst)
            if len(calls) in (2, 3):
                raise OSError(errno.EIO, 'fixture publication and rollback fault')
            return real(src, dst, **kw)
        with patch.object(os, 'replace', side_effect=replace):
            with self.assertRaisesRegex(RuntimeError, 'CRITICO'):
                self.configured()
        self.assertEqual(calls, ['domains', 'domains.ufdb', 'domains'])
        self.assertEqual(len(self.names()), 3)
        self.pair(NEW_SOURCE, OLD_BINARY)
        self.assertTrue(self.recover()['restored'])
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.assertEqual(self.names(), [])
        self.evidence(evidence)

    def test_recovery_preserves_unrelated_file(self):
        evidence = self.begin()
        unrelated = self.category / 'unrelated.txt'
        unrelated.write_bytes(b'do not delete')
        inode = unrelated.stat().st_ino
        self.residual()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        self.assertTrue(self.recover()['restored'])
        self.assertEqual(self.names(), [])
        self.assertEqual(unrelated.read_bytes(), b'do not delete')
        self.assertEqual(unrelated.stat().st_ino, inode)
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.evidence(evidence)

    def test_recovery_rejects_symlink_and_preserves_evidence(self):
        evidence = self.begin()
        outside = self.work / 'outside'
        outside.write_bytes(b'not staging')
        path = self.category / (PREFIX + 'a' * 32)
        path.symlink_to(outside)
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        with self.assertRaises(ValueError):
            self.recover()
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.assertTrue(path.is_symlink())
        self.assertEqual(outside.read_bytes(), b'not staging')
        self.evidence(evidence)

    def test_recovery_rejects_hardlink(self):
        evidence = self.begin()
        outside = self.work / 'outside'
        outside.write_bytes(b'not staging')
        path = self.category / (PREFIX + 'b' * 32)
        os.link(outside, path)
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        with self.assertRaises(ValueError):
            self.recover()
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.assertEqual(outside.stat().st_nlink, 2)
        self.evidence(evidence)

    def test_recovery_rejects_unexpected_mode_and_malformed_name(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        unsafe = self.residual(mode=0o777)
        with self.assertRaises(ValueError):
            self.recover()
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.assertTrue(unsafe.exists())
        unsafe.rename(self.category / (PREFIX + 'not-a-token'))
        with self.assertRaises(ValueError):
            self.recover()
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.evidence(evidence)

    def test_recovery_cleanup_error_preserves_journal_and_can_retry(self):
        evidence = self.begin()
        residual = self.residual()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        real = os.unlink
        hits = []
        def unlink(name, **kw):
            if name == residual.name:
                hits.append(name)
                raise OSError(errno.EIO, 'fixture cleanup failure')
            return real(name, **kw)
        with patch.object(os, 'unlink', side_effect=unlink):
            with self.assertRaises(OSError):
                self.recover()
        self.assertEqual(hits, [residual.name])
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.assertTrue(residual.exists())
        self.evidence(evidence)
        self.assertTrue(self.recover()['restored'])
        self.assertEqual(self.names(), [])
        self.evidence(evidence)

    def descriptor_fault(self, operation):
        evidence = self.begin()
        real_open, real_unlink = os.open, os.unlink
        wanted = self.category.stat()
        descriptors, failures = [], []
        def opened(*args, **kw):
            fd = real_open(*args, **kw)
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) == (wanted.st_dev, wanted.st_ino):
                descriptors.append(fd)
            return fd
        def unlink(name, **kw):
            if str(name).startswith(PREFIX) and not failures:
                failures.append(name)
                raise OSError(errno.EIO, 'fixture staging cleanup failure')
            return real_unlink(name, **kw)
        with patch.object(os, 'open', side_effect=opened), patch.object(os, 'unlink', side_effect=unlink):
            with self.assertRaises(OSError):
                operation()
        self.assertEqual(len(descriptors), 1)
        self.assertEqual(len(failures), 1)
        fd = descriptors[0]
        try:
            os.fstat(fd)
        except OSError as exc:
            self.assertEqual(exc.errno, errno.EBADF)
        else:
            os.close(fd)  # Do not leak the original implementation's fd in RED.
            self.fail('category descriptor leaked after cleanup failure')
        self.evidence(evidence)
        self.assertTrue(self.recover()['restored'])
        self.assertEqual(self.names(), [])
        self.pair(OLD_SOURCE, OLD_BINARY)

    def test_configured_cleanup_failure_closes_directory_descriptor(self):
        self.descriptor_fault(self.configured)

    def test_local_cleanup_failure_closes_directory_descriptor(self):
        self.descriptor_fault(self.local)
