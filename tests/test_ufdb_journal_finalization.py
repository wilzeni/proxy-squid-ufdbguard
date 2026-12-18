"""Recoverable finalization of an already verified update journal."""
import errno
import importlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager' / 'admin'
OLD = b'old.example.test\n'
BINARY = b'old-table'
NEW = b'new.example.test\n'
NEW_BINARY = b'new-table'


class FinalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]):
            cls.j = importlib.import_module('proxy_ufdb_blacklist_journal')

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.work / 'journal'
        self.root = self.work / 'blacklists'
        self.category = self.root / 'Rule_Finalize'
        self.pending = self.base / 'pending'
        self.clearing = self.base / 'clearing'
        self.base.mkdir(); self.base.chmod(0o700)
        self.root.mkdir(); self.category.mkdir()
        self.source = self.category / 'domains'
        self.binary = self.category / 'domains.ufdb'
        self.write_pair(OLD, BINARY)
        self.j.begin_transaction(self.base, self.category, self.j.digest(OLD))
        self.write_pair(NEW, NEW_BINARY)

    def write_pair(self, source, binary):
        self.source.write_bytes(source); self.source.chmod(0o644)
        self.binary.write_bytes(binary); self.binary.chmod(0o644)

    def pair(self):
        self.assertEqual(self.source.read_bytes(), NEW)
        self.assertEqual(self.binary.read_bytes(), NEW_BINARY)

    def clear(self):
        self.j.clear_transaction(self.base)

    def fail_unlink(self, name):
        original = os.unlink
        hits = []
        def fail(path, *args, **kw):
            if path == name and kw.get('dir_fd') is not None:
                hits.append(path)
                raise OSError(errno.EIO, 'fixture unlink')
            return original(path, *args, **kw)
        with patch.object(os, 'unlink', side_effect=fail):
            with self.assertRaises(OSError):
                self.clear()
        self.assertEqual(hits, [name])

    def test_partial_clear_can_resume_without_restoring(self):
        self.fail_unlink('old-domains.ufdb')
        self.pair()
        self.assertTrue(self.j.pending_transaction(self.base))
        self.assertFalse(self.pending.exists())
        self.assertEqual({p.name for p in self.clearing.iterdir()}, {'metadata.json', 'old-domains.ufdb'})
        with self.assertRaises((OSError, ValueError)):
            self.j.recover_transaction(self.base, self.root)
        self.clear()
        self.pair()
        self.assertFalse(self.j.pending_transaction(self.base))

    def test_first_unlink_failure_does_not_allow_rollback_after_commit(self):
        self.fail_unlink('old-domains')
        with self.assertRaises((OSError, ValueError)):
            self.j.recover_transaction(self.base, self.root)
        self.pair()
        self.clear()
        self.assertFalse(self.j.pending_transaction(self.base))

    def test_final_parent_sync_failure_requires_new_sync_before_writes(self):
        original = os.fsync
        info = self.base.stat()
        hits = []
        def fail(fd):
            opened = os.fstat(fd)
            if ((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino)
                    and not self.pending.exists() and not self.clearing.exists()):
                hits.append(fd)
                raise OSError(errno.EIO, 'fixture parent fsync')
            return original(fd)
        with patch.object(os, 'fsync', side_effect=fail):
            with self.assertRaises(OSError):
                self.clear()
            with self.assertRaises(OSError):
                self.j.pending_transaction(self.base)
            with self.assertRaises(OSError):
                self.j.begin_transaction(self.base, self.category, self.j.digest(NEW))
        self.assertEqual(len(hits), 3)
        self.pair()
        self.clear()
        self.assertFalse(self.j.pending_transaction(self.base))
        self.assertTrue(self.j.begin_transaction(self.base, self.category, self.j.digest(NEW))['journal_created'])

    def test_resume_rejects_unexpected_file_without_deleting_evidence(self):
        self.fail_unlink('old-domains.ufdb')
        self.assertTrue(self.clearing.is_dir(), 'cleanup must have its own state')
        extra = self.clearing / 'unexpected'
        extra.write_bytes(b'evidence'); extra.chmod(0o600)
        saved = {p.name: p.read_bytes() for p in self.clearing.iterdir()}
        with self.assertRaises(ValueError):
            self.clear()
        self.assertEqual({p.name: p.read_bytes() for p in self.clearing.iterdir()}, saved)
        self.pair()

    def test_resume_rejects_corrupted_remaining_backup(self):
        self.fail_unlink('old-domains.ufdb')
        self.assertTrue(self.clearing.is_dir(), 'cleanup must have its own state')
        (self.clearing / 'old-domains.ufdb').write_bytes(b'corrupt')
        saved = {p.name: p.read_bytes() for p in self.clearing.iterdir()}
        with self.assertRaises(ValueError):
            self.clear()
        self.assertEqual({p.name: p.read_bytes() for p in self.clearing.iterdir()}, saved)
        self.pair()

    def test_conflicting_states_fail_closed(self):
        self.clearing.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.clear()
        with self.assertRaises((OSError, ValueError)):
            self.j.recover_transaction(self.base, self.root)
        self.assertTrue(self.pending.exists())
        self.assertTrue(self.clearing.exists())
        self.pair()

    def test_empty_clearing_directory_can_resume_after_rmdir_failure(self):
        original = os.rmdir
        hits = []
        def fail(path, *args, **kw):
            if Path(path) in (self.pending, self.clearing):
                hits.append(path)
                raise OSError(errno.EIO, 'fixture rmdir')
            return original(path, *args, **kw)
        with patch.object(os, 'rmdir', side_effect=fail):
            with self.assertRaises(OSError):
                self.clear()
        self.assertEqual(len(hits), 1)
        self.assertTrue(self.j.pending_transaction(self.base))
        self.assertTrue(self.clearing.is_dir(), 'empty cleanup state must remain distinguishable')
        self.clear()
        self.pair()
        self.assertFalse(self.j.pending_transaction(self.base))

    def test_sync_before_cleanup_preserves_entire_journal(self):
        original = os.fsync
        info = self.base.stat()
        hits = []
        def fail(fd):
            opened = os.fstat(fd)
            if ((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino)
                    and self.clearing.exists()):
                hits.append(fd)
                raise OSError(errno.EIO, 'fixture transition fsync')
            return original(fd)
        with patch.object(os, 'fsync', side_effect=fail):
            with self.assertRaises(OSError):
                self.clear()
        self.assertEqual(len(hits), 1)
        self.assertEqual({p.name for p in self.clearing.iterdir()}, {'old-domains', 'old-domains.ufdb', 'metadata.json'})
        self.pair()
        self.clear()
        self.assertFalse(self.j.pending_transaction(self.base))

    def test_sync_after_first_unlink_preserves_metadata_and_can_resume(self):
        original = os.fsync
        hits = []
        def fail(fd):
            if self.clearing.exists():
                info, opened = self.clearing.stat(), os.fstat(fd)
                if ((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino)
                        and not (self.clearing / 'old-domains').exists()
                        and (self.clearing / 'old-domains.ufdb').exists()):
                    hits.append(fd)
                    raise OSError(errno.EIO, 'fixture per-file removal fsync')
            return original(fd)
        with patch.object(os, 'fsync', side_effect=fail):
            with self.assertRaises(OSError):
                self.clear()
        self.assertEqual(len(hits), 1)
        self.assertEqual({p.name for p in self.clearing.iterdir()}, {'metadata.json', 'old-domains.ufdb'})
        self.pair()
        self.clear()
        self.assertFalse(self.j.pending_transaction(self.base))
        self.pair()
