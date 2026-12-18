"""Real root-owned deletion journals in temporary fixtures, without services.

The daemon evidence, administrative lock and worker privilege boundary are
stubbed. The journal files, ownership, directory descriptors and rename are real.
"""
import contextlib
import importlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[2] / 'proxy-manager' / 'admin'
NAME = 'Example_Delete_Journal'
SOURCE = b'example.com\n'
BINARY = b'synthetic compiled table'
UID = GID = 65534
EVIDENCE = ('fixture-config', 'fixture-daemon')


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class DeleteJournalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real_lookup = pwd.getpwnam

        def lookup(name):
            if name == 'ufdb':
                return types.SimpleNamespace(pw_uid=UID, pw_gid=GID)
            return real_lookup(name)

        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]), \
                patch.object(pwd, 'getpwnam', side_effect=lookup):
            cls.delete = importlib.import_module('proxy_ufdb_blacklist_delete')
            cls.recovery = importlib.import_module('proxy_ufdb_blacklist_delete_recovery')

    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix='proxy-delete-journal-'))
        self.base = Path(tmp)
        self.state = self.base / 'journal'
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o700)
        self.root = self.base / 'blacklists'
        self.root.mkdir()
        self.category = self.root / NAME
        self.category.mkdir()
        for path, mode in ((self.root, 0o755), (self.category, 0o775)):
            os.chown(path, UID, GID)
            path.chmod(mode)
        for name, content in (('domains', SOURCE), ('domains.ufdb', BINARY)):
            path = self.category / name
            path.write_bytes(content)
            os.chown(path, UID, GID)
            path.chmod(0o644)
        self.pending = self.state / 'pending'
        self.enterContext(patch.multiple(self.delete, ROOT=self.root,
                                       JOURNAL_DIR=self.state, UID=UID, GID=GID))
        self.lock = self.enterContext(patch.object(self.delete, 'exclusive_lock',
                                                  side_effect=contextlib.nullcontext))
        self.inactive = self.enterContext(patch.object(self.delete, 'confirm_inactive',
                                                      return_value=EVIDENCE))
        self.worker = self.enterContext(patch.object(self.delete, 'run_as_ufdb',
                                                    side_effect=lambda operation: operation()))
        self.enterContext(patch.object(self.delete, 'read_local_snapshot',
                                      side_effect=self.capture))
        self.enterContext(patch.object(subprocess, 'run',
                                      side_effect=AssertionError('No external command permitted')))
        self.enterContext(patch.object(os, 'fork',
                                      side_effect=AssertionError('No real worker permitted')))

    def capture(self, name=NAME):
        self.assertEqual(name, NAME)
        root, directory = self.root.stat(), self.category.stat()
        source = self.category / 'domains'
        binary = self.category / 'domains.ufdb'
        return {'source': source.read_bytes(), 'source_info': source.stat(),
                'binary': binary.read_bytes() if binary.exists() else None,
                'binary_info': binary.stat() if binary.exists() else None,
                'identity': (root.st_dev, root.st_ino, directory.st_dev, directory.st_ino)}

    def begin(self):
        self.before = self.capture()
        self.meta = self.delete.create_delete_backup(self.state, NAME, self.before)
        self.op = self.meta['operation_id']
        self.temporary = self.root / self.meta['temporary_name']
        return self.meta

    def read_pending(self):
        fd = os.open(self.state, self.delete.DIR_FLAGS)
        try:
            return self.recovery.read_pending(fd, self.op)
        finally:
            os.close(fd)

    def recover(self):
        return self.recovery.recover_delete(self.op, confirm=True)

    def assert_archive(self, outcome):
        archive = self.state / (outcome + '-' + self.op)
        self.assertFalse(self.pending.exists())
        self.assertEqual((archive / 'domains').read_bytes(), self.before['source'])
        self.assertEqual(json.loads((archive / 'delete.json').read_bytes()), self.meta)
        if self.before['binary'] is None:
            self.assertFalse((archive / 'domains.ufdb').exists())
        else:
            self.assertEqual((archive / 'domains.ufdb').read_bytes(), self.before['binary'])
        self.assertEqual(archive.stat().st_uid, 0)
        self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o700)
        for path in archive.iterdir():
            info = path.stat()
            self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink), (0, 0o600, 1))
        return archive

    def assert_pending(self):
        self.assertTrue(self.pending.is_dir())
        self.assertTrue((self.pending / 'delete.json').is_file())
        self.assertFalse((self.state / ('deleted-' + self.op)).exists())
        self.assertFalse((self.state / ('cancelled-' + self.op)).exists())

    def test_backup_records_original_bytes_hashes_and_ownership(self):
        meta = self.begin()
        self.assertEqual(meta['source_sha256'], self.delete.digest(SOURCE))
        self.assertEqual(meta['binary_sha256'], self.delete.digest(BINARY))
        self.assertEqual(meta['source_uid'], UID)
        self.assertEqual(meta['directory_identity'], list(self.before['identity']))
        self.assertEqual((self.pending / 'domains').read_bytes(), SOURCE)
        self.assertEqual((self.pending / 'domains.ufdb').read_bytes(), BINARY)
        self.assertEqual(stat.S_IMODE(self.pending.stat().st_mode), 0o700)
        for path in self.pending.iterdir():
            self.assertEqual((path.stat().st_uid, stat.S_IMODE(path.stat().st_mode)), (0, 0o600))
        self.assertEqual(self.read_pending()[0], meta)

    def test_backup_without_binary_and_recovery(self):
        (self.category / 'domains.ufdb').unlink()
        meta = self.begin()
        self.assertIsNone(meta['binary_sha256'])
        self.assertEqual([meta[key] for key in ('binary_uid', 'binary_gid', 'binary_mode')], [None]*3)
        self.assertEqual(self.read_pending()[1]['binary'], None)
        self.assertEqual(self.recover()['outcome'], 'cancelled')
        self.assert_archive('cancelled')

    def test_existing_pending_prevents_overwrite(self):
        self.begin()
        original = (self.pending / 'delete.json').read_bytes()
        with self.assertRaises(FileExistsError):
            self.delete.create_delete_backup(self.state, NAME, self.before)
        self.assertEqual((self.pending / 'delete.json').read_bytes(), original)
        self.assert_pending()

    def test_insecure_state_mode_rejected(self):
        self.state.chmod(0o755)
        with self.assertRaises(RuntimeError):
            self.delete.create_delete_backup(self.state, NAME, self.capture())
        self.assertFalse(self.pending.exists())

    def test_archive_preserves_backup_inode_and_contents(self):
        self.begin()
        identity = self.delete.file_identity(self.pending.stat())
        self.assertEqual(self.delete.archive_delete_backup(self.meta, self.before), 'deleted-' + self.op)
        self.assertEqual(self.delete.file_identity(self.assert_archive('deleted').stat()), identity)

    def test_archive_collision_preserves_both(self):
        self.begin()
        archive = self.state / ('deleted-' + self.op)
        archive.mkdir()
        (archive / 'marker').write_bytes(b'keep')
        with self.assertRaises(RuntimeError):
            self.delete.archive_delete_backup(self.meta, self.before)
        self.assertTrue(self.pending.is_dir())
        self.assertEqual((archive / 'marker').read_bytes(), b'keep')

    def test_archive_rejects_corrupted_backup(self):
        self.begin()
        (self.pending / 'domains').write_bytes(b'X' * len(SOURCE))
        with self.assertRaises(RuntimeError):
            self.delete.archive_delete_backup(self.meta, self.before)
        self.assert_pending()

    def test_read_pending_rejects_wrong_owner(self):
        self.begin()
        os.chown(self.pending, UID, GID)
        with self.assertRaises(RuntimeError):
            self.read_pending()
        self.assert_pending()

    def test_read_pending_rejects_hardlink(self):
        self.begin()
        os.link(self.pending / 'domains', self.base / 'alias')
        with self.assertRaises(RuntimeError):
            self.read_pending()
        self.assert_pending()

    def test_read_pending_rejects_unexpected_file(self):
        self.begin()
        (self.pending / 'unexpected').touch()
        with self.assertRaises(RuntimeError):
            self.read_pending()
        self.assert_pending()

    def test_recovery_cancels_when_original_unchanged(self):
        self.begin()
        result = self.recover()
        self.assertEqual(result['outcome'], 'cancelled')
        self.assertFalse(result['reload_executed'])
        self.assertEqual(self.capture()['identity'], self.before['identity'])
        self.assertEqual(self.capture()['source'], SOURCE)
        self.worker.assert_not_called()
        self.assert_archive('cancelled')

    def test_recovery_finishes_partially_removed_temporary(self):
        self.begin()
        self.category.rename(self.temporary)
        (self.temporary / 'domains.ufdb').unlink()
        self.assertEqual(self.recover()['outcome'], 'deleted')
        self.assertFalse(self.category.exists())
        self.assertFalse(self.temporary.exists())
        self.worker.assert_called_once()
        self.assert_archive('deleted')

    def test_recovery_archives_after_removal(self):
        self.begin()
        (self.category / 'domains').unlink()
        (self.category / 'domains.ufdb').unlink()
        self.category.rmdir()
        self.assertEqual(self.recover()['outcome'], 'deleted')
        self.worker.assert_not_called()
        self.assert_archive('deleted')

    def test_recovery_rejects_both_paths_present(self):
        self.begin()
        self.temporary.mkdir()
        with self.assertRaises(RuntimeError):
            self.recover()
        self.assertTrue(self.category.is_dir())
        self.assertTrue(self.temporary.is_dir())
        self.worker.assert_not_called()
        self.assert_pending()

    def test_recovery_rejects_changed_original(self):
        self.begin()
        (self.category / 'domains').write_bytes(b'changed.example\n')
        with self.assertRaises(RuntimeError):
            self.recover()
        self.assertEqual((self.category / 'domains').read_bytes(), b'changed.example\n')
        self.worker.assert_not_called()
        self.assert_pending()

    def test_recovery_rejects_changed_temporary(self):
        self.begin()
        self.category.rename(self.temporary)
        (self.temporary / 'domains').write_bytes(b'changed.example\n')
        with self.assertRaises(RuntimeError):
            self.recover()
        self.assertEqual((self.temporary / 'domains').read_bytes(), b'changed.example\n')
        self.assertEqual((self.temporary / 'domains.ufdb').read_bytes(), BINARY)
        self.worker.assert_not_called()
        self.assert_pending()

    def test_recovery_rejects_changed_daemon_evidence(self):
        self.begin()
        self.category.rename(self.temporary)
        self.inactive.side_effect = [EVIDENCE, ('changed',)]
        with self.assertRaises(RuntimeError):
            self.recover()
        self.assertTrue(self.temporary.is_dir())
        self.worker.assert_not_called()
        self.assert_pending()

    def test_recovery_requires_explicit_confirmation_and_id(self):
        self.begin()
        for operation, confirm in ((self.op, False), (self.op, 1), ('invalid', True)):
            with self.subTest(operation=operation, confirm=confirm):
                with self.assertRaises(ValueError):
                    self.recovery.recover_delete(operation, confirm=confirm)
        self.lock.assert_not_called()
        self.assert_pending()


if __name__ == '__main__':
    unittest.main(verbosity=2)
