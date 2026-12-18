"""Exercise the real update journal using disposable, unprivileged fixtures."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch


ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager' / 'admin'
OLD_SOURCE = b'old.example.test\n'
OLD_BINARY = b'old-table\x00\x01'
NEW_SOURCE = b'new.example.test\n'
NEW_BINARY = b'new-table\x00\x02'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


class JournalFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules), patch.object(sys, 'path', [str(ADMIN), *sys.path]):
            cls.journal = importlib.import_module('proxy_ufdb_blacklist_journal')

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='proxy-journal-test-')
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.base = self.temp / 'journal'
        self.base.mkdir(mode=0o700)
        self.base.chmod(0o700)
        self.root = self.temp / 'blacklists'
        self.root.mkdir()
        self.category = self.root / 'Rule_Test'
        self.category.mkdir()
        self.source = self.category / 'domains'
        self.binary = self.category / 'domains.ufdb'
        self.pending = self.base / 'pending'
        self.metadata = self.pending / 'metadata.json'
        self.write(self.source, OLD_SOURCE, 0o640)
        self.write(self.binary, OLD_BINARY, 0o644)

    @staticmethod
    def write(path, data, permissions):
        path.write_bytes(data)
        path.chmod(permissions)

    def begin(self, **kwargs):
        return self.journal.begin_transaction(self.base, self.category, sha(self.source.read_bytes()), **kwargs)

    def recover(self):
        return self.journal.recover_transaction(self.base, self.root)

    def replace_pair(self):
        self.write(self.source, NEW_SOURCE, 0o600)
        self.write(self.binary, NEW_BINARY, 0o600)

    def read_metadata(self):
        return json.loads(self.metadata.read_bytes())

    def edit_metadata(self, **changes):
        metadata = self.read_metadata()
        metadata.update(changes)
        self.metadata.write_text(json.dumps(metadata), encoding='utf-8')

    def assert_new_pair(self):
        self.assertEqual(self.source.read_bytes(), NEW_SOURCE)
        self.assertEqual(self.binary.read_bytes(), NEW_BINARY)
        self.assertEqual(set(p.name for p in self.category.iterdir()), {'domains', 'domains.ufdb'})

    def assert_old_pair(self):
        self.assertEqual(self.source.read_bytes(), OLD_SOURCE)
        self.assertEqual(self.binary.read_bytes(), OLD_BINARY)
        self.assertEqual(set(p.name for p in self.category.iterdir()), {'domains', 'domains.ufdb'})
        self.assertEqual(mode(self.source), 0o640)
        self.assertEqual(mode(self.binary), 0o644)
        for path in (self.source, self.binary):
            self.assertEqual((path.stat().st_uid, path.stat().st_gid), (os.geteuid(), os.getegid()))

    def assert_pending(self):
        self.assertTrue(self.journal.pending_transaction(self.base))

    def assert_recovery_rejected(self):
        with self.assertRaises((OSError, ValueError)):
            self.recover()
        self.assert_new_pair()
        self.assert_pending()


class JournalBeginTests(JournalFixture):
    def test_full_journal_records_original_bytes_metadata_and_modes(self):
        result = self.begin()
        self.assertEqual(result, {'ok': True, 'journal_created': True, 'category': 'Rule_Test'})
        self.assert_pending()
        self.assertEqual(mode(self.pending), 0o700)
        self.assertEqual(set(p.name for p in self.pending.iterdir()),
                         {'metadata.json', 'old-domains', 'old-domains.ufdb'})
        self.assertEqual((self.pending / 'old-domains').read_bytes(), OLD_SOURCE)
        self.assertEqual((self.pending / 'old-domains.ufdb').read_bytes(), OLD_BINARY)
        for path in self.pending.iterdir():
            self.assertEqual(mode(path), 0o600)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        self.assertEqual(self.read_metadata(), {
            'name': 'Rule_Test', 'source_sha256': sha(OLD_SOURCE), 'binary_sha256': sha(OLD_BINARY),
            'source_uid': os.geteuid(), 'source_gid': os.getegid(), 'source_mode': 0o640,
            'binary_uid': os.geteuid(), 'binary_gid': os.getegid(), 'binary_mode': 0o644,
        })
        self.assert_old_pair()

    def test_invalid_name_or_hash_rejected_before_pending(self):
        for category, expected in ((self.root / 'bad.name', sha(OLD_SOURCE)), (self.category, 'bad')):
            with self.subTest(category=category.name, expected=expected):
                with self.assertRaises(ValueError):
                    self.journal.begin_transaction(self.base, category, expected)
                self.assertFalse(self.pending.exists())
        self.assert_old_pair()

    def test_stale_hash_rejected_without_pending(self):
        with self.assertRaises(ValueError):
            self.journal.begin_transaction(self.base, self.category, sha(NEW_SOURCE))
        self.assertFalse(self.pending.exists())
        self.assert_old_pair()

    def test_existing_pending_prevents_second_begin(self):
        self.begin()
        original = {p.name: p.read_bytes() for p in self.pending.iterdir()}
        self.replace_pair()
        with self.assertRaises(RuntimeError):
            self.begin()
        self.assertEqual({p.name: p.read_bytes() for p in self.pending.iterdir()}, original)
        self.assert_new_pair()

    def test_missing_binary_requires_explicit_permission(self):
        self.binary.unlink()
        with self.assertRaises(FileNotFoundError):
            self.begin()
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.source.read_bytes(), OLD_SOURCE)
        self.assertFalse(self.binary.exists())

    def test_missing_binary_metadata_contains_null_fields(self):
        self.binary.unlink()
        self.source.write_bytes(b'')
        self.begin(allow_missing_binary=True)
        self.assertEqual(set(p.name for p in self.pending.iterdir()), {'metadata.json', 'old-domains'})
        self.assertEqual((self.pending / 'old-domains').read_bytes(), b'')
        metadata = self.read_metadata()
        self.assertEqual(metadata['source_sha256'], sha(b''))
        for key in ('binary_sha256', 'binary_uid', 'binary_gid', 'binary_mode'):
            self.assertIsNone(metadata[key])

    def test_symlink_source_and_category_rejected(self):
        outside = self.temp / 'outside'
        outside.write_bytes(OLD_SOURCE)
        self.source.unlink()
        self.source.symlink_to(outside)
        with self.assertRaises(OSError):
            self.begin()
        self.source.unlink()
        self.write(self.source, OLD_SOURCE, 0o640)
        alias = self.root / 'Rule_Alias'
        alias.symlink_to(self.category, target_is_directory=True)
        with self.assertRaises(OSError):
            self.journal.begin_transaction(self.base, alias, sha(OLD_SOURCE))
        self.assertFalse(self.pending.exists())
        self.assertEqual(outside.read_bytes(), OLD_SOURCE)
        self.assert_old_pair()

    def test_oversized_source_or_binary_rejected(self):
        for path, limit, original in ((self.source, self.journal.MAX_SOURCE, OLD_SOURCE),
                                      (self.binary, self.journal.MAX_BINARY, OLD_BINARY)):
            with self.subTest(path=path.name):
                path.write_bytes(b'x' * (limit + 1))
                with self.assertRaises(ValueError):
                    self.begin()
                self.assertFalse(self.pending.exists())
                path.write_bytes(original)
        self.assert_old_pair()


class JournalRecoveryTests(JournalFixture):
    def test_restore_pair_and_permissions_with_journal_preserved(self):
        self.begin()
        original = {p.name: p.read_bytes() for p in self.pending.iterdir()}
        self.replace_pair()
        self.assertEqual(self.recover(), {'ok': True, 'restored': True, 'category': 'Rule_Test',
                                          'reload_required': True})
        self.assert_old_pair()
        self.assert_pending()
        self.assertEqual({p.name: p.read_bytes() for p in self.pending.iterdir()}, original)

    def test_restore_from_mixed_pair_and_repeat_recovery(self):
        self.begin()
        self.source.write_bytes(NEW_SOURCE)
        self.recover()
        self.assert_old_pair()
        self.binary.write_bytes(NEW_BINARY)
        self.recover()
        self.assert_old_pair()
        self.recover()
        self.assert_old_pair()
        self.assert_pending()

    def test_restore_missing_destination_files(self):
        self.begin()
        self.source.unlink()
        self.binary.unlink()
        self.recover()
        self.assert_old_pair()
        self.assert_pending()

    def test_restore_originally_empty_category(self):
        self.binary.unlink()
        self.source.write_bytes(b'')
        self.begin(allow_missing_binary=True)
        self.replace_pair()
        self.recover()
        self.assertEqual(self.source.read_bytes(), b'')
        self.assertEqual(mode(self.source), 0o640)
        self.assertFalse(self.binary.exists())
        self.recover()
        self.assertEqual(set(p.name for p in self.category.iterdir()), {'domains'})
        self.assert_pending()

    def test_corrupted_source_backup_rejected_before_publication(self):
        self.begin()
        self.replace_pair()
        (self.pending / 'old-domains').write_bytes(b'corrupt')
        self.assert_recovery_rejected()

    def test_corrupted_binary_backup_rejected_before_publication(self):
        self.begin()
        self.replace_pair()
        (self.pending / 'old-domains.ufdb').write_bytes(b'corrupt')
        self.assert_recovery_rejected()

    def test_invalid_metadata_json_and_schema_rejected(self):
        self.begin()
        self.replace_pair()
        original = self.metadata.read_bytes()
        for data in (b'{', b'[]', b'{}', b'null'):
            with self.subTest(data=data):
                self.metadata.write_bytes(data)
                self.assert_recovery_rejected()
        self.metadata.write_bytes(original)
        self.edit_metadata(unexpected=True)
        self.assert_recovery_rejected()

    def test_invalid_category_and_hash_metadata_rejected(self):
        self.begin()
        self.replace_pair()
        original = self.metadata.read_bytes()
        for changes in ({'name': '../outside'}, {'source_sha256': 'bad'}, {'binary_sha256': 'bad'}):
            with self.subTest(changes=changes):
                self.metadata.write_bytes(original)
                self.edit_metadata(**changes)
                self.assert_recovery_rejected()

    def test_inconsistent_binary_metadata_rejected(self):
        self.begin()
        self.replace_pair()
        original = self.metadata.read_bytes()
        for changes in ({'binary_sha256': None}, {'binary_uid': True}, {'binary_gid': -1}, {'binary_mode': '644'}):
            with self.subTest(changes=changes):
                self.metadata.write_bytes(original)
                self.edit_metadata(**changes)
                self.assert_recovery_rejected()

    def test_missing_backup_file_rejected(self):
        self.begin()
        self.replace_pair()
        for name in ('metadata.json', 'old-domains', 'old-domains.ufdb'):
            with self.subTest(name=name):
                path = self.pending / name
                content = path.read_bytes()
                path.unlink()
                self.assert_recovery_rejected()
                self.write(path, content, 0o600)

    def test_symlink_backup_file_rejected(self):
        self.begin()
        self.replace_pair()
        outside = self.temp / 'outside'
        outside.write_bytes(OLD_SOURCE)
        path = self.pending / 'old-domains'
        path.unlink()
        path.symlink_to(outside)
        self.assert_recovery_rejected()
        self.assertEqual(outside.read_bytes(), OLD_SOURCE)

    def test_insecure_backup_file_mode_rejected(self):
        self.begin()
        self.replace_pair()
        for name in ('metadata.json', 'old-domains', 'old-domains.ufdb'):
            with self.subTest(name=name):
                path = self.pending / name
                path.chmod(0o644)
                self.assert_recovery_rejected()
                path.chmod(0o600)

    def test_unexpected_binary_backup_rejected_for_absent_table(self):
        self.binary.unlink()
        self.begin(allow_missing_binary=True)
        self.replace_pair()
        self.write(self.pending / 'old-domains.ufdb', OLD_BINARY, 0o600)
        self.assert_recovery_rejected()

    def test_symlink_root_or_category_rejected(self):
        self.begin()
        self.replace_pair()
        alias = self.temp / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.journal.recover_transaction(self.base, alias)
        real = self.root / 'Rule_Real'
        self.category.rename(real)
        self.category.symlink_to(real, target_is_directory=True)
        self.assert_recovery_rejected()


class JournalLifecycleTests(JournalFixture):
    def test_pending_detection_includes_file_and_dangling_symlink(self):
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.pending.touch()
        self.assert_pending()
        self.pending.unlink()
        self.pending.symlink_to(self.temp / 'missing')
        self.assert_pending()
        self.pending.unlink()
        self.pending.mkdir()
        self.assert_pending()

    def test_insecure_journal_base_rejected(self):
        self.base.chmod(0o755)
        with self.assertRaises(ValueError):
            self.journal.pending_transaction(self.base)
        with self.assertRaises(ValueError):
            self.begin()
        self.base.chmod(0o700)
        alias = self.temp / 'alias'
        alias.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.journal.pending_transaction(alias)
        self.assertFalse(self.pending.exists())
        self.assert_old_pair()

    def test_clear_complete_journal_preserves_current_pair(self):
        self.begin()
        self.replace_pair()
        self.journal.clear_transaction(self.base)
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.assertEqual(list(self.base.iterdir()), [])
        self.assert_new_pair()

    def test_clear_journal_without_binary(self):
        self.binary.unlink()
        self.begin(allow_missing_binary=True)
        self.journal.clear_transaction(self.base)
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.assertEqual(self.source.read_bytes(), OLD_SOURCE)
        self.assertFalse(self.binary.exists())

    def test_clear_rejects_extra_file_without_removing_evidence(self):
        self.begin()
        self.write(self.pending / 'unexpected', b'extra', 0o600)
        original = {p.name: p.read_bytes() for p in self.pending.iterdir()}
        with self.assertRaises(ValueError):
            self.journal.clear_transaction(self.base)
        self.assertEqual({p.name: p.read_bytes() for p in self.pending.iterdir()}, original)
        self.assert_pending()
        self.assert_old_pair()

    def test_clear_rejects_incomplete_structure(self):
        self.begin()
        (self.pending / 'old-domains.ufdb').unlink()
        original = {p.name: p.read_bytes() for p in self.pending.iterdir()}
        with self.assertRaises(ValueError):
            self.journal.clear_transaction(self.base)
        self.assertEqual({p.name: p.read_bytes() for p in self.pending.iterdir()}, original)
        self.assert_pending()
        self.assert_old_pair()


class JournalHardeningTests(JournalFixture):
    def prepare(self):
        # Each subtest starts from a fresh transaction, including on RED runs.
        if self.pending.exists():
            self.pending.chmod(0o700)
            shutil.rmtree(self.pending)
        for path, content, permissions in ((self.source, OLD_SOURCE, 0o640),
                                            (self.binary, OLD_BINARY, 0o644)):
            if path.exists():
                path.chmod(0o600)
            self.write(path, content, permissions)
        self.begin()
        self.replace_pair()

    def actions(self):
        return (('recover', self.recover),
                ('clear', lambda: self.journal.clear_transaction(self.base)))

    def assert_rejected_without_changes(self, action):
        def snapshot(directory):
            result = {}
            for path in directory.iterdir():
                info = path.stat()
                result[path.name] = (path.read_bytes(), info.st_dev, info.st_ino,
                                     stat.S_IMODE(info.st_mode), info.st_nlink,
                                     info.st_uid, info.st_gid)
            return result

        before_pair = snapshot(self.category)
        before_journal = snapshot(self.pending)
        with self.assertRaises(ValueError):
            action()
        self.assertEqual(snapshot(self.category), before_pair)
        self.assertEqual(snapshot(self.pending), before_journal)
        self.assert_pending()

    def check_metadata(self, field, values):
        for value in values:
            for name, action in self.actions():
                with self.subTest(field=field, value=value, action=name):
                    self.prepare()
                    self.edit_metadata(**{field: value})
                    self.assert_rejected_without_changes(action)

    def test_invalid_source_mode_rejected_before_any_change(self):
        self.check_metadata('source_mode', (True, -1, 0o1000, '644'))

    def test_invalid_binary_mode_rejected_before_any_change(self):
        self.check_metadata('binary_mode', (0o1000, True, -1, '644'))

    def test_invalid_ids_rejected_before_any_change(self):
        for field in ('source_uid', 'source_gid', 'binary_uid', 'binary_gid'):
            self.check_metadata(field, (True, -1, 2**32 - 1, 2**32, '1000', None))

    def test_nonstring_category_rejected_before_any_change(self):
        self.check_metadata('name', (None, True, 123, []))

    def test_hardlinks_rejected_in_recovery_and_clear(self):
        alias = self.temp / 'alias'
        for name in ('old-domains', 'old-domains.ufdb', 'metadata.json'):
            for operation, action in self.actions():
                with self.subTest(name=name, action=operation):
                    self.prepare()
                    os.link(self.pending / name, alias)
                    try:
                        self.assert_rejected_without_changes(action)
                    finally:
                        alias.unlink()

    def test_insecure_pending_mode_rejected_in_recovery_and_clear(self):
        for permissions in (0o755, 0o750, 0o770):
            for name, action in self.actions():
                with self.subTest(permissions=permissions, action=name):
                    self.prepare()
                    self.pending.chmod(permissions)
                    self.assert_rejected_without_changes(action)

    def test_wrong_pending_owner_rejected_in_recovery_and_clear(self):
        for name, action in self.actions():
            with self.subTest(action=name):
                self.prepare()
                pending_info = self.pending.stat()
                real_fstat = os.fstat

                def wrong_owner(fd):
                    info = real_fstat(fd)
                    if (info.st_dev, info.st_ino) == (pending_info.st_dev, pending_info.st_ino):
                        fields = list(info)
                        fields[4] = 1 if os.geteuid() == 0 else 0
                        return os.stat_result(fields)
                    return info

                with patch.object(self.journal.os, 'fstat', side_effect=wrong_owner):
                    self.assert_rejected_without_changes(action)

    def test_clear_rejects_corrupted_backups_without_removing_evidence(self):
        for name in ('old-domains', 'old-domains.ufdb'):
            with self.subTest(name=name):
                self.prepare()
                (self.pending / name).write_bytes(b'corrupted')
                self.assert_rejected_without_changes(lambda: self.journal.clear_transaction(self.base))

    def test_clear_rejects_insecure_backup_modes(self):
        for name in ('old-domains', 'old-domains.ufdb'):
            with self.subTest(name=name):
                self.prepare()
                (self.pending / name).chmod(0o644)
                self.assert_rejected_without_changes(lambda: self.journal.clear_transaction(self.base))

    def test_recover_rejects_unexpected_journal_file(self):
        self.prepare()
        self.write(self.pending / 'unexpected', b'evidence', 0o600)
        self.assert_rejected_without_changes(self.recover)

    def test_begin_rejects_unrestorable_original_mode_without_pending(self):
        self.source.chmod(0o1640)
        self.assertEqual(mode(self.source), 0o1640)
        with self.assertRaises(ValueError):
            self.begin()
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.assertEqual(self.source.read_bytes(), OLD_SOURCE)
        self.assertEqual(self.binary.read_bytes(), OLD_BINARY)
        self.assertEqual(mode(self.source), 0o1640)


if __name__ == '__main__':
    unittest.main()
