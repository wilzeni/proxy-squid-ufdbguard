"""Regression tests for UFDB input, snapshots and local pair publication.

All filesystem writes are confined to TemporaryDirectory. The compiler is
simulated; no service account, privileged daemon, or real UFDB table is used.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'proxy-manager/admin'))
import proxy_ufdb_blacklist_entries as entries
import proxy_ufdb_blacklist_integrity as integrity
import proxy_ufdb_blacklist_publish as publish


def table(name, suffix=b'abc'):
    # Synthetic format fixture, not a native loadable UFDB table.
    tag = name[:15].encode('ascii')
    payload = tag + b'\0' + suffix
    header = (f'UFDB 2.2 {tag.decode()} {len(payload)} key=abcd-efgh-ijkl-mnop '
              'date=20260101.1200 ----L--- 2 0\n\n').encode('ascii')
    return header.ljust(99, b'\0') + payload


class EntryBoundaryTests(unittest.TestCase):
    def test_port_boundaries(self):
        for port in (1, 65535):
            with self.subTest(port=port):
                self.assertEqual(entries.validate_entry(f'example.com:{port}'), 'host_port')
        for port in ('0', '65536', '', '-1'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                entries.validate_entry(f'example.com:{port}')

    def test_label_and_host_length(self):
        host = '.'.join(['a'*63, 'b'*63, 'c'*63, 'd'*61])
        self.assertEqual(len(host), 253)
        self.assertEqual(entries.validate_entry(host), 'host')
        for invalid in (host+'d', 'a'*64+'.com', '-bad.com', 'bad-.com', 'a..com'):
            with self.subTest(host=invalid), self.assertRaises(ValueError):
                entries.validate_entry(invalid)

    def test_unsupported_entry_forms(self):
        for value in ('//example.com', 'https://user@example.com',
                      'example.com\\path', 'example.com/%', 'éxample.com',
                      '999.999.999.999', 'example.com:443#', 'example.com?'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                entries.validate_entry(value)

    def test_content_size_is_utf8_bytes(self):
        base = 'example.com\n#'
        padding = entries.MAX_SIZE - len(base.encode('utf-8'))
        text = base + 'é'*(padding//2) + 'x'*(padding % 2)
        self.assertEqual(len(text.encode('utf-8')), entries.MAX_SIZE)
        self.assertEqual(entries.validate_content(text)['entries'], 1)
        with self.assertRaises(ValueError):
            entries.validate_content(text+'x')

    def test_controls_and_invalid_utf8(self):
        for value in ('example.com\n#\x1f', 'example.com\n#\x7f',
                      'example.com\n#\ud800', 'example.com\t', b'example.com'):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                entries.validate_content(value)


class PairFixture(unittest.TestCase):
    NAME = 'Example_Blocklist'
    SOURCE = b'example.com\n'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='ufdb-regression-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'blacklists'
        self.root.mkdir()
        self.root.chmod(0o755)
        self.category = self.root / self.NAME
        self.category.mkdir()
        self.category.chmod(0o775)
        self.source = self.category / 'domains'
        self.binary = self.category / 'domains.ufdb'
        self.binary_bytes = table(self.NAME)
        self.source.write_bytes(self.SOURCE)
        self.binary.write_bytes(self.binary_bytes)
        self.source.chmod(0o644)
        self.binary.chmod(0o644)
        self.uid, self.gid = os.getuid(), self.category.stat().st_gid

    def deadline(self):
        return time.monotonic() + 30

    def snapshot(self):
        return integrity.snapshot(self.root, [self.NAME], self.deadline())


class SnapshotTests(PairFixture):
    def test_snapshot_contains_original_bytes_and_hashes(self):
        _, records = self.snapshot()
        token, source, binary = records[0]
        self.assertEqual((source, binary), (self.SOURCE, self.binary_bytes))
        self.assertEqual(token[-2:], (publish.digest(source), publish.digest(binary)))

    def test_invalid_category_names_rejected(self):
        for names in ([], [self.NAME, self.NAME], ['../outside'], ['/tmp'], ['a/b']):
            with self.subTest(names=names), self.assertRaises(ValueError):
                integrity.snapshot(self.root, names, self.deadline())

    def test_symlink_root_and_category_rejected(self):
        alias = self.base / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            integrity.snapshot(alias, [self.NAME], self.deadline())
        other = self.root / 'Other'
        other.symlink_to(self.category, target_is_directory=True)
        with self.assertRaises(OSError):
            integrity.snapshot(self.root, ['Other'], self.deadline())

    def test_symlink_file_rejected(self):
        outside = self.base / 'outside'
        outside.write_bytes(self.SOURCE)
        self.source.unlink()
        self.source.symlink_to(outside)
        with self.assertRaises(OSError):
            self.snapshot()
        self.assertEqual(outside.read_bytes(), self.SOURCE)

    def test_hardlink_rejected(self):
        os.link(self.binary, self.base / 'alias')
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_fifo_rejected_without_writer(self):
        self.source.unlink()
        os.mkfifo(self.source)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_missing_or_empty_pair_rejected(self):
        self.binary.unlink()
        with self.assertRaises(FileNotFoundError):
            self.snapshot()
        self.binary.write_bytes(b'')
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_aggregate_and_time_budgets(self):
        size = len(self.SOURCE) + len(self.binary_bytes)
        with patch.object(integrity, 'MAX_TOTAL_BYTES', size):
            self.snapshot()
        with patch.object(integrity, 'MAX_TOTAL_BYTES', size-1):
            with self.assertRaises(ValueError):
                self.snapshot()
        with self.assertRaises(ValueError):
            integrity.snapshot(self.root, [self.NAME], time.monotonic()-1)

    def test_recheck_detects_replacement_with_same_bytes(self):
        token = integrity.token_of(self.snapshot())
        replacement = self.category / 'replacement'
        replacement.write_bytes(self.SOURCE)
        replacement.replace(self.source)
        with self.assertRaises(ValueError):
            integrity.recheck(self.root, [self.NAME], token, self.deadline())


class PairVerificationTests(PairFixture):
    def verify(self, compiler):
        return integrity.verify_pairs(self.root, [self.NAME], compiler,
                                      entries.validate_content, self.deadline())

    def test_matching_pair_with_simulated_compiler(self):
        compiler = Mock(return_value=(self.binary_bytes, ''))
        token = self.verify(compiler)
        args, kwargs = compiler.call_args
        self.assertEqual(args, (self.NAME, self.SOURCE))
        self.assertGreater(kwargs['timeout'], 0)
        self.assertEqual(token, integrity.token_of(self.snapshot()))

    def test_compiled_payload_mismatch(self):
        compiler = Mock(return_value=(table(self.NAME, b'xyz'), ''))
        with self.assertRaises(ValueError):
            self.verify(compiler)

    def test_invalid_source_never_compiles(self):
        self.source.write_bytes(b'localhost\n')
        compiler = Mock()
        with self.assertRaises(ValueError):
            self.verify(compiler)
        compiler.assert_not_called()

    def test_compiler_timeout_rejected(self):
        compiler = Mock(side_effect=subprocess.TimeoutExpired('simulated', 1))
        with self.assertRaises(ValueError):
            self.verify(compiler)

    def test_change_during_compilation_rejected(self):
        def compile_and_change(name, source, *, timeout):
            self.source.write_bytes(b'example.org\n')
            return self.binary_bytes, ''
        with self.assertRaises(ValueError):
            self.verify(compile_and_change)


class LocalPairTests(PairFixture):
    def read_pair(self, uid=None):
        fd = os.open(self.category, publish.LOCAL_DIRECTORY_FLAGS)
        try:
            return publish.read_local_pair(fd, self.uid if uid is None else uid, self.gid)
        finally:
            os.close(fd)

    def test_missing_binary_allowed_for_local_pair(self):
        self.binary.unlink()
        source, _, binary, info = self.read_pair()
        self.assertEqual(source, self.SOURCE)
        self.assertIsNone(binary)
        self.assertIsNone(info)

    def test_wrong_mode_and_owner_rejected(self):
        with self.assertRaises(ValueError):
            self.read_pair(uid=self.uid+1)
        self.source.chmod(0o600)
        with self.assertRaises(ValueError):
            self.read_pair()

    def test_empty_binary_rejected(self):
        self.binary.write_bytes(b'')
        with self.assertRaises(ValueError):
            self.read_pair()

    def test_hardlink_rejected_for_local_pair(self):
        os.link(self.source, self.base / 'alias')
        with self.assertRaises(ValueError):
            self.read_pair()


class LocalPublicationTests(PairFixture):
    def publish_pair(self, source, binary, *, name=None, old_source=None, old_binary=None):
        return publish.publish_local_pair(
            self.root, self.NAME if name is None else name, source, binary,
            publish.digest(self.SOURCE if old_source is None else old_source),
            publish.digest(self.binary_bytes if old_binary is None else old_binary),
            self.uid, self.gid)

    def assert_original(self, extra=()):
        self.assertEqual(self.source.read_bytes(), self.SOURCE)
        self.assertEqual(self.binary.read_bytes(), self.binary_bytes)
        self.assertEqual(set(os.listdir(self.category)), {'domains', 'domains.ufdb'} | set(extra))

    def test_publish_valid_pair(self):
        source, binary = b'example.org\n', table(self.NAME, b'new')
        result = self.publish_pair(source, binary)
        self.assertTrue(result['ok'])
        self.assertTrue(result['compiled'])
        self.assertEqual(result['sha256'], publish.digest(source))
        self.assertEqual(result['compiled_sha256'], publish.digest(binary))
        self.assertEqual((self.source.read_bytes(), self.binary.read_bytes()), (source, binary))
        self.assertEqual(set(os.listdir(self.category)), {'domains', 'domains.ufdb'})

    def test_publish_empty_then_repopulate(self):
        result = self.publish_pair(b'', None)
        self.assertTrue(result['ok'])
        self.assertFalse(result['compiled'])
        self.assertIsNone(result['compiled_sha256'])
        self.assertEqual(self.source.read_bytes(), b'')
        self.assertFalse(self.binary.exists())
        result = publish.publish_local_pair(self.root, self.NAME, self.SOURCE,
                                            self.binary_bytes, publish.digest(b''),
                                            None, self.uid, self.gid)
        self.assertTrue(result['ok'])
        self.assert_original()

    def test_stale_source_or_binary_hash_prevents_writes(self):
        for kwargs in ({'old_source': b'stale'}, {'old_binary': b'stale'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.publish_pair(b'example.org\n', self.binary_bytes, **kwargs)
            self.assert_original()

    def test_invalid_names_and_pairs_rejected_before_open(self):
        with patch.object(publish.os, 'open') as opened:
            for name in ('../outside', 'Cache', 'ERROR', 'a/b', 'a'*65):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.publish_pair(self.SOURCE, self.binary_bytes, name=name)
            for source, binary in ((b'', self.binary_bytes), (self.SOURCE, None),
                                   (self.SOURCE, b''), ('example.com', self.binary_bytes)):
                with self.subTest(source=source, binary=binary), self.assertRaises(ValueError):
                    self.publish_pair(source, binary)
            opened.assert_not_called()
        self.assert_original()

    def test_unexpected_extra_file_prevents_publication(self):
        (self.category / 'extra').write_bytes(b'keep')
        with self.assertRaises(ValueError):
            self.publish_pair(b'example.org\n', self.binary_bytes)
        self.assert_original(extra=('extra',))
        self.assertEqual((self.category / 'extra').read_bytes(), b'keep')


if __name__ == '__main__':
    unittest.main()
