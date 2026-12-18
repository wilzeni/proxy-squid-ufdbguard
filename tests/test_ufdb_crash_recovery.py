"""Abrupt process termination on disposable blacklist fixtures (not power loss).

Only the child kills itself, at an exact syscall boundary. No daemon or live
configuration is accessed. Staging residue is diagnosed separately from the
pair recovery assertions.
"""
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager' / 'admin'
NAME = 'Rule_Crash_Test'
OLD_SOURCE, OLD_BINARY = b'old.example.test\n', b'old-table\x00\x01'
NEW_SOURCE, NEW_BINARY = b'new.example.test\n', b'new-table\x00\x02'


def modules():
    sys.path.insert(0, str(ADMIN))
    try:
        import proxy_ufdb_blacklist_journal as journal
        import proxy_ufdb_blacklist_publish as publish
        return journal, publish
    finally:
        sys.path.remove(str(ADMIN))


def inode(info):
    return info.st_dev, info.st_ino


def same_inode(fd, path):
    try:
        return fd is not None and inode(os.fstat(fd)) == inode(path.lstat())
    except FileNotFoundError:
        return False


def child(work, action):
    # This entry point is used only by the test's own disposable fixture.
    if (not work.name.startswith('proxy-crash-') or work.is_symlink()
            or work.stat().st_uid != os.geteuid()
            or stat.S_IMODE(work.stat().st_mode) != 0o700):
        raise RuntimeError('Invalid disposable fixture')
    journal, publish = modules()
    base, root = work / 'journal', work / 'blacklists'
    category = root / NAME
    pending = base / 'pending'

    def stop():
        # Marker written to the pipe, not the filesystem being tested.
        os.write(1, b'CRASH_POINT_REACHED\n')
        os.kill(os.getpid(), signal.SIGKILL)

    real_fsync, real_replace, real_unlink = os.fsync, os.replace, os.unlink

    def fsync(fd):
        real_fsync(fd)
        targets = {'begin_source': pending / 'old-domains',
                   'begin_complete': base, 'local_synced': category}
        if (action in targets and same_inode(fd, targets[action])
                and (action != "begin_complete" or pending.exists())):
            stop()

    def replace(src, dst, **kw):
        real_replace(src, dst, **kw)
        if (action in {'local_first', 'configured_first', 'recover_first'}
                and dst == 'domains' and same_inode(kw.get('dst_dir_fd'), category)):
            stop()

    def unlink(name, **kw):
        selected = (name == 'old-domains' and same_inode(kw.get('dir_fd'), base / 'clearing'))
        if action == 'clear_before' and selected:
            stop()
        real_unlink(name, **kw)
        if action == 'clear_partial' and selected:
            stop()

    with patch.object(os, 'fsync', side_effect=fsync), \
            patch.object(os, 'replace', side_effect=replace), \
            patch.object(os, 'unlink', side_effect=unlink):
        if action in {'begin_source', 'begin_complete'}:
            journal.begin_transaction(base, category, publish.digest(OLD_SOURCE))
        elif action in {'local_first', 'local_synced'}:
            publish.publish_local_pair(root, NAME, NEW_SOURCE, NEW_BINARY,
                                       publish.digest(OLD_SOURCE), publish.digest(OLD_BINARY),
                                       os.geteuid(), os.getegid())
        elif action == 'configured_first':
            publish.publish_pair(category, NEW_SOURCE, NEW_BINARY,
                                 publish.digest(OLD_SOURCE), os.geteuid(), os.getegid())
        elif action == 'recover_first':
            journal.recover_transaction(base, root)
        elif action in {'clear_before', 'clear_partial'}:
            journal.clear_transaction(base)
        else:
            raise ValueError(action)
    raise RuntimeError('Expected crash point not reached')


class CrashRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules):
            cls.journal, cls.publish = modules()

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='proxy-crash-')))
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

    def pair(self, source, binary):
        for name, data in (('domains', source), ('domains.ufdb', binary)):
            path = self.category / name
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual((info.st_uid, info.st_gid), (os.geteuid(), os.getegid()))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
            self.assertEqual(info.st_nlink, 1)

    def crash(self, action):
        proc = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                               '--child', str(self.work), action], capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, -signal.SIGKILL, proc.stderr.decode(errors='replace'))
        self.assertEqual(proc.stdout, b'CRASH_POINT_REACHED\n')

    def evidence(self, directory=None):
        directory = self.pending if directory is None else directory
        return (inode(directory.stat()),
                {p.name: (p.read_bytes(), inode(p.stat()), p.stat().st_mode,
                          p.stat().st_uid, p.stat().st_gid, p.stat().st_nlink)
                 for p in directory.iterdir()})

    def begin(self):
        self.assertTrue(self.journal.begin_transaction(
            self.base, self.category, self.publish.digest(OLD_SOURCE))['journal_created'])
        return self.evidence()

    def blocked(self):
        with self.assertRaises(RuntimeError):
            self.journal.begin_transaction(self.base, self.category, self.publish.digest(OLD_SOURCE))

    def restore(self, evidence):
        self.assertTrue(self.journal.recover_transaction(self.base, self.root)['restored'])
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.assertEqual(self.evidence(), evidence)

    def test_e01_kill_after_first_backup_sync_blocks_transaction(self):
        self.crash('begin_source')
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.assertTrue(self.journal.pending_transaction(self.base))
        evidence = self.evidence()
        self.blocked()
        with self.assertRaises((OSError, ValueError)):
            self.journal.recover_transaction(self.base, self.root)
        self.pair(OLD_SOURCE, OLD_BINARY)
        self.assertEqual(self.evidence(), evidence)

    def test_e02_kill_after_complete_backup_sync_allows_restore(self):
        self.crash('begin_complete')
        self.pair(OLD_SOURCE, OLD_BINARY)
        evidence = self.evidence()
        self.blocked()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        self.restore(evidence)

    def test_e03_kill_during_local_publication_restores_pair(self):
        evidence = self.begin()
        self.crash('local_first')
        self.pair(NEW_SOURCE, OLD_BINARY)
        self.blocked()
        self.restore(evidence)
        self.assertEqual(set(p.name for p in self.category.iterdir()), {"domains", "domains.ufdb"})

    def test_e04_kill_during_restore_allows_retry(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        self.crash('recover_first')
        self.pair(OLD_SOURCE, NEW_BINARY)
        self.restore(evidence)

    def test_e05_kill_after_local_pair_sync_allows_restore(self):
        evidence = self.begin()
        self.crash('local_synced')
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.restore(evidence)

    def test_e06_kill_before_first_clear_unlink_allows_retry(self):
        evidence = self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        self.crash('clear_before')
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.evidence(self.base / "clearing"), evidence)
        self.journal.clear_transaction(self.base)
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.pair(NEW_SOURCE, NEW_BINARY)

    def test_f1_kill_during_clear_can_resume_without_restoring(self):
        self.begin()
        self.write_pair(NEW_SOURCE, NEW_BINARY)
        self.crash('clear_partial')
        self.pair(NEW_SOURCE, NEW_BINARY)
        self.assertFalse(self.pending.exists())
        self.assertTrue(self.journal.pending_transaction(self.base))
        self.blocked()
        with self.assertRaises((OSError, ValueError)):
            self.journal.recover_transaction(self.base, self.root)
        self.journal.clear_transaction(self.base)
        self.assertFalse(self.journal.pending_transaction(self.base))
        self.pair(NEW_SOURCE, NEW_BINARY)

    def test_e07_kill_during_configured_publication_restores_pair(self):
        evidence = self.begin()
        self.crash('configured_first')
        self.pair(NEW_SOURCE, OLD_BINARY)
        self.blocked()
        self.restore(evidence)
        self.assertEqual(set(p.name for p in self.category.iterdir()), {"domains", "domains.ufdb"})


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--child':
        child(Path(sys.argv[2]), sys.argv[3])
    else:
        unittest.main(verbosity=2)
