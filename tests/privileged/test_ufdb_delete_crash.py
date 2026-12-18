"""Real child SIGKILL during deletion, with privileged temporary fixtures.

The daemon, lock and worker remain stubbed as in the existing suite. The
child is reaped by the parent, and only that child may be terminated.
"""
import os
import signal
import time
import traceback
import unittest
from unittest.mock import patch

import test_ufdb_delete_faults as fault_fixtures
import test_ufdb_delete_journal as fixtures

REAL_FORK = os.fork


@unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned temporary fixtures')
class DeleteCrashTests(unittest.TestCase):
    setUpClass = classmethod(fault_fixtures.DeleteFaultTests.setUpClass.__func__)
    setUp = fault_fixtures.DeleteFaultTests.setUp
    capture = fault_fixtures.DeleteFaultTests.capture
    begin = fault_fixtures.DeleteFaultTests.begin
    read_pending = fault_fixtures.DeleteFaultTests.read_pending
    recover = fault_fixtures.DeleteFaultTests.recover
    assert_archive = fault_fixtures.DeleteFaultTests.assert_archive
    assert_pending = fault_fixtures.DeleteFaultTests.assert_pending
    category_fds = fault_fixtures.DeleteFaultTests.category_fds
    move = fault_fixtures.DeleteFaultTests.move
    remove = fault_fixtures.DeleteFaultTests.remove
    assert_recovered = fault_fixtures.DeleteFaultTests.assert_recovered
    same_inode = staticmethod(fault_fixtures.DeleteFaultTests.same_inode)

    def crash_after(self, module, method, matches, operation):
        original = getattr(module, method)
        pid = REAL_FORK()
        if pid == 0:
            try:
                def wrapped(*args, **kwargs):
                    selected = matches(*args, **kwargs)
                    value = original(*args, **kwargs)
                    if selected:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return value
                with patch.object(module, method, side_effect=wrapped):
                    operation()
            except BaseException:
                traceback.print_exc()
                os._exit(2)
            os._exit(3)  # Crash point was not reached.
        deadline = time.monotonic() + 15
        reaped = False
        try:
            while time.monotonic() < deadline:
                result, status = os.waitpid(pid, os.WNOHANG)
                if result == pid:
                    reaped = True
                    self.assertTrue(os.WIFSIGNALED(status), status)
                    self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
                    return
                time.sleep(0.01)
            self.fail('Timed out waiting for disposable child')
        finally:
            if not reaped:
                # The PID is exclusively our own unreaped child.
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_e08_kill_after_move_rename_allows_recovery(self):
        self.begin()
        self.crash_after(self.delete, 'rename_noreplace',
                         lambda a, name, b, dest: name == fixtures.NAME, self.move)
        self.assertFalse(self.category.exists())
        self.assertTrue(self.temporary.is_dir())
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_e09_kill_after_first_delete_unlink_allows_recovery(self):
        self.begin()
        self.move()
        self.crash_after(os, 'unlink', lambda name, **kw: name == 'domains.ufdb'
                         and self.same_inode(kw.get('dir_fd'), self.temporary), self.remove)
        self.assertEqual({p.name for p in self.temporary.iterdir()}, {'domains'})
        self.assert_pending()
        self.assert_recovered('deleted')

    def test_e10_kill_during_delete_recovery_allows_retry(self):
        self.begin()
        self.move()
        self.crash_after(os, 'unlink', lambda name, **kw: name == 'domains'
                         and self.same_inode(kw.get('dir_fd'), self.temporary), self.recover)
        self.assertEqual({p.name for p in self.temporary.iterdir()}, {'domains.ufdb'})
        self.assert_pending()
        self.assert_recovered('deleted')
