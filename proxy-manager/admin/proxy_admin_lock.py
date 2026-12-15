"""Bounded, fail-closed administrative flock for trusted runtime directories."""
import errno
import fcntl
import os
import stat
import time
from pathlib import Path

LOCK_TIMEOUT = 5.0
POLL_INTERVAL = 0.05


class LockBusyError(TimeoutError):
    """Only raised when the administrative flock was not acquired."""


def lock_busy_result():
    return {
        "ok": False, "lock_busy": True, "operation_started": False,
        "status_uncertain": False, "recovery_required": False,
        "retry_allowed": False, "saved": False, "created": False,
        "deleted": False, "restored": False, "applied": False,
        "reload_requested": False, "reload_executed": False,
        "error": "Bloqueio administrativo ocupado; operacao nao iniciada.",
    }


def _directory_ok(info):
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o022)


def _file_ok(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _identity(info):
    return info.st_dev, info.st_ino


def acquire_admin_lock(path):
    """Return a locked file handle; closing it releases the flock.

    Cooperating callers must share the same persistent runtime inode. Never
    unlink a lock file or replace its directory during an operation.
    """
    path = Path(path)
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY |
                        os.O_NOFOLLOW | os.O_CLOEXEC)
    fd = None
    try:
        parent = os.fstat(parent_fd)
        if not _directory_ok(parent):
            raise ValueError("Diretorio de bloqueio inseguro.")
        fd = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW |
                     os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=parent_fd)

        def verify():
            actual = os.fstat(fd)
            named = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            current_parent = os.stat(path.parent, follow_symlinks=False)
            if (not _file_ok(actual) or not _file_ok(named)
                    or _identity(actual) != _identity(named)
                    or not _directory_ok(current_parent)
                    or _identity(parent) != _identity(current_parent)):
                raise ValueError("Arquivo ou diretorio de bloqueio inseguro.")

        verify()
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LockBusyError("Bloqueio administrativo ocupado; operacao nao iniciada.") from exc
                time.sleep(min(POLL_INTERVAL, remaining))
        verify()
        handle = os.fdopen(fd, "rb+")
        fd = None
        return handle
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            os.close(parent_fd)
