#!/usr/bin/python3
"""Root-only, local administrative recovery. Never expose via the web socket."""
import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

INSTALLED = Path('/usr/local/sbin/proxy-ufdb-recover.py')
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,63}')
OPERATION = re.compile(r'[a-f0-9]{32}')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    actions = p.add_subparsers(dest='action', required=True)
    actions.add_parser('status', help='Validate journal without changing its contents')
    restore = actions.add_parser('restore-update', help='Restore the old pair; reload if configured')
    restore.add_argument('category')
    restore.add_argument('--confirm', action='store_true', required=True)
    finish = actions.add_parser('resume-clear', help='Resume committed cleanup only')
    finish.add_argument('--confirm', action='store_true', required=True)
    delete = actions.add_parser('recover-delete', help='Recover or reconcile a deletion')
    delete.add_argument('operation_id')
    delete.add_argument('--confirm', action='store_true', required=True)
    return p


def load_dependencies():
    # Only invoked by main after checking identity and installed code location.
    import proxy_ufdb_save as save
    import proxy_ufdb_blacklist_update as update
    import proxy_ufdb_blacklist_local as local
    import proxy_ufdb_blacklist_journal as journal
    import proxy_ufdb_blacklist_delete_recovery as deletion
    import proxy_ufdb_blacklist_preflight as preflight
    return SimpleNamespace(save=save, update=update, local=local,
                           journal=journal, deletion=deletion, preflight=preflight)


def state_names(base, journal):
    journal._checked_journal_base(base)
    pending = journal._present(base / 'pending')
    clearing = journal._present(base / 'clearing')
    require(not (pending and clearing), 'Conflicting journal states; preserve evidence')
    return pending, clearing


def inspect_pending(base, journal, deletion):
    """Return validated metadata only; never expose backup contents."""
    fd = journal._open_pending(base)
    try:
        entries = set(os.listdir(fd))
        if 'delete.json' not in entries:
            metadata, _, _ = journal._read_transaction(fd)
            return 'update', metadata
        # Identify the operation through a bounded, root-owned metadata file.
        raw = deletion.read_checked(fd, 'delete.json', 8192, 0, 0o600)
        op = json.loads(raw)['operation_id']
        require(isinstance(op, str) and OPERATION.fullmatch(op), 'Invalid operation ID')
    finally:
        os.close(fd)
    state_fd = os.open(base, journal.DIR_FLAGS)
    try:
        metadata, _, _ = deletion.read_pending(state_fd, op)
        return 'delete', metadata
    finally:
        os.close(state_fd)


def status(base, journal, deletion):
    pending, clearing = state_names(base, journal)
    if clearing:
        fd = journal._open_pending(base, 'clearing')
        try:
            journal._remaining_clear_files(fd)
        finally:
            os.close(fd)
        return {'ok': True, 'state': 'clearing'}
    if not pending:
        return {'ok': True, 'state': 'idle'}
    kind, meta = inspect_pending(base, journal, deletion)
    result = {'ok': True, 'state': 'pending-' + kind,
              'category': meta['name'] if kind == 'update' else meta['category'],
              'source_sha256': meta['source_sha256'], 'binary_sha256': meta['binary_sha256']}
    if kind == 'delete':
        result['operation_id'] = meta['operation_id']
    return result


def directory_identity(root, name, deps):
    result = []
    for path, allowed in ((root, False), (root / name, True)):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode), 'Unsafe blacklist directory')
        deps.preflight._check_blacklist_directory_acl(path, info, allow_root_acl=allowed)
        result.append((info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode))
    return tuple(result)


def restore_update(base, name, deps):
    j, u, s, local = deps.journal, deps.update, deps.save, deps.local
    pending, clearing = state_names(base, j)
    require(pending and not clearing, 'No recoverable pending update')
    kind, meta = inspect_pending(base, j, deps.deletion)
    require(kind == 'update' and meta['name'] == name, 'Pending update category does not match')
    # Validate the actual configured root and category before any publication.
    root = u.ROOT
    identity = directory_identity(root, name, deps)
    s.check_config_directory()
    config, info = s.read_snapshot()
    categories = u._expected_reload_categories(config)
    configured = name in categories
    require(not any(c != name and c.casefold() == name.casefold() for c in categories),
            'Ambiguous category spelling')
    for prefix in ('source', 'binary'):
        if prefix == 'binary' and meta['binary_sha256'] is None:
            continue
        owner = (meta[prefix + '_uid'], meta[prefix + '_gid'])
        allowed = {(u.UID, u.GID)}
        if configured:
            allowed.add((0, 0))
        require(owner in allowed and meta[prefix + '_mode'] == 0o644,
                'Backup ownership or mode outside recovery policy')
    if not configured:
        require(stat.S_IMODE(identity[1][4]) == 0o775, 'Unsafe local category mode')
    if configured:
        require(meta['binary_sha256'] is not None, 'Configured backup has no compiled table')
        require(u._service_active() is True, 'ufdbGuard inactive; use incident maintenance procedure')
        evidence = None
    else:
        evidence = local.confirm_inactive(name)

    def check_config():
        current, version = s.read_snapshot()
        require(current == config and s.same_version(info, version),
                'Configuration changed; preserve journal')
        require(directory_identity(root, name, deps) == identity,
                'Blacklist directory changed; preserve journal')

    check_config()
    restored = j.recover_transaction(base, root)
    require(restored.get('ok') is True and restored.get('restored') is True
            and restored.get('category') == name, 'Restoration not confirmed')
    check_config()
    if configured:
        # Existing bounded verifier checks compiled pairs, new daemon log evidence,
        # and health of Squid and ufdbGuard. No second automatic reload on failure.
        reload_evidence = u._reload_and_check()
        require(reload_evidence.get('confirmed') is True, 'Reload not confirmed; preserve journal')
    else:
        # Local pair must pass existing ACL/file checks; no reload is requested.
        snapshot = local.read_local_snapshot(name)
        require(j.digest(snapshot['source']) == meta['source_sha256'] and
                (j.digest(snapshot['binary']) if snapshot['binary'] is not None else None)
                == meta['binary_sha256'], 'Restored local pair differs')
        require(local.confirm_inactive(name) == evidence, 'Daemon evidence changed; preserve journal')
    check_config()
    j.clear_transaction(base)
    return {'ok': True, 'category': name, 'restored': True,
            'reload_executed': configured, 'reload_confirmed': configured}


def execute(args, deps):
    """Internal dispatcher. main enforces the root-only installed boundary."""
    if args.action != 'status':
        require(args.confirm is True, 'Explicit confirmation required')
    if args.action == 'recover-delete':
        require(OPERATION.fullmatch(args.operation_id), 'Invalid operation ID')
        # recover_delete acquires the common lock internally. Do not nest flock.
        return deps.deletion.recover_delete(args.operation_id, confirm=True)
    if args.action == 'restore-update':
        require(NAME.fullmatch(args.category), 'Invalid category')
    j = deps.journal
    base = deps.update.JOURNAL_DIR
    with deps.save.exclusive_lock():
        if args.action == 'status':
            return status(base, j, deps.deletion)
        if args.action == 'restore-update':
            return restore_update(base, args.category, deps)
        if args.action == 'resume-clear':
            pending, clearing = state_names(base, j)
            require(not pending, 'Pending journal must not be discarded')
            # An idle retry also synchronizes the parent after a final fsync failure.
            j.clear_transaction(base)
            return {'ok': True, 'state': 'idle', 'resumed': clearing,
                    'reload_executed': False}
    raise ValueError('Unknown recovery action')


def check_installed_boundary():
    require(os.geteuid() == 0, 'Recovery requires root')
    require(sys.flags.isolated, 'Invoke installed command with python3 -I -B')
    path = Path(__file__).absolute()
    require(path == INSTALLED and path.resolve() == INSTALLED,
            'Execute only the reviewed root-owned installed copy')
    for entry in (path, *path.parents):
        info = entry.lstat()
        expected = stat.S_ISREG if entry == path else stat.S_ISDIR
        require(expected(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe installed code path')
    sys.path.insert(0, str(path.parent))


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        check_installed_boundary()
        result = execute(args, load_dependencies())
        require(result.get('ok') is True, 'Recovery not confirmed')
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': str(exc)[:500]}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
