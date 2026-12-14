"""Transient crash-recovery journal for ufdbGuard blacklist pair updates.

Only call while holding the PROXY administrative exclusive flock.
Never accepts an untrusted directory: caller must validate configured category.
The journal is separate from the ufdb-writable blacklist tree and must be
root-owned, mode 0700 in production. Does not reload ufdbGuard.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from proxy_ufdb_blacklist_publish import digest, read_regular, stage, set_owner_mode, MAX_SOURCE, MAX_BINARY, STAGING_PREFIX

SHA = re.compile(r"^[a-f0-9]{64}$")
STAGING_NAME = re.compile(r"\.proxy-bl-[a-f0-9]{32}")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def _checked_journal_base(base):
    base = Path(base)
    info = base.lstat()
    if (not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Diretorio de transacoes inseguro; requer proprietario root e modo 0700.")
    return base


def _open_pending(base, name="pending"):
    """Open a journal directory without following links and verify its inode."""
    fd = os.open(base / name, DIR_FLAGS)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("Diretorio pending inseguro.")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_durable(dir_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=dir_fd)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def _read_journal_file(dir_fd, name, limit):
    data, info = read_regular(dir_fd, name, limit)
    if (info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1):
        raise ValueError("Arquivo do journal com permissoes inesperadas.")
    return data


def _validate_file_metadata(obj, prefix):
    # Linux uid_t/gid_t are unsigned 32-bit; all-ones is the chown sentinel.
    for suffix in ("uid", "gid"):
        value = obj[f"{prefix}_{suffix}"]
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFE:
            raise ValueError("Proprietario ou grupo invalido no journal.")
    mode = obj[f"{prefix}_mode"]
    if type(mode) is not int or not 0 <= mode <= 0o777:
        raise ValueError("Modo de arquivo invalido no journal.")


def _validate_metadata(obj):
    if not isinstance(obj, dict) or set(obj) != {
        "name", "source_sha256", "binary_sha256", "source_uid", "source_gid",
        "source_mode", "binary_uid", "binary_gid", "binary_mode"
    }:
        raise ValueError("Metadados do journal invalidos.")
    if not isinstance(obj["name"], str) or not NAME.fullmatch(obj["name"]):
        raise ValueError("Categoria invalida no journal.")
    if (
        not isinstance(obj["source_sha256"], str)
        or not SHA.fullmatch(obj["source_sha256"])
    ):
        raise ValueError("Hash de origem invalido no journal.")

    _validate_file_metadata(obj, "source")

    binary_fields = (
        "binary_sha256",
        "binary_uid",
        "binary_gid",
        "binary_mode",
    )

    if obj["binary_sha256"] is None:

        if any(obj[key] is not None for key in binary_fields):
            raise ValueError("Metadados de tabela ausente invalidos.")

    else:

        if (
            not isinstance(obj["binary_sha256"], str)
            or not SHA.fullmatch(obj["binary_sha256"])
        ):
            raise ValueError("Hash da tabela invalido no journal.")

        _validate_file_metadata(obj, "binary")

    return obj


def _read_metadata(dir_fd):
    raw = _read_journal_file(dir_fd, "metadata.json", 4096)
    return _validate_metadata(json.loads(raw))


def _read_transaction(dir_fd):
    """Validate the entire journal before restoring or removing any files."""
    metadata = _read_metadata(dir_fd)
    expected = {"metadata.json", "old-domains"}
    if metadata["binary_sha256"] is not None:
        expected.add("old-domains.ufdb")
    if set(os.listdir(dir_fd)) != expected:
        raise ValueError("Estrutura do journal inesperada.")

    source = _read_journal_file(dir_fd, "old-domains", MAX_SOURCE)
    binary = None
    if metadata["binary_sha256"] is not None:
        binary = _read_journal_file(dir_fd, "old-domains.ufdb", MAX_BINARY)
    if digest(source) != metadata["source_sha256"]:
        raise ValueError("Journal de origem corrompido.")
    if binary is not None and digest(binary) != metadata["binary_sha256"]:
        raise ValueError("Journal da tabela corrompido.")
    return metadata, source, binary


def _present(path):
    # Do not suppress inaccessible state or dangling symlinks.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _sync_base(base):
    fd = os.open(base, DIR_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending_transaction(base):
    base = _checked_journal_base(base)
    if _present(base / "pending") or _present(base / "clearing"):
        return True
    # A previous finalization/archive may have removed its blocking name
    # before a failed fsync. Do not authorize new writes until the current
    # namespace is successfully synchronized. Errors propagate fail-closed.
    _sync_base(base)
    return False


def begin_transaction(
    base,
    category_directory,
    expected_sha256,
    *,
    allow_missing_binary=False,
):
    """Persist old domains and domains.ufdb *before* publishing either file.

    Must be called with the administrative flock held. Caller must have
    validated the category against ufdbGuard.conf; no HTTP input path allowed.
    """
    base = _checked_journal_base(base)
    directory = Path(category_directory)
    name = directory.name
    if not NAME.fullmatch(name) or not SHA.fullmatch(expected_sha256):
        raise ValueError("Categoria ou SHA-256 invalido.")
    if pending_transaction(base):
        raise RuntimeError("Existe transacao pendente. Recupere antes de atualizar.")

    directory_fd = os.open(directory, DIR_FLAGS)
    try:
        source, a = read_regular(directory_fd, "domains", MAX_SOURCE)
        try:
            binary, b = read_regular(
                directory_fd,
                "domains.ufdb",
                MAX_BINARY,
            )
        except FileNotFoundError:
            if not allow_missing_binary:
                raise
            binary, b = None, None
        if digest(source) != expected_sha256:
            raise ValueError("Conflito: domains mudou no servidor.")
        if any(entry.startswith(STAGING_PREFIX) for entry in os.listdir(directory_fd)):
            raise ValueError("Residuos de publicacao exigem inspecao antes do journal.")
    finally:
        os.close(directory_fd)

    meta = {
        "name": name,
        "source_sha256": digest(source),
        "binary_sha256": (
            digest(binary)
            if binary is not None else None
        ),
        "source_uid": a.st_uid, "source_gid": a.st_gid,
        "source_mode": stat.S_IMODE(a.st_mode),
        "binary_uid": b.st_uid if b is not None else None,
        "binary_gid": b.st_gid if b is not None else None,
        "binary_mode": (
            stat.S_IMODE(b.st_mode)
            if b is not None else None
        ),
    }
    _validate_metadata(meta)

    os.mkdir(base / "pending", 0o700)
    try:
        dir_fd = _open_pending(base)
        try:
            _write_durable(dir_fd, "old-domains", source)
            if binary is not None:
                _write_durable(dir_fd, "old-domains.ufdb", binary)
            _write_durable(dir_fd, "metadata.json", json.dumps(meta, sort_keys=True).encode())
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        parent_fd = os.open(base, DIR_FLAGS)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except BaseException:
        # An incomplete journal is intentionally retained; manual inspection
        # is safer than attempting to erase an uncertain transaction record.
        raise
    return {"ok": True, "journal_created": True, "category": name}


def _staging_snapshot(directory_fd, metadata):
    """Only reserved staging names in the journal's category are eligible.

    The exclusive administrative lock is required. The directory remains
    writable by ufdb, so this is not a proof of provenance against a hostile
    process with that identity. Reject unsafe candidates, never follow links.
    """
    directory_info = os.fstat(directory_fd)
    owners = {(os.geteuid(), os.getegid()),
              (os.geteuid(), directory_info.st_gid)}
    modes = {0o600, 0o644}
    for prefix in ("source", "binary"):
        if metadata[f"{prefix}_uid"] is not None:
            owners.add((metadata[f"{prefix}_uid"], metadata[f"{prefix}_gid"]))
            modes.add(metadata[f"{prefix}_mode"])
    names = sorted(name for name in os.listdir(directory_fd)
                   if name.startswith(STAGING_PREFIX))
    if len(names) > 64:
        raise ValueError("Quantidade de residuos de publicacao inesperada.")
    result = {}
    for name in names:
        if not STAGING_NAME.fullmatch(name):
            raise ValueError("Nome de residuo de publicacao invalido.")
        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_uid, info.st_gid) not in owners
                or stat.S_IMODE(info.st_mode) not in modes
                or info.st_size > MAX_BINARY):
            raise ValueError("Residuo de publicacao inseguro.")
        result[name] = _staging_identity(info)
    return result


def _staging_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _remove_recovered_staging(directory_fd, metadata, expected):
    # Revalidate the complete set before any deletion. Unrelated names are
    # untouched. Never recursively remove a directory or follow a symlink.
    if _staging_snapshot(directory_fd, metadata) != expected:
        raise ValueError("Residuos mudaram durante recuperacao.")
    for name, identity in expected.items():
        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if _staging_identity(info) != identity:
            raise ValueError("Identidade de residuo alterada.")
        os.unlink(name, dir_fd=directory_fd)
    if expected:
        os.fsync(directory_fd)
    if _staging_snapshot(directory_fd, metadata):
        raise ValueError("Residuos remanescentes; journal preservado.")


def recover_transaction(base, allowed_blacklist_root):
    """Restore the prior pair from an existing transaction journal.

    Does not perform systemctl reload; caller must check/reload service after
    recovery before clearing journal.  Can be rerun if interrupted.
    """
    base = _checked_journal_base(base)
    if _present(base / "clearing"):
        raise ValueError("Finalizacao pendente; conclua a limpeza, nao restaure o backup.")
    journal_fd = _open_pending(base)
    try:
        metadata, source, binary = _read_transaction(journal_fd)
    finally:
        os.close(journal_fd)

    root = Path(allowed_blacklist_root)
    root_fd = os.open(root, DIR_FLAGS)
    try:
        directory_fd = os.open(metadata["name"], DIR_FLAGS, dir_fd=root_fd)
        try:
            staged_before = _staging_snapshot(directory_fd, metadata)
            for destination, content, prefix in (
                ("domains", source, "source"),
                ("domains.ufdb", binary, "binary"),
            ):
                if content is None:
                    # A versao anterior nao possuia tabela.
                    try:
                        info = os.stat(
                            destination,
                            dir_fd=directory_fd,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        pass
                    else:
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or info.st_nlink != 1
                        ):
                            raise ValueError(
                                "Tabela inesperada na recuperacao."
                            )

                        os.unlink(
                            destination,
                            dir_fd=directory_fd,
                        )

                    continue

                tmp = stage(directory_fd, content)
                try:
                    set_owner_mode(directory_fd, tmp, metadata[f"{prefix}_uid"],
                                   metadata[f"{prefix}_gid"], metadata[f"{prefix}_mode"])
                    os.replace(tmp, destination, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                finally:
                    try:
                        os.unlink(tmp, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
            os.fsync(directory_fd)
            actual_source, _ = read_regular(directory_fd, "domains", MAX_SOURCE)
            if binary is None:
                try:
                    os.stat(
                        "domains.ufdb",
                        dir_fd=directory_fd,
                        follow_symlinks=False,
                    )
                except FileNotFoundError:
                    actual_binary = None
                else:
                    raise RuntimeError(
                        "Tabela deveria estar ausente."
                    )
            else:
                actual_binary, _ = read_regular(
                    directory_fd,
                    "domains.ufdb",
                    MAX_BINARY,
                )

            if actual_source != source or actual_binary != binary:
                raise RuntimeError("Restauracao nao verificada; journal preservado.")
            _remove_recovered_staging(directory_fd, metadata, staged_before)
        finally:
            os.close(directory_fd)
    finally:
        os.close(root_fd)
    return {"ok": True, "restored": True, "category": metadata["name"], "reload_required": True}


def _remaining_clear_files(dir_fd):
    """Only a validated journal renamed to clearing may be partially removed."""
    remaining = set(os.listdir(dir_fd))
    if not remaining:
        return ()
    # Metadata is always removed last. The remainder must be a suffix of
    # the original deletion sequence, with every retained hash validated.
    metadata = _read_metadata(dir_fd)
    order = ["old-domains"]
    if metadata["binary_sha256"] is not None:
        order.append("old-domains.ufdb")
    order.append("metadata.json")
    for i in range(len(order)):
        if set(order[i:]) == remaining:
            break
    else:
        raise ValueError("Estrutura da finalizacao inesperada.")
    for filename, prefix, limit in (
        ("old-domains", "source", MAX_SOURCE),
        ("old-domains.ufdb", "binary", MAX_BINARY),
    ):
        if filename in remaining:
            if digest(_read_journal_file(dir_fd, filename, limit)) != metadata[f"{prefix}_sha256"]:
                raise ValueError("Backup remanescente da finalizacao corrompido.")
    return order[i:]


def clear_transaction(base):
    """Finalize only after the published/restored version is verified active.

    The caller must hold the administrative flock. A durable namespace
    transition distinguishes a committed update from a recoverable one.
    Retrying cleanup never restores the old pair. An incomplete pending
    journal is still rejected; only clearing can be resumed.
    """
    base = _checked_journal_base(base)
    pending, clearing = base / "pending", base / "clearing"
    has_pending, has_clearing = _present(pending), _present(clearing)
    if has_pending and has_clearing:
        raise ValueError("Estados de journal conflitantes.")
    if not has_pending and not has_clearing:
        # Idempotent retry after rmdir succeeded but the final fsync failed.
        _sync_base(base)
        return
    if has_pending:
        dir_fd = _open_pending(base)
        try:
            _read_transaction(dir_fd)
            # The root-owned base and external exclusive lock are mandatory.
            # Never overwrite an existing finalization directory.
            if _present(clearing):
                raise ValueError("Finalizacao ja existente.")
            os.rename(pending, clearing)
        finally:
            os.close(dir_fd)
    dir_fd = _open_pending(base, "clearing")
    try:
        remaining = _remaining_clear_files(dir_fd)
        # Persist the transition before deleting any backup bytes.
        _sync_base(base)
        # On a retry, synchronize earlier removals before progressing.
        os.fsync(dir_fd)
        for name in remaining:
            os.unlink(name, dir_fd=dir_fd)
            # Persist each removal before advancing to the next one.
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    os.rmdir(clearing)
    _sync_base(base)
