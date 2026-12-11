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

from proxy_ufdb_blacklist_publish import digest, read_regular, stage, set_owner_mode, MAX_SOURCE, MAX_BINARY

SHA = re.compile(r"^[a-f0-9]{64}$")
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


def _open_pending(base):
    """Open the pending directory without following links and verify its inode."""
    fd = os.open(base / "pending", DIR_FLAGS)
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


def pending_transaction(base):
    base = _checked_journal_base(base)
    return (base / "pending").exists() or (base / "pending").is_symlink()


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


def recover_transaction(base, allowed_blacklist_root):
    """Restore the prior pair from an existing transaction journal.

    Does not perform systemctl reload; caller must check/reload service after
    recovery before clearing journal.  Can be rerun if interrupted.
    """
    base = _checked_journal_base(base)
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
        finally:
            os.close(directory_fd)
    finally:
        os.close(root_fd)
    return {"ok": True, "restored": True, "category": metadata["name"], "reload_required": True}


def clear_transaction(base):
    """Only call after published version or restored version is verified active."""
    base = _checked_journal_base(base)
    pending = base / "pending"
    dir_fd = _open_pending(base)
    try:
        metadata, _, _ = _read_transaction(dir_fd)
        expected_files = {"metadata.json", "old-domains"}
        if metadata["binary_sha256"] is not None:
            expected_files.add("old-domains.ufdb")

        # Preservar os metadados ate remover os dados.
        for name in ("old-domains", "old-domains.ufdb", "metadata.json"):
            if name in expected_files:
                os.unlink(name, dir_fd=dir_fd)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    os.rmdir(pending)
    parent_fd = os.open(base, DIR_FLAGS)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
