"""proxy manager - exclusao recuperavel de blacklists locais."""

import os
import re
import stat
import json
import uuid
import hashlib

from pathlib import Path
from datetime import datetime, timezone

from proxy_ufdb_save import exclusive_lock

from proxy_ufdb_blacklist_create import validate_name

from proxy_ufdb_blacklist_local import (
    confirm_inactive,
    read_local_snapshot,
    same_local_snapshot,
)

from proxy_ufdb_blacklist_update import (
    ROOT,
    JOURNAL_DIR,
    UID,
    GID,
)

from proxy_ufdb_blacklist_journal import (
    pending_transaction,
)

SHA_PATTERN = re.compile(r"^[a-f0-9]{64}$")

DIR_FLAGS = (
    os.O_RDONLY |
    os.O_DIRECTORY |
    os.O_NOFOLLOW |
    os.O_CLOEXEC
)

FILE_FLAGS = (
    os.O_WRONLY |
    os.O_CREAT |
    os.O_EXCL |
    os.O_NOFOLLOW |
    os.O_CLOEXEC
)


def digest(content):
    return hashlib.sha256(content).hexdigest()


def binary_digest(snapshot):
    binary = snapshot["binary"]

    return digest(binary) if binary is not None else None


def reject(message, **fields):

    return {
        "ok": False,
        "deleted": False,
        "applied": False,
        "reload_executed": False,
        **fields,
        "error": message,
    }


def validate_request(
    name,
    expected_sha256,
    expected_compiled_sha256,
):

    validate_name(name)

    if (
        not isinstance(expected_sha256, str)
        or not SHA_PATTERN.fullmatch(expected_sha256)
    ):
        raise ValueError("SHA-256 de origem invalido.")

    if expected_compiled_sha256 is not None:

        if (
            not isinstance(expected_compiled_sha256, str)
            or not SHA_PATTERN.fullmatch(
                expected_compiled_sha256
            )
        ):
            raise ValueError(
                "SHA-256 da tabela compilada invalido."
            )


def check_expected(
    snapshot,
    expected_sha256,
    expected_compiled_sha256,
):

    if digest(snapshot["source"]) != expected_sha256:
        raise ValueError(
            "Conflito: domains mudou no servidor."
        )

    if binary_digest(snapshot) != expected_compiled_sha256:
        raise ValueError(
            "Conflito: tabela compilada mudou no servidor."
        )


def preflight_delete(
    name,
    expected_sha256,
    expected_compiled_sha256, *, confirm_state=None):
    """
    Executar somente sob o lock administrativo.

    Nao modifica arquivos nem executa reload.
    """

    validate_request(
        name,
        expected_sha256,
        expected_compiled_sha256,
    )

    if pending_transaction(JOURNAL_DIR):
        raise RuntimeError(
            "Existe transacao administrativa pendente."
        )

    evidence = (confirm_state or confirm_inactive)(name)

    snapshot = read_local_snapshot(name)

    check_expected(
        snapshot,
        expected_sha256,
        expected_compiled_sha256,
    )

    return evidence, snapshot


def revalidate_delete(name, evidence, snapshot, *, confirm_state=None):

    if (confirm_state or confirm_inactive)(name) != evidence:
        raise RuntimeError(
            "Estado do daemon alterado."
        )

    current = read_local_snapshot(name)

    if not same_local_snapshot(snapshot, current):
        raise RuntimeError(
            "Categoria alterada durante a operacao."
        )


def write_durable(directory_fd, name, content):

    fd = os.open(
        name,
        FILE_FLAGS,
        0o600,
        dir_fd=directory_fd,
    )

    with os.fdopen(fd, "wb") as handle:

        os.fchmod(handle.fileno(), 0o600)

        handle.write(content)
        handle.flush()

        os.fsync(handle.fileno())


def read_backup_file(directory_fd, name, expected):

    fd = os.open(
        name,
        os.O_RDONLY |
        os.O_NOFOLLOW |
        os.O_NONBLOCK |
        os.O_CLOEXEC,
        dir_fd=directory_fd,
    )

    with os.fdopen(fd, "rb") as handle:

        info = os.fstat(handle.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size != len(expected)
        ):
            raise RuntimeError(
                "Arquivo de backup inseguro."
            )

        actual = handle.read(len(expected) + 1)

        if actual != expected:
            raise RuntimeError(
                "Conteudo do backup divergente."
            )


def create_delete_backup(base, name, snapshot):
    """
    Criar backup duravel antes de qualquer exclusao.

    O diretorio pending bloqueia novas operacoes.

    Em caso de falha, preservar o journal para
    inspecao administrativa.
    """

    validate_name(name)

    base = Path(base)

    base_fd = os.open(base, DIR_FLAGS)

    try:

        info = os.fstat(base_fd)

        if (
            info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise RuntimeError(
                "Diretorio administrativo inseguro."
            )

        operation_id = uuid.uuid4().hex

        source_info = snapshot["source_info"]
        binary_info = snapshot["binary_info"]

        metadata = {
            "version": 1,
            "operation": "blacklist_delete",
            "operation_id": operation_id,
            "category": name,
            "created_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "source_sha256": digest(
                snapshot["source"]
            ),
            "binary_sha256": binary_digest(snapshot),
            "source_uid": source_info.st_uid,
            "source_gid": source_info.st_gid,
            "source_mode": stat.S_IMODE(
                source_info.st_mode
            ),
            "binary_uid": (
                binary_info.st_uid
                if binary_info is not None else None
            ),
            "binary_gid": (
                binary_info.st_gid
                if binary_info is not None else None
            ),
            "binary_mode": (
                stat.S_IMODE(binary_info.st_mode)
                if binary_info is not None else None
            ),
            "directory_uid": UID,
            "directory_gid": GID,
            "directory_mode": 0o775,
            "directory_identity": list(
                snapshot["identity"]
            ),
            "temporary_name": (
                ".proxy-delete-" + operation_id
            ),
        }
        if snapshot.get("configured_at_delete") is True:
            metadata["configured_at_delete"] = True
            metadata["config_sha256_at_delete"] = (
                snapshot["config_sha256_at_delete"]
            )

        encoded = json.dumps(
            metadata,
            sort_keys=True,
        ).encode("utf-8")

        # mkdir exclusivo: nunca substituir journal existente.
        os.mkdir("pending", 0o700, dir_fd=base_fd)
        os.fsync(base_fd)

        pending_fd = os.open(
            "pending",
            DIR_FLAGS,
            dir_fd=base_fd,
        )

        try:

            files = {
                "domains": snapshot["source"],
                "delete.json": encoded,
            }

            if snapshot["binary"] is not None:
                files["domains.ufdb"] = snapshot["binary"]

            for filename, content in files.items():

                write_durable(
                    pending_fd,
                    filename,
                    content,
                )

            os.fsync(pending_fd)

            if set(os.listdir(pending_fd)) != set(files):
                raise RuntimeError(
                    "Estrutura do backup divergente."
                )

            for filename, content in files.items():

                read_backup_file(
                    pending_fd,
                    filename,
                    content,
                )

            os.fsync(base_fd)

        finally:
            os.close(pending_fd)

        return metadata

    finally:
        os.close(base_fd)


# A movimentacao e remocao controladas serao
# implementadas antes de expor a operacao ao socket.


import ctypes

from proxy_ufdb_save import same_version
from proxy_ufdb_blacklist_publish import read_local_pair


RENAME_NOREPLACE = 1

_libc = ctypes.CDLL(None, use_errno=True)

_renameat2 = _libc.renameat2

_renameat2.argtypes = (
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint,
)

_renameat2.restype = ctypes.c_int


def rename_noreplace(
    source_fd,
    source,
    destination_fd,
    destination,
):

    result = _renameat2(
        source_fd,
        os.fsencode(source),
        destination_fd,
        os.fsencode(destination),
        RENAME_NOREPLACE,
    )

    if result != 0:

        error = ctypes.get_errno()

        raise OSError(
            error,
            os.strerror(error),
        )


def file_identity(info):
    return info.st_dev, info.st_ino


def require_absent(directory_fd, name):

    try:

        os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

    except FileNotFoundError:

        return

    raise RuntimeError(
        "Caminho deveria estar ausente: " + name
    )


def verify_root(root_fd, snapshot):

    info = os.fstat(root_fd)

    if (
        file_identity(info)
        != tuple(snapshot["identity"][:2])
        or (info.st_uid, info.st_gid) != (UID, GID)
        or stat.S_IMODE(info.st_mode) != 0o755
    ):
        raise RuntimeError(
            "Diretorio principal alterado."
        )


def verify_named_directory(
    root_fd,
    name,
    directory_fd,
    snapshot,
):

    verify_root(root_fd, snapshot)

    actual = os.fstat(directory_fd)

    named = os.stat(
        name,
        dir_fd=root_fd,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISDIR(named.st_mode)
        or file_identity(actual)
        != tuple(snapshot["identity"][2:])
        or file_identity(actual)
        != file_identity(named)
        or (actual.st_uid, actual.st_gid)
        != (UID, GID)
        or stat.S_IMODE(actual.st_mode)
        != 0o775
    ):
        raise RuntimeError(
            "Identidade do diretorio alterada."
        )


def verify_directory_pair(directory_fd, snapshot):

    source, source_info, binary, binary_info = (
        read_local_pair(
            directory_fd,
            UID,
            GID,
        )
    )

    expected = {"domains"}

    if snapshot["binary"] is not None:
        expected.add("domains.ufdb")

    if set(os.listdir(directory_fd)) != expected:
        raise RuntimeError(
            "Arquivos inesperados na categoria."
        )

    if (
        source != snapshot["source"]
        or binary != snapshot["binary"]
        or not same_version(
            source_info,
            snapshot["source_info"],
        )
    ):
        raise RuntimeError(
            "Conteudo da categoria alterado."
        )

    if snapshot["binary_info"] is not None:

        if (
            binary_info is None
            or not same_version(
                binary_info,
                snapshot["binary_info"],
            )
        ):
            raise RuntimeError(
                "Tabela compilada alterada."
            )


def run_as_ufdb(operation):
    """
    O processo pai permanece root.
    O filho abandona seus privilegios antes da escrita.
    """

    pid = os.fork()

    if pid == 0:

        try:

            os.setgroups([])
            os.setgid(GID)
            os.setuid(UID)

            if (
                os.getresuid() != (UID, UID, UID)
                or os.getresgid() != (GID, GID, GID)
            ):
                raise RuntimeError(
                    "Identidade do filho inesperada."
                )

            operation()

        except BaseException as exc:

            message = (
                "Falha no processo ufdb: "
                + str(exc) + "\n"
            )

            try:
                os.write(2, message.encode())
            finally:
                os._exit(1)

        os._exit(0)

    _, status = os.waitpid(pid, 0)

    if (
        not os.WIFEXITED(status)
        or os.WEXITSTATUS(status) != 0
    ):
        raise RuntimeError(
            "Operacao de filesystem nao confirmada."
        )


def move_to_temporary(
    root_fd,
    directory_fd,
    name,
    temporary,
    snapshot,
):

    def operation():

        verify_named_directory(
            root_fd,
            name,
            directory_fd,
            snapshot,
        )

        verify_directory_pair(
            directory_fd,
            snapshot,
        )

        require_absent(root_fd, temporary)

        rename_noreplace(
            root_fd,
            name,
            root_fd,
            temporary,
        )

        os.fsync(root_fd)

    run_as_ufdb(operation)

    require_absent(root_fd, name)

    verify_named_directory(
        root_fd,
        temporary,
        directory_fd,
        snapshot,
    )

    verify_directory_pair(
        directory_fd,
        snapshot,
    )


def remove_temporary(
    root_fd,
    directory_fd,
    temporary,
    snapshot,
):

    def operation():

        verify_named_directory(
            root_fd,
            temporary,
            directory_fd,
            snapshot,
        )

        verify_directory_pair(
            directory_fd,
            snapshot,
        )

        # Nunca utilizar shutil.rmtree ou rm -rf.
        if snapshot["binary"] is not None:

            os.unlink(
                "domains.ufdb",
                dir_fd=directory_fd,
            )

        os.unlink(
            "domains",
            dir_fd=directory_fd,
        )

        os.fsync(directory_fd)

        if os.listdir(directory_fd):
            raise RuntimeError(
                "Diretorio temporario nao esta vazio."
            )

        verify_named_directory(
            root_fd,
            temporary,
            directory_fd,
            snapshot,
        )

        os.rmdir(
            temporary,
            dir_fd=root_fd,
        )

        os.fsync(root_fd)

    run_as_ufdb(operation)

    require_absent(root_fd, temporary)


def verify_delete_backup(directory_fd, metadata, snapshot):

    info = os.fstat(directory_fd)

    if (
        info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError(
            "Diretorio de backup inseguro."
        )

    expected = {
        "domains": snapshot["source"],
        "delete.json": json.dumps(
            metadata,
            sort_keys=True,
        ).encode("utf-8"),
    }

    if snapshot["binary"] is not None:

        expected["domains.ufdb"] = snapshot["binary"]

    if set(os.listdir(directory_fd)) != set(expected):
        raise RuntimeError(
            "Estrutura do backup alterada."
        )

    for name, content in expected.items():

        read_backup_file(
            directory_fd,
            name,
            content,
        )


def archive_delete_backup(metadata, snapshot):

    operation_id = metadata["operation_id"]

    if not re.fullmatch(
        r"[a-f0-9]{32}",
        operation_id,
    ):
        raise ValueError(
            "Identificador de operacao invalido."
        )

    archive_name = "deleted-" + operation_id

    state_fd = os.open(
        JOURNAL_DIR,
        DIR_FLAGS,
    )

    try:

        info = os.fstat(state_fd)

        if (
            info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise RuntimeError(
                "Diretorio de estado inseguro."
            )

        pending_fd = os.open(
            "pending",
            DIR_FLAGS,
            dir_fd=state_fd,
        )

        try:

            verify_delete_backup(
                pending_fd,
                metadata,
                snapshot,
            )

            require_absent(
                state_fd,
                archive_name,
            )

            rename_noreplace(
                state_fd,
                "pending",
                state_fd,
                archive_name,
            )

            os.fsync(state_fd)

            require_absent(
                state_fd,
                "pending",
            )

            archived = os.stat(
                archive_name,
                dir_fd=state_fd,
                follow_symlinks=False,
            )

            if (
                file_identity(archived)
                != file_identity(os.fstat(pending_fd))
            ):
                raise RuntimeError(
                    "Identidade do backup alterada."
                )

            verify_delete_backup(
                pending_fd,
                metadata,
                snapshot,
            )

        finally:

            os.close(pending_fd)

    finally:

        os.close(state_fd)

    return archive_name


def delete_local_blacklist(
    name,
    expected_sha256,
    expected_compiled_sha256, *, confirm_configured=False):

    if type(confirm_configured) is not bool:
        return reject("Confirmacao de risco invalida.")

    confirm_state = (
        confirm_configured_state
        if confirm_configured
        else confirm_inactive
    )

    with exclusive_lock():

        try:

            evidence, snapshot = preflight_delete(name, expected_sha256, expected_compiled_sha256, confirm_state=confirm_state)

        except Exception as exc:

            return reject(
                str(exc),
                category=name,
                status_uncertain=False,
            )

        metadata = None
        phase = "backup"
        moved = False

        try:

            if confirm_configured:
                snapshot["configured_at_delete"] = True
                snapshot["config_sha256_at_delete"] = evidence[0]
            metadata = create_delete_backup(
                JOURNAL_DIR,
                name,
                snapshot,
            )

            phase = "revalidation"

            revalidate_delete(name, evidence, snapshot, confirm_state=confirm_state)

            temporary = metadata["temporary_name"]

            root_fd = os.open(ROOT, DIR_FLAGS)

            try:

                verify_root(root_fd, snapshot)

                directory_fd = os.open(
                    name,
                    DIR_FLAGS,
                    dir_fd=root_fd,
                )

                try:

                    phase = "move"

                    move_to_temporary(
                        root_fd,
                        directory_fd,
                        name,
                        temporary,
                        snapshot,
                    )

                    moved = True

                    phase = "post_move"

                    if confirm_state(name) != evidence:

                        raise RuntimeError(
                            "Daemon alterado apos movimentacao."
                        )

                    phase = "remove"

                    require_absent(
                        root_fd,
                        name,
                    )

                    remove_temporary(
                        root_fd,
                        directory_fd,
                        temporary,
                        snapshot,
                    )

                    phase = "final_validation"

                    require_absent(root_fd, name)
                    require_absent(root_fd, temporary)

                    if (
                        file_identity(
                            os.stat(
                                ROOT,
                                follow_symlinks=False,
                            )
                        )
                        != file_identity(
                            os.fstat(root_fd)
                        )
                    ):
                        raise RuntimeError(
                            "Raiz das blacklists substituida."
                        )

                    if confirm_state(name) != evidence:

                        raise RuntimeError(
                            "Estado final do daemon divergente."
                        )

                    phase = "archive"

                    archive = archive_delete_backup(
                        metadata,
                        snapshot,
                    )

                finally:

                    os.close(directory_fd)

            finally:

                os.close(root_fd)

        except Exception as exc:

            # Nenhuma repeticao ou restauracao automatica.
            # Preservar a evidencia existente para recuperacao.
            return reject(
                str(exc),
                category=name,
                phase=phase,
                operation_id=(
                    metadata["operation_id"]
                    if metadata is not None else None
                ),
                status_uncertain=(
                    moved or phase in {
                        "move",
                        "post_move",
                        "remove",
                        "final_validation",
                        "archive",
                    }
                ),
                recovery_required=True,
            )

        return {
            "ok": True,
            "deleted": True,
            "category": name,
            "configured": confirm_configured,
            "configuration_cleanup_required": confirm_configured,
            "applied": False,
            "reload_executed": False,
            "reload_required": False,
            "backup_created": True,
            "backup_id": metadata["operation_id"],
            "backup_name": archive,
            "sha256": expected_sha256,
            "compiled_sha256": expected_compiled_sha256,
            "status_uncertain": False,
            "recovery_required": False,
        }



def confirm_configured_state(name):

    from proxy_ufdb_save import read_snapshot
    from proxy_ufdb_blacklist_loaded import confirm_loaded_categories
    from proxy_ufdb_blacklist_update import _expected_reload_categories

    validate_name(name)

    config, info = read_snapshot()

    configured = _expected_reload_categories(config)

    if name not in configured:
        raise ValueError(
            "Categoria nao configurada. Atualize a consulta."
        )

    evidence = confirm_loaded_categories()

    if evidence.get("confirmed") is not True:
        raise ValueError("Estado do daemon nao confirmado.")

    if evidence["config_sha256"] != digest(config):
        raise ValueError("Configuracao divergente.")

    if set(evidence["categories"]) != set(configured):
        raise ValueError("Categorias carregadas divergentes.")

    current, current_info = read_snapshot()

    if (
        current != config
        or not same_version(info, current_info)
    ):
        raise ValueError(
            "Configuracao alterada durante verificacao."
        )

    return (
        digest(config),
        info.st_dev,
        info.st_ino,
        info.st_ctime_ns,
        info.st_mtime_ns,
        evidence["pid"],
        evidence["invocation_id"],
        evidence["reload_started"],
        tuple(sorted(evidence["categories"])),
    )
