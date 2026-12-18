"""Recuperacao administrativa manual de exclusoes interrompidas."""

import os
import re
import stat
import json

import proxy_ufdb_blacklist_delete as deletion

from proxy_ufdb_blacklist_journal import (
    MAX_SOURCE,
    MAX_BINARY,
)

from proxy_ufdb_save import same_version


def read_checked(
    directory_fd,
    name,
    limit,
    uid,
    mode,
    gid=None,
):

    fd = os.open(
        name,
        os.O_RDONLY |
        os.O_NOFOLLOW |
        os.O_NONBLOCK |
        os.O_CLOEXEC,
        dir_fd=directory_fd,
    )

    with os.fdopen(fd, "rb") as handle:

        before = os.fstat(handle.fileno())

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != uid
            or stat.S_IMODE(before.st_mode) != mode
            or before.st_nlink != 1
            or before.st_size > limit
            or (
                gid is not None
                and before.st_gid != gid
            )
        ):
            raise RuntimeError(
                "Arquivo inseguro: " + name
            )

        content = handle.read(limit + 1)

        after = os.fstat(handle.fileno())

        named = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if (
            len(content) > limit
            or len(content) != before.st_size
            or not same_version(before, after)
            or not same_version(after, named)
        ):
            raise RuntimeError(
                "Arquivo alterado: " + name
            )

        return content


def read_pending(state_fd, operation_id, *, backup_name="pending"):

    if (
        not isinstance(operation_id, str)
        or not re.fullmatch(r"[a-f0-9]{32}", operation_id)
        or backup_name not in (
            "pending", "deleted-" + operation_id,
            "cancelled-" + operation_id,
        )
    ):
        raise ValueError("Identificador de backup invalido.")

    pending_fd = os.open(
        backup_name,
        deletion.DIR_FLAGS,
        dir_fd=state_fd,
    )

    try:

        info = os.fstat(pending_fd)

        if (
            info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise RuntimeError(
                "Journal inseguro."
            )

        metadata = json.loads(
            read_checked(
                pending_fd,
                "delete.json",
                8192,
                0,
                0o600,
            )
        )

        if (
            metadata.get("version") != 1
            or metadata.get("operation") != "blacklist_delete"
            or metadata.get("operation_id") != operation_id
            or metadata.get("temporary_name")
                != ".proxy-delete-" + operation_id
        ):
            raise RuntimeError(
                "Metadados de exclusao invalidos."
            )

        deletion.validate_request(
            metadata["category"],
            metadata["source_sha256"],
            metadata["binary_sha256"],
        )

        if (
            metadata["directory_uid"] != deletion.UID
            or metadata["directory_gid"] != deletion.GID
            or metadata["directory_mode"] != 0o775
            or metadata["source_uid"] != deletion.UID
            or metadata["source_gid"] != deletion.GID
            or metadata["source_mode"] != 0o644
        ):
            raise RuntimeError(
                "Metadados de propriedade invalidos."
            )

        identity = metadata["directory_identity"]

        if (
            not isinstance(identity, list)
            or len(identity) != 4
            or any(
                type(value) is not int or value < 0
                for value in identity
            )
        ):
            raise RuntimeError(
                "Identidade da categoria invalida."
            )

        source = read_checked(
            pending_fd,
            "domains",
            MAX_SOURCE,
            0,
            0o600,
        )

        binary = None

        expected = {
            "delete.json",
            "domains",
        }

        if metadata["binary_sha256"] is not None:

            if (
                metadata["binary_uid"] != deletion.UID
                or metadata["binary_gid"] != deletion.GID
                or metadata["binary_mode"] != 0o644
            ):
                raise RuntimeError(
                    "Metadados binarios invalidos."
                )

            binary = read_checked(
                pending_fd,
                "domains.ufdb",
                MAX_BINARY,
                0,
                0o600,
            )

            expected.add("domains.ufdb")

        if set(os.listdir(pending_fd)) != expected:

            raise RuntimeError(
                "Estrutura do journal inesperada."
            )

        snapshot = {
            "source": source,
            "binary": binary,
            "identity": tuple(identity),
        }

        deletion.check_expected(
            snapshot,
            metadata["source_sha256"],
            metadata["binary_sha256"],
        )

        return (
            metadata,
            snapshot,
            deletion.file_identity(info),
        )

    finally:
        os.close(pending_fd)


def exists_at(directory_fd, name):

    try:

        os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        return True

    except FileNotFoundError:

        return False


def verify_remaining(directory_fd, snapshot):

    expected = {
        "domains": (
            snapshot["source"],
            MAX_SOURCE,
        ),
    }

    if snapshot["binary"] is not None:

        expected["domains.ufdb"] = (
            snapshot["binary"],
            MAX_BINARY,
        )

    remaining = set(os.listdir(directory_fd))

    if not remaining.issubset(expected):

        raise RuntimeError(
            "Arquivos temporarios inesperados."
        )

    for name in remaining:

        content, limit = expected[name]

        actual = read_checked(
            directory_fd,
            name,
            limit,
            deletion.UID,
            0o644,
            deletion.GID,
        )

        if actual != content:

            raise RuntimeError(
                "Arquivo temporario divergente: " + name
            )

    return remaining


def finish_temporary(
    root_fd,
    temporary,
    snapshot,
):

    directory_fd = os.open(
        temporary,
        deletion.DIR_FLAGS,
        dir_fd=root_fd,
    )

    try:

        deletion.verify_named_directory(
            root_fd,
            temporary,
            directory_fd,
            snapshot,
        )

        verify_remaining(
            directory_fd,
            snapshot,
        )

        def operation():

            deletion.verify_named_directory(
                root_fd,
                temporary,
                directory_fd,
                snapshot,
            )

            remaining = verify_remaining(
                directory_fd,
                snapshot,
            )

            for filename in sorted(remaining):

                os.unlink(
                    filename,
                    dir_fd=directory_fd,
                )

            os.fsync(directory_fd)

            if os.listdir(directory_fd):

                raise RuntimeError(
                    "Diretorio temporario nao vazio."
                )

            deletion.verify_named_directory(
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

        deletion.run_as_ufdb(operation)

        deletion.require_absent(
            root_fd,
            temporary,
        )

    finally:

        os.close(directory_fd)


def recover_delete(operation_id, *, confirm=False):

    if (
        not isinstance(operation_id, str)
        or not re.fullmatch(
            r"[a-f0-9]{32}",
            operation_id,
        )
        or confirm is not True
    ):
        raise ValueError(
            "Confirmacao explicita e ID valido obrigatorios."
        )

    with deletion.exclusive_lock():

        state_fd = os.open(
            deletion.JOURNAL_DIR,
            deletion.DIR_FLAGS,
        )

        try:

            state_info = os.fstat(state_fd)

            if (
                state_info.st_uid != 0
                or stat.S_IMODE(state_info.st_mode) != 0o700
            ):
                raise RuntimeError(
                    "Diretorio de estado inseguro."
                )

            if exists_at(state_fd, "clearing"):
                raise RuntimeError("Finalizacao de atualizacao pendente.")

            archives = [
                outcome + "-" + operation_id
                for outcome in ("deleted", "cancelled")
                if exists_at(state_fd, outcome + "-" + operation_id)
            ]
            pending_exists = exists_at(state_fd, "pending")
            if len(archives) > 1 or (pending_exists and archives):
                raise RuntimeError("Estados de exclusao conflitantes.")

            # An explicit retry may reconcile an already archived operation.
            # Never bypass a different pending transaction.
            reconciled = not pending_exists and bool(archives)
            backup_name = archives[0] if reconciled else "pending"

            metadata, snapshot, pending_identity = (
                read_pending(
                    state_fd,
                    operation_id,
                    backup_name=backup_name,
                )
            )

            name = metadata["category"]
            temporary = metadata["temporary_name"]

            evidence = deletion.confirm_inactive(name)

            root_fd = os.open(
                deletion.ROOT,
                deletion.DIR_FLAGS,
            )

            try:

                deletion.verify_root(
                    root_fd,
                    snapshot,
                )

                original_exists = exists_at(
                    root_fd,
                    name,
                )

                temporary_exists = exists_at(
                    root_fd,
                    temporary,
                )

                if original_exists and temporary_exists:

                    raise RuntimeError(
                        "Origem e temporario coexistem."
                    )

                if original_exists:

                    current = deletion.read_local_snapshot(
                        name
                    )

                    if (
                        current["identity"]
                            != snapshot["identity"]
                        or current["source"]
                            != snapshot["source"]
                        or current["binary"]
                            != snapshot["binary"]
                    ):
                        raise RuntimeError(
                            "Categoria original divergente."
                        )

                    outcome = "cancelled"

                else:

                    outcome = "deleted"

                archive = (
                    outcome + "-" + operation_id
                )

                # Reconciliation is read-only except for fsync. Never repeat
                # a deletion or infer success from the archive name alone.
                if reconciled:
                    if archive != backup_name or temporary_exists:
                        raise RuntimeError("Estado arquivado divergente.")
                else:
                    deletion.require_absent(state_fd, archive)

                if deletion.confirm_inactive(name) != evidence:

                    raise RuntimeError(
                        "Estado alterado antes da recuperacao."
                    )

                if temporary_exists:

                    deletion.require_absent(
                        root_fd,
                        name,
                    )

                    finish_temporary(
                        root_fd,
                        temporary,
                        snapshot,
                    )

                if outcome == "deleted":

                    deletion.require_absent(
                        root_fd,
                        name,
                    )

                else:

                    current = deletion.read_local_snapshot(
                        name
                    )

                    if (
                        current["identity"]
                            != snapshot["identity"]
                        or current["source"]
                            != snapshot["source"]
                        or current["binary"]
                            != snapshot["binary"]
                    ):
                        raise RuntimeError(
                            "Categoria alterada na recuperacao."
                        )

                deletion.require_absent(
                    root_fd,
                    temporary,
                )

                if (
                    deletion.file_identity(
                        os.stat(
                            deletion.ROOT,
                            follow_symlinks=False,
                        )
                    )
                    != deletion.file_identity(
                        os.fstat(root_fd)
                    )
                ):
                    raise RuntimeError(
                        "Raiz das blacklists substituida."
                    )

                if deletion.confirm_inactive(name) != evidence:

                    raise RuntimeError(
                        "Estado final do daemon divergente."
                    )

                # A previous interruption may have left the root rename or
                # removal unsynchronized even if the path is absent now.
                os.fsync(root_fd)

                # Revalidar backup antes de liberar journal.

                again = read_pending(
                    state_fd,
                    operation_id,
                    backup_name=backup_name,
                )

                if again != (
                    metadata,
                    snapshot,
                    pending_identity,
                ):
                    raise RuntimeError(
                        "Journal alterado."
                    )

                if not reconciled:
                    deletion.rename_noreplace(
                        state_fd,
                        "pending",
                        state_fd,
                        archive,
                    )

                os.fsync(state_fd)

                deletion.require_absent(
                    state_fd,
                    "pending",
                )

                archived = os.stat(
                    archive,
                    dir_fd=state_fd,
                    follow_symlinks=False,
                )

                if (
                    deletion.file_identity(archived)
                    != pending_identity
                ):
                    raise RuntimeError(
                        "Backup arquivado divergente."
                    )

                return {
                    "ok": True,
                    "category": name,
                    "operation_id": operation_id,
                    "outcome": outcome,
                    "backup_name": archive,
                    "reload_executed": False,
                }

            finally:

                os.close(root_fd)

        finally:

            os.close(state_fd)
