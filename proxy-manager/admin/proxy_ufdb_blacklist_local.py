"""proxy manager - atualizacao de blacklists locais."""

import os
import re
import stat
import hashlib

from proxy_ufdb_blacklist_create import (
    validate_name,
    prepare_blacklist,
)

from proxy_ufdb_blacklist_update import (
    ROOT,
    JOURNAL_DIR,
    UID,
    GID,
    SHA,
)

from proxy_ufdb_save import (
    exclusive_lock,
    read_snapshot,
    same_version,
)

from proxy_ufdb_blacklist_loaded import (
    confirm_loaded_categories,
)

from proxy_ufdb_blacklist_preflight import (
    _check_blacklist_directory_acl,
)

from proxy_ufdb_blacklist_publish import (
    read_local_pair,
    publish_local_pair,
    LOCAL_DIRECTORY_FLAGS,
)

from proxy_ufdb_blacklist_journal import (
    pending_transaction,
    begin_transaction,
    clear_transaction,
)


def digest(content):
    return hashlib.sha256(content).hexdigest()


def reject(message, **fields):

    return {
        "ok": False,
        "saved": False,
        "applied": False,
        "reload_executed": False,
        **fields,
        "error": message,
    }


def confirm_inactive(name):

    config, info = read_snapshot()

    pattern = (
        rb"(?<![A-Za-z0-9_-])"
        + re.escape(name.encode("ascii"))
        + rb"(?![A-Za-z0-9_-])"
    )

    if re.search(pattern, config, re.IGNORECASE):
        raise ValueError(
            "Categoria referenciada na configuracao."
        )

    evidence = confirm_loaded_categories()

    if evidence.get("confirmed") is not True:
        raise ValueError(
            "Estado do daemon nao confirmado."
        )

    if evidence["config_sha256"] != digest(config):
        raise ValueError(
            "Configuracao mudou durante verificacao."
        )

    if any(
        category.casefold() == name.casefold()
        for category in evidence["categories"]
    ):
        raise ValueError(
            "Categoria ainda carregada no ufdbGuard."
        )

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


def read_local_snapshot(name):

    validate_name(name)

    root_fd = os.open(
        ROOT,
        LOCAL_DIRECTORY_FLAGS,
    )

    try:
        root_info = os.fstat(root_fd)

        if (
            (root_info.st_uid, root_info.st_gid)
                != (UID, GID)
            or stat.S_IMODE(root_info.st_mode)
                != 0o755
        ):
            raise ValueError(
                "Diretorio principal inseguro."
            )

        _check_blacklist_directory_acl(
            ROOT,
            root_info,
            allow_root_acl=False,
        )

        directory_fd = os.open(
            name,
            LOCAL_DIRECTORY_FLAGS,
            dir_fd=root_fd,
        )

        try:
            directory_info = os.fstat(directory_fd)

            if (
                (directory_info.st_uid,
                 directory_info.st_gid) != (UID, GID)
                or stat.S_IMODE(directory_info.st_mode)
                    != 0o775
            ):
                raise ValueError(
                    "Diretorio local inseguro."
                )

            _check_blacklist_directory_acl(
                ROOT / name,
                directory_info,
                allow_root_acl=True,
            )

            source, source_info, binary, binary_info = (
                read_local_pair(
                    directory_fd,
                    UID,
                    GID,
                )
            )

            expected_files = {"domains"}

            if binary is not None:
                expected_files.add("domains.ufdb")

            if set(os.listdir(directory_fd)) != expected_files:
                raise ValueError(
                    "Estrutura local inesperada."
                )

            current = os.stat(
                name,
                dir_fd=root_fd,
                follow_symlinks=False,
            )

            if (
                current.st_dev != directory_info.st_dev
                or current.st_ino != directory_info.st_ino
            ):
                raise ValueError(
                    "Diretorio alterado durante leitura."
                )

            return {
                "source": source,
                "source_info": source_info,
                "binary": binary,
                "binary_info": binary_info,
                "identity": (
                    root_info.st_dev,
                    root_info.st_ino,
                    directory_info.st_dev,
                    directory_info.st_ino,
                ),
            }

        finally:
            os.close(directory_fd)

    finally:
        os.close(root_fd)


def same_local_snapshot(before, after):

    if (
        before["identity"] != after["identity"]
        or before["source"] != after["source"]
        or before["binary"] != after["binary"]
        or not same_version(
            before["source_info"],
            after["source_info"],
        )
    ):
        return False

    if before["binary_info"] is None:
        return after["binary_info"] is None

    return (
        after["binary_info"] is not None
        and same_version(
            before["binary_info"],
            after["binary_info"],
        )
    )


def update_local_blacklist(
    name,
    content,
    expected_sha256,
):

    try:
        validate_name(name)

        if not isinstance(content, str):
            raise ValueError(
                "Conteudo deve ser texto."
            )

        if (
            not isinstance(expected_sha256, str)
            or not SHA.fullmatch(expected_sha256)
        ):
            raise ValueError("SHA-256 invalido.")

    except ValueError as exc:
        return reject(str(exc))

    with exclusive_lock():

        try:
            pending = pending_transaction(
                JOURNAL_DIR
            )

        except Exception:
            return reject(
                "Nao foi possivel verificar o journal.",
                recovery_required=True,
                retry_allowed=False,
            )

        if pending:
            return reject(
                "Existe transacao anterior pendente.",
                recovery_required=True,
                retry_allowed=False,
            )

        # Nenhuma publicacao ocorreu nesta fase.
        try:
            evidence = confirm_inactive(name)

            before = read_local_snapshot(name)

            if digest(before["source"]) != expected_sha256:
                return reject(
                    "Arquivo domains alterado no servidor.",
                    conflict=True,
                )

            if (
                content.encode("utf-8") == before["source"]
                and bool(before["source"])
                    == (before["binary"] is not None)
            ):
                return {
                    "ok": True,
                    "saved": False,
                    "unchanged": True,
                    "configured": False,
                    "applied": False,
                    "reload_executed": False,
                    "sha256": expected_sha256,
                }

            source, binary, warnings = (
                prepare_blacklist(name, content)
            )

            binary = binary or None

            if confirm_inactive(name) != evidence:
                return reject(
                    "Estado do daemon mudou durante preparo.",
                    conflict=True,
                )

            current = read_local_snapshot(name)

            if not same_local_snapshot(before, current):
                return reject(
                    "Arquivos alterados durante preparo.",
                    conflict=True,
                )

        except Exception as exc:
            return reject(
                "Preparacao rejeitada: " + str(exc)[:500]
            )

        # Criar journal persistente antes da publicacao.
        try:
            begin_transaction(
                JOURNAL_DIR,
                ROOT / name,
                expected_sha256,
                allow_missing_binary=True,
            )

        except Exception:
            return reject(
                "Nao foi possivel preparar o journal.",
                recovery_required=True,
                retry_allowed=False,
            )

        try:
            # Revalidar antes de iniciar qualquer escrita.
            if confirm_inactive(name) != evidence:
                raise RuntimeError(
                    "Estado do daemon alterado."
                )

            current = read_local_snapshot(name)

            if not same_local_snapshot(before, current):
                raise RuntimeError(
                    "Arquivos alterados apos journal."
                )

            result = publish_local_pair(
                ROOT,
                name,
                source,
                binary,
                expected_sha256,
                digest(before["binary"])
                    if before["binary"] is not None
                    else None,
                UID,
                GID,
            )

            if result.get("ok") is not True:
                raise RuntimeError(
                    "Publicacao nao confirmada."
                )

            after = read_local_snapshot(name)

            if (
                after["identity"] != before["identity"]
                or after["source"] != source
                or after["binary"] != binary
            ):
                raise RuntimeError(
                    "Arquivos publicados divergentes."
                )

            if confirm_inactive(name) != evidence:
                raise RuntimeError(
                    "Estado alterado apos publicacao."
                )

        except Exception as exc:

            # Preservar journal em caso de incerteza.
            # Nao restaurar automaticamente se a categoria
            # puder ter sido carregada externamente.
            return reject(
                "Publicacao nao confirmada. "
                "Journal preservado: " + str(exc)[:400],
                saved=None,
                status_uncertain=True,
                recovery_required=True,
                retry_allowed=False,
            )

        try:
            clear_transaction(JOURNAL_DIR)

        except Exception:
            return reject(
                "Arquivos publicados, mas journal "
                "nao foi limpo.",
                saved=True,
                recovery_required=True,
                retry_allowed=False,
                sha256=digest(source),
            )

        return {
            "ok": True,
            "saved": True,
            "configured": False,
            "applied": False,
            "compiled": binary is not None,
            "reload_executed": False,
            "reload_required": False,
            "category": name,
            "sha256": digest(source),
            "compiled_sha256": (
                digest(binary)
                if binary is not None else None
            ),
            "domains_count": sum(
                1 for line in source.splitlines()
                if line.strip()
                and not line.lstrip().startswith(b"#")
            ),
            "compile_output": warnings,
            "message": "Blacklist local atualizada.",
        }
