"""Publicacao controlada de domains + domains.ufdb.

Modulo interno. O chamador deve validar categoria, politica e SHA-256
antes de invocar publish_pair(). Nao faz compilacao nem reload.
"""
import hashlib
import os
import secrets
import stat
from pathlib import Path

STAGING_PREFIX = ".proxy-bl-"

MAX_SOURCE = 256 * 1024
MAX_BINARY = 8 * MAX_SOURCE
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def digest(data):
    return hashlib.sha256(data).hexdigest()


def version(info):
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read_regular(directory_fd, name, limit):
    fd = os.open(name, OPEN_FLAGS, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError(f"Arquivo invalido: {name}")
        data = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    if len(data) > limit or len(data) != after.st_size or version(before) != version(after):
        raise ValueError(f"Arquivo alterado durante leitura: {name}")
    return data, after


def stage(directory_fd, content):
    name = STAGING_PREFIX + secrets.token_hex(16)
    fd = os.open(name,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o644)
    except BaseException:
        os.unlink(name, dir_fd=directory_fd)
        raise
    return name


def set_owner_mode(directory_fd, name, uid, gid, mode):
    """Ajusta arquivo criado pelo auxiliar sem seguir symlinks.

    chmod ANTES de chown: nao depende de CAP_FOWNER.
    Usa descritor para evitar nova resolucao do caminho.
    """
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NONBLOCK |
        os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )
    try:
        info = os.fstat(fd)

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
        ):
            raise ValueError(
                "Arquivo de publicacao inseguro ou "
                "nao pertencente ao auxiliar."
            )

        if not isinstance(mode, int) or not 0 <= mode <= 0o777:
            raise ValueError("Modo de arquivo invalido.")

        os.fchmod(fd, mode)
        os.fchown(fd, uid, gid)
        os.fsync(fd)
    finally:
        os.close(fd)


def _cleanup_staged(directory_fd, staged):
    """Attempt each known temporary name, preserving the first cleanup error."""
    error = None
    for name in staged:
        try:
            os.unlink(name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if error is None:
                error = exc
    if error is not None:
        raise error


def publish_pair(directory, source_content, binary_content,
                 expected_source_sha256, uid, gid):
    """Troca sequencial com rollback. A dupla NAO e atomicamente indivisivel.

    Exige bloqueio exclusivo externo durante toda a transacao.
    Nao deve ser chamado diretamente com caminho fornecido pelo navegador.
    """
    if (not isinstance(source_content, bytes) or
        not isinstance(binary_content, bytes) or
        not 0 < len(source_content) <= MAX_SOURCE or
        not 0 < len(binary_content) <= MAX_BINARY):
        raise ValueError("Conteudo de publicacao invalido.")
    if not isinstance(expected_source_sha256, str) or len(expected_source_sha256) != 64:
        raise ValueError("SHA-256 original invalido.")

    directory_fd = os.open(
        str(directory),
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
    )
    staged = []
    recovery_needed = False
    replaced_source = False
    replaced_binary = False
    try:
        old_source, old_source_stat = read_regular(directory_fd, "domains", MAX_SOURCE)
        old_binary, old_binary_stat = read_regular(directory_fd, "domains.ufdb", MAX_BINARY)
        if digest(old_source) != expected_source_sha256:
            raise ValueError("Conflito: domains mudou no servidor.")

        if any(name.startswith(STAGING_PREFIX) for name in os.listdir(directory_fd)):
            raise ValueError("Residuos de publicacao exigem recuperacao.")

        # Preparar quatro arquivos sem alterar os dois caminhos efetivos.
        next_source = stage(directory_fd, source_content)
        staged.append(next_source)
        next_binary = stage(directory_fd, binary_content)
        staged.append(next_binary)
        restore_source = stage(directory_fd, old_source)
        staged.append(restore_source)
        restore_binary = stage(directory_fd, old_binary)
        staged.append(restore_binary)

        current_source, current_source_stat = read_regular(directory_fd, "domains", MAX_SOURCE)
        current_binary, current_binary_stat = read_regular(directory_fd, "domains.ufdb", MAX_BINARY)
        if (current_source != old_source or current_binary != old_binary or
            version(current_source_stat) != version(old_source_stat) or
            version(current_binary_stat) != version(old_binary_stat)):
            raise ValueError("Arquivos de producao mudaram durante o preparo.")

        try:
            os.replace(next_source, "domains",
                       src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            replaced_source = True
            os.replace(next_binary, "domains.ufdb",
                       src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            replaced_binary = True
            set_owner_mode(directory_fd, "domains", uid, gid, 0o644)
            set_owner_mode(directory_fd, "domains.ufdb", uid, gid, 0o644)
            os.fsync(directory_fd)
        except BaseException as publication_error:
            try:
                if replaced_source:
                    os.replace(restore_source, "domains",
                               src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                    set_owner_mode(directory_fd, "domains",
                                   old_source_stat.st_uid, old_source_stat.st_gid,
                                   stat.S_IMODE(old_source_stat.st_mode))
                if replaced_binary:
                    os.replace(restore_binary, "domains.ufdb",
                               src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                    set_owner_mode(directory_fd, "domains.ufdb",
                                   old_binary_stat.st_uid, old_binary_stat.st_gid,
                                   stat.S_IMODE(old_binary_stat.st_mode))
                os.fsync(directory_fd)
            except BaseException as rollback_error:
                recovery_needed = True
                raise RuntimeError(
                    "CRITICO: falha na publicacao E na restauracao. "
                    "Nao recarregue ufdbGuard; recupere arquivos manualmente."
                ) from rollback_error
            raise RuntimeError("Publicacao nao concluida; arquivos anteriores restaurados.") from publication_error

        return {
            "ok": True,
            "saved": True,
            "needs_reload": True,
            "sha256": digest(source_content),
            "compiled_sha256": digest(binary_content),
        }
    finally:
        try:
            if not recovery_needed:
                _cleanup_staged(directory_fd, staged)
        finally:
            os.close(directory_fd)


# ============================================================
# PUBLICACAO DE BLACKLISTS LOCAIS
# ============================================================

import re

# Evitar bloqueio durante abertura de arquivos especiais.
OPEN_FLAGS |= os.O_NONBLOCK

LOCAL_DIRECTORY_FLAGS = (
    os.O_RDONLY |
    os.O_DIRECTORY |
    os.O_NOFOLLOW |
    os.O_CLOEXEC
)


def read_local_pair(directory_fd, uid, gid):
    """Le os arquivos locais, permitindo tabela ausente."""

    source, source_info = read_regular(
        directory_fd,
        "domains",
        MAX_SOURCE,
    )

    try:
        binary, binary_info = read_regular(
            directory_fd,
            "domains.ufdb",
            MAX_BINARY,
        )

    except FileNotFoundError:
        binary, binary_info = None, None

    for info in (source_info, binary_info):

        if info is None:
            continue

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (info.st_uid, info.st_gid) != (uid, gid)
            or stat.S_IMODE(info.st_mode) != 0o644
        ):
            raise ValueError(
                "Arquivo local com propriedades inseguras."
            )

    if binary is not None and not binary:
        raise ValueError("Tabela compilada vazia.")

    return source, source_info, binary, binary_info


def publish_local_pair(
    root,
    name,
    source_content,
    binary_content,
    expected_source_sha256,
    expected_binary_sha256,
    uid,
    gid,
):
    """
    Publica arquivos de uma blacklist local.

    Pre-condicoes obrigatorias do chamador:
    - Lock administrativo exclusivo.
    - Categoria autorizada para edicao local.
    - Journal persistente preparado.

    binary_content=None significa ausencia de tabela.

    Em caso de falha, o chamador deve recuperar o journal.
    Esta funcao nao executa reload.
    """

    if (
        not isinstance(name, str)
        or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_-]{0,63}",
            name,
        )
        or name.lower() in {
            "checked",
            "unresolved",
            "error",
            "license-status",
            "cache",
        }
    ):
        raise ValueError("Categoria invalida.")

    if (
        not isinstance(source_content, bytes)
        or len(source_content) > MAX_SOURCE
    ):
        raise ValueError("Conteudo de origem invalido.")

    if binary_content is not None:
        if (
            not isinstance(binary_content, bytes)
            or not 0 < len(binary_content) <= MAX_BINARY
        ):
            raise ValueError("Tabela invalida.")

    if bool(source_content) != (binary_content is not None):
        raise ValueError(
            "Inconsistencia entre origem e tabela."
        )

    for value in (
        expected_source_sha256,
        expected_binary_sha256,
    ):
        if value is None:
            continue

        if (
            not isinstance(value, str)
            or not re.fullmatch(r"[a-f0-9]{64}", value)
        ):
            raise ValueError("SHA-256 invalido.")

    if expected_source_sha256 is None:
        raise ValueError("SHA-256 de origem obrigatorio.")

    root_fd = os.open(root, LOCAL_DIRECTORY_FLAGS)

    try:
        root_info = os.fstat(root_fd)

        if (
            (root_info.st_uid, root_info.st_gid)
                != (uid, gid)
            or stat.S_IMODE(root_info.st_mode) != 0o755
        ):
            raise ValueError(
                "Diretorio principal inseguro."
            )

        directory_fd = os.open(
            name,
            LOCAL_DIRECTORY_FLAGS,
            dir_fd=root_fd,
        )

        staged = []

        try:
            directory_info = os.fstat(directory_fd)

            if (
                (directory_info.st_uid, directory_info.st_gid)
                    != (uid, gid)
                or stat.S_IMODE(directory_info.st_mode)
                    != 0o775
            ):
                raise ValueError(
                    "Diretorio da categoria inseguro."
                )

            def check_directory_identity():

                current = os.stat(
                    name,
                    dir_fd=root_fd,
                    follow_symlinks=False,
                )

                if (
                    not stat.S_ISDIR(current.st_mode)
                    or current.st_dev != directory_info.st_dev
                    or current.st_ino != directory_info.st_ino
                    or current.st_uid != uid
                    or current.st_gid != gid
                    or stat.S_IMODE(current.st_mode) != 0o775
                ):
                    raise ValueError(
                        "Diretorio mudou durante publicacao."
                    )

            old_source, old_source_info, \
                old_binary, old_binary_info = read_local_pair(
                    directory_fd,
                    uid,
                    gid,
                )

            old_binary_hash = (
                digest(old_binary)
                if old_binary is not None else None
            )

            if (
                digest(old_source) != expected_source_sha256
                or old_binary_hash != expected_binary_sha256
            ):
                raise ValueError(
                    "Conflito: arquivos locais alterados."
                )

            expected_files = {"domains"}

            if old_binary is not None:
                expected_files.add("domains.ufdb")

            if set(os.listdir(directory_fd)) != expected_files:
                raise ValueError(
                    "Estrutura local inesperada."
                )

            def prepare_file(content):

                temporary = stage(
                    directory_fd,
                    content,
                )

                staged.append(temporary)

                set_owner_mode(
                    directory_fd,
                    temporary,
                    uid,
                    gid,
                    0o644,
                )

                fd = os.open(
                    temporary,
                    OPEN_FLAGS,
                    dir_fd=directory_fd,
                )

                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

                return temporary

            next_source = prepare_file(source_content)

            next_binary = None

            if binary_content is not None:
                next_binary = prepare_file(binary_content)

            # Verificar novamente antes de modificar
            # os caminhos efetivos.
            check_directory_identity()

            current_source, current_source_info, \
                current_binary, current_binary_info = (
                    read_local_pair(directory_fd, uid, gid)
                )

            if (
                current_source != old_source
                or current_binary != old_binary
                or version(current_source_info)
                    != version(old_source_info)
            ):
                raise ValueError(
                    "Arquivos mudaram durante o preparo."
                )

            if old_binary_info is not None:

                if (
                    current_binary_info is None
                    or version(current_binary_info)
                        != version(old_binary_info)
                ):
                    raise ValueError(
                        "Tabela mudou durante o preparo."
                    )

            if set(os.listdir(directory_fd)) != (
                expected_files | set(staged)
            ):
                raise ValueError(
                    "Estrutura mudou durante o preparo."
                )

            # A partir daqui, o journal deve permitir
            # recuperar qualquer publicacao parcial.
            os.replace(
                next_source,
                "domains",
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )

            if next_binary is not None:

                os.replace(
                    next_binary,
                    "domains.ufdb",
                    src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd,
                )

            elif old_binary is not None:

                os.unlink(
                    "domains.ufdb",
                    dir_fd=directory_fd,
                )

            os.fsync(directory_fd)

            check_directory_identity()

            actual_source, _, actual_binary, _ = (
                read_local_pair(directory_fd, uid, gid)
            )

            if (
                actual_source != source_content
                or actual_binary != binary_content
            ):
                raise RuntimeError(
                    "Publicacao local nao confirmada."
                )

            return {
                "ok": True,
                "saved": True,
                "sha256": digest(source_content),
                "compiled_sha256": (
                    digest(binary_content)
                    if binary_content is not None else None
                ),
                "compiled": binary_content is not None,
            }

        finally:

            try:
                _cleanup_staged(directory_fd, staged)
            finally:
                os.close(directory_fd)

    finally:
        os.close(root_fd)
