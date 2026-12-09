"""proxy manager - criacao segura de blacklists locais."""

import os
import re
import stat
import struct
import subprocess
import sys

from proxy_ufdb_blacklist_update import (
    UID,
    GID,
    LIMIT,
    MAX_BINARY,
    _encode_checked,
    _compile_temp,
)


NAME_PATTERN = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]{0,63}"
)

RESERVED_NAMES = frozenset({
    "checked",
    "unresolved",
    "error",
    "license-status",
    "cache",
})

DIRECTORY_FLAGS = (
    os.O_RDONLY |
    os.O_DIRECTORY |
    os.O_NOFOLLOW |
    os.O_CLOEXEC
)


def validate_name(name):

    if (
        not isinstance(name, str)
        or not NAME_PATTERN.fullmatch(name)
        or name.lower() in RESERVED_NAMES
    ):
        raise ValueError("Nome de categoria invalido.")

    return name


def prepare_blacklist(name, content):
    """Valida e compila sem publicar arquivos."""

    validate_name(name)

    if not isinstance(content, str):
        raise ValueError("Conteudo deve ser texto.")

    # Uma blacklist nova pode ser criada vazia.
    if content == "":
        return b"", b"", ""

    # Reutilizar o mesmo validador da edicao.
    source = _encode_checked(content)

    # Reutilizar o compilador homologado.
    binary, warnings = _compile_temp(name, source)

    return source, binary, warnings


# Executado exclusivamente como usuario ufdb.
WORKER = r'''
import ctypes
import errno
import os
import secrets
import struct
import subprocess
import sys

root_fd = int(sys.argv[1])
name = sys.argv[2]

payload = sys.stdin.buffer.read()

source_size = struct.unpack("!Q", payload[:8])[0]
source = payload[8:8 + source_size]
binary = payload[8 + source_size:]

assert len(source) == source_size

libc = ctypes.CDLL(None, use_errno=True)

renameat2 = libc.renameat2

renameat2.argtypes = [
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint,
]

renameat2.restype = ctypes.c_int

RENAME_NOREPLACE = 1

stage_name = ".proxy-create-" + secrets.token_hex(16)

os.mkdir(stage_name, 0o700, dir_fd=root_fd)

stage_fd = None
published = False


def write_file(filename, content):

    fd = os.open(
        filename,
        os.O_WRONLY |
        os.O_CREAT |
        os.O_EXCL |
        os.O_NOFOLLOW |
        os.O_CLOEXEC,
        0o600,
        dir_fd=stage_fd,
    )

    with os.fdopen(fd, "wb") as handle:
        os.fchmod(handle.fileno(), 0o644)

        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


try:
    stage_fd = os.open(
        stage_name,
        os.O_RDONLY |
        os.O_DIRECTORY |
        os.O_NOFOLLOW |
        os.O_CLOEXEC,
        dir_fd=root_fd,
    )

    write_file("domains", source)

    if binary:
        write_file("domains.ufdb", binary)

    os.fchmod(stage_fd, 0o755)

    fd_path = f"/proc/self/fd/{stage_fd}"

    subprocess.run(
        [
            "/usr/bin/setfacl",
            "-m",
            "u:0:rwx",
            "--",
            fd_path,
        ],
        pass_fds=(stage_fd,),
        check=True,
        timeout=5,
    )

    acl = subprocess.check_output(
        [
            "/usr/bin/getfacl",
            "-c", "-p", "-n",
            "--",
            fd_path,
        ],
        pass_fds=(stage_fd,),
        text=True,
        timeout=5,
    )

    if set(acl.splitlines()) - {""} != {
        "user::rwx",
        "user:0:rwx",
        "group::r-x",
        "mask::rwx",
        "other::r-x",
    }:
        raise RuntimeError("ACL inesperada.")

    os.fsync(stage_fd)

    result = renameat2(
        root_fd,
        os.fsencode(stage_name),
        root_fd,
        os.fsencode(name),
        RENAME_NOREPLACE,
    )

    if result != 0:
        code = ctypes.get_errno()

        if code == errno.EEXIST:
            sys.exit(10)

        raise OSError(code, os.strerror(code))

    published = True

    os.fsync(root_fd)

finally:

    if not published:

        if stage_fd is not None:
            for filename in ("domains", "domains.ufdb"):
                try:
                    os.unlink(
                        filename,
                        dir_fd=stage_fd,
                    )
                except FileNotFoundError:
                    pass

        os.rmdir(stage_name, dir_fd=root_fd)

    if stage_fd is not None:
        os.close(stage_fd)
'''


def publish_new(root, name, source, binary):
    """
    Publica uma categoria sem substituir outra existente.

    O diretorio raiz e fornecido internamente.
    Nunca deve ser recebido do cliente HTTP.
    """

    validate_name(name)

    if (
        not isinstance(source, bytes)
        or not isinstance(binary, bytes)
        or len(source) > LIMIT
        or len(binary) > MAX_BINARY
        or bool(source) != bool(binary)
    ):
        raise ValueError("Arquivos de publicacao invalidos.")

    root_fd = os.open(root, DIRECTORY_FLAGS)

    try:
        info = os.fstat(root_fd)

        if (
            (info.st_uid, info.st_gid) != (UID, GID)
            or stat.S_IMODE(info.st_mode) != 0o755
        ):
            raise ValueError(
                "Diretorio principal inseguro."
            )

        payload = (
            struct.pack("!Q", len(source))
            + source
            + binary
        )

        result = subprocess.run(
            [
                "/usr/bin/python3",
                "-B",
                "-c",
                WORKER,
                str(root_fd),
                name,
            ],
            input=payload,
            pass_fds=(root_fd,),
            user=UID,
            group=GID,
            extra_groups=[],
            umask=0o022,
            capture_output=True,
            timeout=20,
            check=False,
        )

        if result.returncode == 10:
            raise FileExistsError(
                "Ja existe uma blacklist com esse nome."
            )

        if result.returncode != 0:
            raise RuntimeError(
                "Publicacao nao confirmada. "
                "Verifique o diretorio antes de repetir."
            )

    finally:
        os.close(root_fd)


# ============================================================
# ORQUESTRADOR ADMINISTRATIVO
# ============================================================

import hashlib

from proxy_ufdb_save import (
    exclusive_lock,
    read_snapshot,
    same_version,
)

from proxy_ufdb_blacklist_update import (
    ROOT,
    JOURNAL_DIR,
)

from proxy_ufdb_blacklist_journal import (
    pending_transaction,
)


def reject_creation(message, **fields):

    return {
        "ok": False,
        "created": False,
        "applied": False,
        "error": message,
        **fields,
    }


def check_available_name(name, config):

    # Rejeitar nomes que ja aparecem na configuracao,
    # mesmo quando o diretorio correspondente nao existe.
    pattern = (
        rb"(?<![A-Za-z0-9_-])"
        + re.escape(name.encode("ascii"))
        + rb"(?![A-Za-z0-9_-])"
    )

    if re.search(pattern, config, re.IGNORECASE):
        raise FileExistsError(
            "Nome ja referenciado no ufdbGuard.conf."
        )

    root_fd = os.open(ROOT, DIRECTORY_FLAGS)

    try:
        info = os.fstat(root_fd)

        if (
            (info.st_uid, info.st_gid) != (UID, GID)
            or stat.S_IMODE(info.st_mode) != 0o755
        ):
            raise ValueError(
                "Diretorio principal inseguro."
            )

        if any(
            entry.casefold() == name.casefold()
            for entry in os.listdir(root_fd)
        ):
            raise FileExistsError(
                "Ja existe um arquivo ou diretorio "
                "com esse nome."
            )

    finally:
        os.close(root_fd)


def verify_new_blacklist(name, source, binary):

    root_fd = os.open(ROOT, DIRECTORY_FLAGS)

    try:
        directory_fd = os.open(
            name,
            DIRECTORY_FLAGS,
            dir_fd=root_fd,
        )

        try:
            info = os.fstat(directory_fd)

            if (
                (info.st_uid, info.st_gid) != (UID, GID)
                or stat.S_IMODE(info.st_mode) != 0o775
            ):
                raise ValueError(
                    "Permissoes inesperadas no diretorio."
                )

            expected = {"domains": source}

            if binary:
                expected["domains.ufdb"] = binary

            if set(os.listdir(directory_fd)) != set(expected):
                raise ValueError(
                    "Estrutura publicada inesperada."
                )

            for filename, content in expected.items():

                fd = os.open(
                    filename,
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
                        or before.st_nlink != 1
                        or (before.st_uid, before.st_gid)
                            != (UID, GID)
                        or stat.S_IMODE(before.st_mode)
                            != 0o644
                        or before.st_size != len(content)
                    ):
                        raise ValueError(
                            "Arquivo publicado inseguro."
                        )

                    actual = handle.read(len(content) + 1)
                    after = os.fstat(handle.fileno())

                    if (
                        actual != content
                        or not same_version(before, after)
                    ):
                        raise ValueError(
                            "Conteudo publicado divergente."
                        )

        finally:
            os.close(directory_fd)

    finally:
        os.close(root_fd)


def create_local_blacklist(name, content):
    """
    Cria exclusivamente uma blacklist local.

    Nao grava ufdbGuard.conf.
    Nao associa ACLs.
    Nao executa reload.
    """

    try:
        validate_name(name)

        if not isinstance(content, str):
            raise ValueError("Conteudo deve ser texto.")

    except ValueError as exc:
        return reject_creation(str(exc))

    with exclusive_lock():

        try:
            pending = pending_transaction(JOURNAL_DIR)

        except Exception:
            return reject_creation(
                "Nao foi possivel verificar o journal.",
                recovery_required=True,
                retry_allowed=False,
            )

        if pending:
            return reject_creation(
                "Existe uma transacao anterior pendente.",
                recovery_required=True,
                retry_allowed=False,
            )

        # Nenhuma publicacao ocorreu nesta fase.
        try:
            config, config_info = read_snapshot()

            check_available_name(name, config)

            # Importacao local para evitar dependencia circular.
            from proxy_ufdb_blacklist_local import confirm_inactive

            evidence = confirm_inactive(name)

            if evidence[0] != hashlib.sha256(config).hexdigest():
                return reject_creation(
                    "Configuracao alterada durante verificacao.",
                    conflict=True,
                    retry_allowed=False,
                )

            source, binary, warnings = prepare_blacklist(
                name,
                content,
            )

            current_config, current_info = read_snapshot()

            if (
                current_config != config
                or not same_version(
                    config_info,
                    current_info,
                )
            ):
                return reject_creation(
                    "Configuracao alterada durante a preparacao.",
                    conflict=True,
                    retry_allowed=False,
                )

            check_available_name(
                name,
                current_config,
            )

            if confirm_inactive(name) != evidence:
                return reject_creation(
                    "Estado do daemon mudou durante preparo.",
                    conflict=True,
                    retry_allowed=False,
                )

        except FileExistsError as exc:
            return reject_creation(
                str(exc),
                conflict=True,
                retry_allowed=False,
            )

        except (
            OSError,
            ValueError,
            UnicodeError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as exc:
            return reject_creation(
                "Preparacao rejeitada: " + str(exc)[:500]
            )

        # A publicacao e atomica e nao substitui diretorios.
        try:
            publish_new(
                ROOT,
                name,
                source,
                binary,
            )

        except FileExistsError as exc:
            return reject_creation(
                str(exc),
                conflict=True,
                retry_allowed=False,
            )

        except Exception:
            return {
                "ok": False,
                "created": None,
                "applied": False,
                "status_uncertain": True,
                "retry_allowed": False,
                "error": (
                    "Publicacao nao confirmada. "
                    "Verifique o diretorio antes de repetir."
                ),
            }

        # Confirmar os arquivos efetivamente publicados.
        try:
            verify_new_blacklist(
                name,
                source,
                binary,
            )

            if confirm_inactive(name) != evidence:
                raise RuntimeError(
                    "Estado do daemon mudou apos publicacao."
                )

            final_config, final_info = read_snapshot()

            if (
                final_config != config
                or not same_version(
                    config_info,
                    final_info,
                )
            ):
                raise RuntimeError(
                    "Configuracao mudou durante a publicacao."
                )

        except Exception:
            return {
                "ok": False,
                "created": None,
                "applied": False,
                "status_uncertain": True,
                "retry_allowed": False,
                "error": (
                    "Verificacao posterior nao confirmada. "
                    "Nenhum arquivo removido automaticamente."
                ),
            }

        domains_count = sum(
            1
            for line in source.splitlines()
            if line.strip()
            and not line.lstrip().startswith(b"#")
        )

        return {
            "ok": True,
            "created": True,
            "configured": False,
            "compiled": bool(binary),
            "applied": False,
            "reload_executed": False,
            "category": name,
            "domains_count": domains_count,
            "sha256": hashlib.sha256(source).hexdigest(),
            "compiled_sha256": (
                hashlib.sha256(binary).hexdigest()
                if binary else None
            ),
            "compile_output": warnings,
            "message": "Blacklist local criada com sucesso.",
        }
