"""
proxy manager
Pre-validacao de atualizacoes de Blacklists.

Nao altera arquivos de producao.
Nao executa reload.
"""

import hashlib
import os
import pwd
import re
import stat
import subprocess
import tempfile

from pathlib import Path

from proxy_ufdb_save import (
    exclusive_lock,
    read_snapshot,
    same_version,
)


ROOT = Path("/var/ufdbguard/blacklists")
GEN = "/usr/local/bin/ufdbGenTable"

NAME = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$"
)

SHA = re.compile(r"^[a-f0-9]{64}$")

CATEGORY = re.compile(
    r"^[ \t]*category[ \t]+"
    r"([A-Za-z_][A-Za-z0-9_-]*)"
    r"[ \t]*\{([^{}]*)\}",
    re.MULTILINE,
)

DOMAINLIST = re.compile(
    r'^[ \t]*domainlist[ \t]+"([^"\r\n]+)"'
    r"[ \t]*(?:#.*)?$",
    re.MULTILINE,
)

LIMIT = 256 * 1024

UID = pwd.getpwnam("ufdb").pw_uid
GID = pwd.getpwnam("ufdb").pw_gid


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def permitted_category(config, name):
    matches = []

    for found in CATEGORY.finditer(config):
        if found.group(1) == name:
            matches.append(
                DOMAINLIST.findall(found.group(2))
            )

    return (
        len(matches) == 1
        and matches[0] == [f"{name}/domains"]
    )


def _check_blacklist_directory_acl(directory, expected, allow_root_acl):
    """Aceita somente as ACLs homologadas para Blacklists."""

    import subprocess

    fd = os.open(
        directory,
        os.O_RDONLY | os.O_DIRECTORY |
        os.O_NOFOLLOW | os.O_CLOEXEC,
    )

    try:
        info = os.fstat(fd)

        fields = (
            "st_dev", "st_ino", "st_uid",
            "st_gid", "st_mode",
        )

        if any(
            getattr(info, field) != getattr(expected, field)
            for field in fields
        ):
            raise ValueError(
                "Diretorio alterado durante validacao."
            )

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != UID
            or info.st_gid != GID
        ):
            raise ValueError(
                "Proprietario ou grupo inesperado."
            )

        result = subprocess.run(
            [
                "/usr/bin/getfacl",
                "-c", "-p", "-n",
                "--", f"/proc/self/fd/{fd}",
            ],
            pass_fds=(fd,),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        )

        if result.returncode != 0 or result.stderr.strip():
            raise ValueError(
                "Nao foi possivel validar ACL do diretorio."
            )

        entries = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

        standard = [
            "user::rwx",
            "group::r-x",
            "other::r-x",
        ]

        restricted = [
            "user::rwx",
            "user:0:rwx",
            "group::r-x",
            "mask::rwx",
            "other::r-x",
        ]

        mode = stat.S_IMODE(info.st_mode)

        if mode == 0o755 and entries == standard:
            return

        if (
            allow_root_acl
            and mode == 0o775
            and entries == restricted
        ):
            return

        raise ValueError(
            "Diretorio possui permissoes ou ACL nao autorizadas."
        )

    finally:
        os.close(fd)


def read_domains(name):
    if (
        not isinstance(name, str)
        or not NAME.fullmatch(name)
    ):
        raise ValueError("Nome de categoria invalido.")

    root = ROOT.lstat()
    folder = (ROOT / name).lstat()

    for directory, entry in ((ROOT, root), (ROOT / name, folder)):
        if (
            not stat.S_ISDIR(entry.st_mode)
            or entry.st_uid != UID
        ):
            raise ValueError(
                "Diretorio de blacklist inesperado."
            )

        _check_blacklist_directory_acl(
            directory,
            entry,
            allow_root_acl=(directory != ROOT),
        )

    path = ROOT / name / "domains"

    fd = os.open(
        path,
        os.O_RDONLY
        | os.O_NONBLOCK
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
    )

    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid not in (0, UID)
            or stat.S_IMODE(before.st_mode) != 0o644
            or before.st_size > LIMIT
        ):
            raise ValueError(
                "Arquivo domains com propriedades inesperadas."
            )

        data = handle.read(LIMIT + 1)
        after = os.fstat(handle.fileno())

    if (
        len(data) > LIMIT
        or len(data) != after.st_size
        or not same_version(before, after)
    ):
        raise ValueError(
            "Arquivo domains alterado durante a leitura."
        )

    return data, after


def _prepare_compile_paths(directory, encoded):
    """Keep compiler input immutable to ufdb; allow writes only to output."""
    root = Path(directory)
    os.chown(root, 0, GID)
    os.chmod(root, 0o750)

    source = root / "domains"
    output = root / "output"
    output.mkdir(mode=0o700)
    os.chown(output, 0, GID)
    os.chmod(output, 0o730)

    fd = os.open(
        source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    with os.fdopen(fd, "wb") as handle:
        os.fchown(handle.fileno(), 0, GID)
        os.fchmod(handle.fileno(), 0o640)
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())

    return source, output / "domains.ufdb"


def _read_compiled(path):
    """Read the compiler output through one checked, nonblocking descriptor."""
    limit = LIMIT * 8
    fd = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
    )
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or (before.st_uid, before.st_gid) != (UID, GID)
            or stat.S_IMODE(before.st_mode) != 0o644
            or not 0 < before.st_size <= limit
        ):
            raise ValueError("Tabela compilada invalida.")
        generated = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
        current = os.stat(path, follow_symlinks=False)
        if (
            not 0 < len(generated) <= limit
            or len(generated) != after.st_size
            or not same_version(before, after)
            or not same_version(after, current)
        ):
            raise ValueError("Tabela compilada alterada durante a leitura.")
    return generated


def preflight(name, content, expected_sha256):
    if (
        not isinstance(name, str)
        or not NAME.fullmatch(name)
    ):
        return {
            "ok": False,
            "error": "Categoria invalida.",
        }

    if (
        not isinstance(expected_sha256, str)
        or not SHA.fullmatch(expected_sha256)
    ):
        return {
            "ok": False,
            "error": "SHA-256 invalido.",
        }

    if not isinstance(content, str):
        return {
            "ok": False,
            "error": "Conteudo deve ser texto.",
        }

    try:
        encoded = content.encode("utf-8")
    except UnicodeError:
        return {
            "ok": False,
            "error": "Conteudo UTF-8 invalido.",
        }

    if (
        not encoded
        or len(encoded) > LIMIT
        or b"\x00" in encoded
        or b"\r" in encoded
    ):
        return {
            "ok": False,
            "error": "Conteudo vazio ou invalido.",
        }

    entries = [
        line
        for line in encoded.splitlines()
        if line.strip()
        and not line.lstrip().startswith(b"#")
    ]

    if not entries:
        return {
            "ok": False,
            "error": "A lista precisa conter dominios.",
        }

    with exclusive_lock():
        config_before, config_version = read_snapshot()
        config_text = config_before.decode("utf-8")

        if not permitted_category(config_text, name):
            return {
                "ok": False,
                "error": (
                    "Categoria nao autorizada "
                    "no ufdbGuard.conf."
                ),
            }

        original, source_version = read_domains(name)

        if sha256(original) != expected_sha256:
            return {
                "ok": False,
                "conflict": True,
                "error": (
                    "Arquivo domains alterado no servidor."
                ),
            }

        with tempfile.TemporaryDirectory(
            prefix="proxy-ufdb-preflight-"
        ) as temp:

            source, compiled = _prepare_compile_paths(temp, encoded)

            try:
                result = subprocess.run(
                    [
                        GEN,
                        "-n",
                        "-W",
                        "-t",
                        name,
                        "-d",
                        str(source),
                        "-o",
                        str(compiled),
                    ],
                    user=UID,
                    group=GID,
                    extra_groups=[],
                    umask=0o022,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )

            except subprocess.TimeoutExpired:
                return {
                    "ok": False,
                    "error": (
                        "Compilacao excedeu 30 segundos."
                    ),
                }

            if result.returncode != 0:
                return {
                    "ok": False,
                    "error": (
                        "ufdbGenTable rejeitou a compilacao."
                    ),
                    "output": (
                        result.stderr + result.stdout
                    )[-1000:],
                }

            try:
                generated = _read_compiled(compiled)
            except ValueError as error:
                return {"ok": False, "error": str(error)}

            except OSError:
                return {
                    "ok": False,
                    "error": (
                        "Tabela compilada nao encontrada."
                    ),
                }

        config_after, after_version = read_snapshot()
        current, current_version = read_domains(name)

        if (
            not same_version(
                config_version,
                after_version,
            )
            or config_before != config_after
            or not same_version(
                source_version,
                current_version,
            )
            or current != original
        ):
            return {
                "ok": False,
                "conflict": True,
                "error": (
                    "Arquivos mudaram durante o teste."
                ),
            }

        return {
            "ok": True,
            "validated": True,
            "dry_run": True,
            "category": name,
            "source_sha256": expected_sha256,
            "compiled_size_bytes": len(generated),
            "compiled_sha256": sha256(generated),
            "saved": False,
            "applied": False,
        }


if __name__ == "__main__":
    import json

    sample, _ = read_domains("Example_Blocklist")

    result = preflight(
        "Example_Blocklist",
        sample.decode("utf-8"),
        sha256(sample),
    )

    print(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
        )
    )
