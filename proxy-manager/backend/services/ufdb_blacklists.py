"""
proxy manager
Leitura das blacklists do ufdbGuard.

- Descobre categorias no ufdbGuard.conf.
- Lista arquivos domains e domains.ufdb.
- Conta dominios cadastrados.
- Identifica tabelas possivelmente desatualizadas.
- Permite consultar o conteudo de categorias conhecidas.
"""

import hashlib
import pwd
import os
import re
import stat

from pathlib import Path

from backend.services.ufdb_config import read_ufdb_config


BLACKLIST_ROOT = Path(
    "/var/ufdbguard/blacklists"
)

MAX_DOMAINS_SIZE = 2 * 1024 * 1024
MAX_COMPILED_SIZE = 2097152

CATEGORY_PATTERN = re.compile(
    r"^[ \t]*category[ \t]+"
    r"([A-Za-z_][A-Za-z0-9_-]*)"
    r"[ \t]*\{([^{}]*)\}",
    re.MULTILINE,
)

DOMAINLIST_PATTERN = re.compile(
    r'^[ \t]*domainlist[ \t]+"([^"\r\n]+)"'
    r"[ \t]*(?:#.*)?$",
    re.MULTILINE,
)


def configured_categories():
    """
    Extrai somente as categorias declaradas
    no ufdbGuard.conf.
    """

    content = read_ufdb_config()["content"]

    categories = {}

    for match in CATEGORY_PATTERN.finditer(content):
        name = match.group(1)
        body = match.group(2)

        references = DOMAINLIST_PATTERN.findall(body)

        if len(references) != 1:
            raise ValueError(
                f"Categoria {name} sem domainlist unica."
            )

        expected = f"{name}/domains"

        if references[0] != expected:
            raise ValueError(
                f"Caminho inesperado na categoria {name}."
            )

        if name in categories:
            raise ValueError(
                f"Categoria duplicada: {name}."
            )

        categories[name] = expected

    if not categories:
        raise ValueError(
            "Nenhuma categoria configurada."
        )

    return categories


def read_regular_file(
    path,
    *,
    dir_fd=None,
    limit=MAX_DOMAINS_SIZE,
):
    """
    Le arquivo regular sem seguir link simbolico.
    Verifica se o arquivo mudou durante a leitura.
    """

    flags = (
        os.O_RDONLY | os.O_NOFOLLOW |
        os.O_CLOEXEC | os.O_NONBLOCK
    )

    fd = os.open(path, flags, dir_fd=dir_fd)

    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise ValueError(
                "O caminho nao e arquivo regular."
            )

        if before.st_size > limit:
            raise ValueError(
                "Arquivo domains excede o tamanho permitido."
            )

        content = file.read(limit + 1)
        after = os.fstat(file.fileno())

    if (
        len(content) > limit
        or len(content) != after.st_size
        or before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
    ):
        raise ValueError(
            "O arquivo mudou durante a leitura."
        )

    return content, after


def category_paths(name):
    """
    Confere o diretorio da categoria.
    Nao aceita diretorios simbolicos.
    """

    directory = BLACKLIST_ROOT / name

    info = directory.lstat()

    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(
            "Diretorio da blacklist invalido."
        )

    return (
        directory,
        directory / "domains",
        directory / "domains.ufdb",
    )


def count_domains(content):
    """
    Conta entradas nao vazias e nao comentadas.
    """

    return sum(
        1
        for line in content.splitlines()
        if line.strip()
        and not line.lstrip().startswith(b"#")
    )



# ============================================================
# DESCOBERTA SEGURA DAS CATEGORIAS LOCAIS
# ============================================================

LOCAL_NAME_PATTERN = re.compile(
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
    os.O_RDONLY | os.O_DIRECTORY |
    os.O_NOFOLLOW | os.O_CLOEXEC
)


def local_owner():
    user = pwd.getpwnam("ufdb")
    return user.pw_uid, user.pw_gid


def valid_local_name(name):
    return (
        isinstance(name, str)
        and LOCAL_NAME_PATTERN.fullmatch(name) is not None
        and name.lower() not in RESERVED_NAMES
    )


def check_local_directory(info):
    if (
        not stat.S_ISDIR(info.st_mode)
        or (info.st_uid, info.st_gid) != local_owner()
        or stat.S_IMODE(info.st_mode) not in (0o755, 0o775)
    ):
        raise ValueError("Diretorio local inseguro.")


def check_local_file(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or (info.st_uid, info.st_gid)
            not in (local_owner(), (0, 0))
        or info.st_nlink != 1
        or info.st_mode & 0o022
    ):
        raise ValueError("Arquivo local inseguro.")


def snapshot_version(info):

    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_uid,
        info.st_gid,
        info.st_mode,
        info.st_nlink,
    )


def category_snapshot(
    name,
    *,
    local=False,
    include_compiled_hash=False,
):
    """Le a categoria usando descritores de diretorio."""

    if (
        not isinstance(name, str)
        or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_-]*", name
        )
    ):
        raise ValueError("Nome de categoria invalido.")

    if local and not valid_local_name(name):
        raise ValueError("Categoria local invalida.")

    root_fd = os.open(BLACKLIST_ROOT, DIRECTORY_FLAGS)

    try:
        if local:
            check_local_directory(os.fstat(root_fd))

        directory_fd = os.open(
            name,
            DIRECTORY_FLAGS,
            dir_fd=root_fd,
        )

        try:
            directory_info = os.fstat(directory_fd)

            if local:
                check_local_directory(
                    directory_info
                )

                entries = set(os.listdir(directory_fd))

                if (
                    "domains" not in entries
                    or not entries <= {
                        "domains", "domains.ufdb"
                    }
                ):
                    raise ValueError(
                        "Estrutura local nao reconhecida."
                    )

                check_local_file(os.stat(
                    "domains",
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                ))

            content, source_info = read_regular_file(
                "domains",
                dir_fd=directory_fd,
            )

            if local:
                check_local_file(source_info)

            binary_info = None

            try:
                binary_info = os.stat(
                    "domains.ufdb",
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )

            except FileNotFoundError:
                pass

            if binary_info is not None:
                if not stat.S_ISREG(binary_info.st_mode):
                    raise ValueError(
                        "Tabela compilada invalida."
                    )

                if local:
                    check_local_file(binary_info)

            if include_compiled_hash:

                compiled_sha256 = None


                if binary_info is not None:

                    binary, actual_info = read_regular_file(
                        "domains.ufdb",
                        dir_fd=directory_fd,
                        limit=MAX_COMPILED_SIZE,
                    )

                    if local:
                        check_local_file(actual_info)

                    if (
                        snapshot_version(actual_info)
                        != snapshot_version(binary_info)
                    ):
                        raise ValueError(
                            "Tabela alterada durante leitura."
                        )

                    compiled_sha256 = (
                        hashlib.sha256(binary).hexdigest()
                    )

                current_source = os.stat(
                    "domains",
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )

                if (
                    snapshot_version(current_source)
                    != snapshot_version(source_info)
                ):
                    raise ValueError(
                        "Domains alterado durante leitura."
                    )

                try:
                    current_binary = os.stat(
                        "domains.ufdb",
                        dir_fd=directory_fd,
                        follow_symlinks=False,
                    )
                except FileNotFoundError:
                    current_binary = None

                if binary_info is None:

                    if current_binary is not None:
                        raise ValueError(
                            "Tabela criada durante leitura."
                        )

                elif (
                    current_binary is None
                    or snapshot_version(current_binary)
                    != snapshot_version(binary_info)
                ):
                    raise ValueError(
                        "Tabela alterada durante leitura."
                    )

                current_directory = os.stat(
                    name,
                    dir_fd=root_fd,
                    follow_symlinks=False,
                )

                if (
                    snapshot_version(current_directory)
                    != snapshot_version(directory_info)
                ):
                    raise ValueError(
                        "Categoria alterada durante leitura."
                    )

                root_info = os.fstat(root_fd)
                named_root = BLACKLIST_ROOT.lstat()

                if (
                    (root_info.st_dev, root_info.st_ino)
                    != (named_root.st_dev, named_root.st_ino)
                ):
                    raise ValueError(
                        "Raiz das blacklists alterada."
                    )

                expected = {"domains"}

                if binary_info is not None:
                    expected.add("domains.ufdb")

                if local and set(os.listdir(directory_fd)) != expected:
                    raise ValueError(
                        "Estrutura da categoria alterada."
                    )

                return (
                    content,
                    source_info,
                    binary_info,
                    compiled_sha256,
                )

            return content, source_info, binary_info

        finally:
            os.close(directory_fd)

    finally:
        os.close(root_fd)


def blacklist_metadata(name, *, configured=True):

    content, source_info, binary_info = category_snapshot(
        name,
        local=not configured,
    )

    # Nao expor arquivos locais que nao sejam texto UTF-8.
    if not configured:
        content.decode("utf-8")

    compiled_exists = binary_info is not None

    if (
        not compiled_exists
        or binary_info.st_size == 0
    ):
        compilation_status = "missing"

    elif source_info.st_mtime_ns > binary_info.st_mtime_ns:
        compilation_status = "outdated"

    else:
        compilation_status = "apparently_current"

    return {
        "name": name,
        "configured": configured,
        "domains_count": count_domains(content),
        "size_bytes": len(content),
        "compiled_exists": compiled_exists,
        "compiled_size_bytes": (
            binary_info.st_size
            if compiled_exists else 0
        ),
        "compilation_status": compilation_status,
        "sha256": hashlib.sha256(content).hexdigest(),
        "source_mtime_ns": source_info.st_mtime_ns,
    }


def local_blacklists(configured):
    """Descobre categorias locais sem alterar arquivos."""

    root_fd = os.open(BLACKLIST_ROOT, DIRECTORY_FLAGS)

    try:
        check_local_directory(os.fstat(root_fd))
        names = os.listdir(root_fd)
    finally:
        os.close(root_fd)

    items = {}

    for name in names:
        if name in configured or not valid_local_name(name):
            continue

        try:
            items[name] = blacklist_metadata(
                name,
                configured=False,
            )

        except (OSError, ValueError, UnicodeError):
            # Ignorar estruturas auxiliares ou inseguras.
            continue

    return items


def known_categories():
    """Categorias configuradas e categorias locais validas."""

    categories = configured_categories()

    return {
        **categories,
        **{
            name: f"{name}/domains"
            for name in local_blacklists(categories)
        },
    }


def list_ufdb_blacklists():

    categories = configured_categories()
    items = []

    for name in sorted(categories):
        try:
            items.append(
                blacklist_metadata(name, configured=True)
            )

        except FileNotFoundError:
            items.append({
                "name": name,
                "configured": True,
                "compilation_status": "error",
                "domains_count": None,
                "missing_files": True,
                "configuration_cleanup_required": True,
                "error": (
                    "Arquivos ausentes. "
                    "Regularize a configuracao do ufdbGuard."
                ),
            })

        except (OSError, ValueError, UnicodeError):
            items.append({
                "name": name,
                "configured": True,
                "compilation_status": "error",
                "domains_count": None,
                "error": "Nao foi possivel ler a categoria.",
            })

    items.extend(
        local_blacklists(categories).values()
    )

    items.sort(key=lambda item: item["name"].lower())

    return {
        "ok": True,
        "total": len(items),
        "configured_total": sum(
            item["configured"] for item in items
        ),
        "local_total": sum(
            not item["configured"] for item in items
        ),
        "blacklists": items,
    }


def read_ufdb_blacklist(name):

    categories = configured_categories()

    if not isinstance(name, str):
        raise ValueError("Blacklist invalida.")

    configured = name in categories

    if not configured and not valid_local_name(name):
        raise ValueError("Blacklist nao encontrada.")

    content, _, _, compiled_sha256 = category_snapshot(
        name,
        local=not configured,
        include_compiled_hash=True,
    )

    text = content.decode("utf-8")

    return {
        "ok": True,
        "name": name,
        "configured": configured,
        "path": str(BLACKLIST_ROOT / name / "domains"),
        "content": text,
        "sha256": hashlib.sha256(content).hexdigest(),
        "domains_count": count_domains(content),
        "size_bytes": len(content),
        "readonly": True,
        "compiled_sha256": compiled_sha256,
    }
