"""
proxy manager
Leitura segura da configuracao do ufdbGuard.

Responsabilidades:
- Ler ufdbGuard.conf.
- Verificar integridade da leitura.
- Calcular SHA-256.
- Retornar metadados para o frontend.

Este modulo nao modifica arquivos
nem executa comandos administrativos.
"""

import hashlib
import os
import stat

from pathlib import Path


# ============================================================
# CONFIGURACOES
# ============================================================

UFDB_CONFIG_PATH = Path(
    "/usr/local/ufdbguard/etc/ufdbGuard.conf"
)

MAX_CONFIG_SIZE = 256 * 1024


# ============================================================
# LEITURA DO ARQUIVO
# ============================================================

def read_ufdb_config():
    """
    Retorna o conteudo e os metadados do ufdbGuard.conf.

    O arquivo e aberto uma unica vez para evitar
    inconsistencias entre o conteudo e o SHA-256.
    """

    flags = os.O_RDONLY

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC

    fd = os.open(
        UFDB_CONFIG_PATH,
        flags,
    )

    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise ValueError(
                "A configuracao nao e um arquivo regular."
            )

        if before.st_size > MAX_CONFIG_SIZE:
            raise ValueError(
                "A configuracao excede o tamanho permitido."
            )

        content_bytes = file.read(
            MAX_CONFIG_SIZE + 1
        )

        after = os.fstat(file.fileno())

    if len(content_bytes) > MAX_CONFIG_SIZE:
        raise ValueError(
            "A configuracao excede o tamanho permitido."
        )

    if (
        before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or len(content_bytes) != after.st_size
    ):
        raise ValueError(
            "O arquivo foi modificado durante a leitura."
        )

    if b"\x00" in content_bytes:
        raise ValueError(
            "A configuracao contem bytes invalidos."
        )

    try:
        content = content_bytes.decode("utf-8")

    except UnicodeDecodeError as error:
        raise ValueError(
            "A configuracao nao possui codificacao UTF-8 valida."
        ) from error

    sha256 = hashlib.sha256(
        content_bytes
    ).hexdigest()

    line_count = content.count("\n")

    if content and not content.endswith("\n"):
        line_count += 1

    return {
        "path": str(UFDB_CONFIG_PATH),
        "content": content,
        "lines": line_count,
        "size_bytes": len(content_bytes),
        "readonly": True,
        "sha256": sha256,
    }
