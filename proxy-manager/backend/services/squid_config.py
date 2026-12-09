"""
proxy manager
Serviço de leitura da configuração do Squid.

Retorna o conteúdo e o hash SHA-256 do squid.conf.

Nenhuma operação de escrita é permitida.
"""

import hashlib

from pathlib import Path


SQUID_CONF = Path("/etc/squid/squid.conf")

MAX_CONFIG_SIZE = 256 * 1024


def read_squid_config():
    """
    Lê o arquivo principal de configuração do Squid.

    O hash SHA-256 é calculado sobre os mesmos bytes
    utilizados para obter o conteúdo retornado.

    Isso permite identificar a versão exata do arquivo.
    """

    if not SQUID_CONF.is_file():
        raise FileNotFoundError(
            "Arquivo squid.conf não encontrado."
        )

    # Abre o arquivo uma única vez.
    with SQUID_CONF.open("rb") as file:

        # Lê no máximo o tamanho permitido + 1 byte.
        raw_content = file.read(MAX_CONFIG_SIZE + 1)

    if len(raw_content) > MAX_CONFIG_SIZE:
        raise ValueError(
            "O squid.conf excede o tamanho permitido."
        )

    # Identificador da versão carregada.
    sha256 = hashlib.sha256(
        raw_content
    ).hexdigest()

    # Converte os bytes para texto.
    content = raw_content.decode("utf-8")

    line_count = len(content.splitlines())

    return {
        "path": str(SQUID_CONF),
        "content": content,
        "lines": line_count,
        "size_bytes": len(raw_content),
        "readonly": True,
        "sha256": sha256,
    }
