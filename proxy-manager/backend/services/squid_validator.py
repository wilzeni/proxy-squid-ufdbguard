
"""
proxy manager
Validador de configuracoes do Squid.
"""

import os
import subprocess
import tempfile

from pathlib import Path


SQUID_BINARY = "/usr/sbin/squid"

MAX_CONFIG_SIZE = 256 * 1024
PARSE_TIMEOUT = 10
MAX_OUTPUT_LENGTH = 12000


def validate_squid_config(content: str) -> dict:
    """
    Valida uma configuracao proposta do Squid.

    O texto recebido e gravado em um arquivo temporario.
    O arquivo /etc/squid/squid.conf nao e modificado.

    Retorna:
        valid: True quando o parse retorna codigo 0
        exit_code: codigo de saida do Squid
        messages: mensagens relevantes da validacao
    """

    if not isinstance(content, str):
        raise ValueError(
            "O conteudo da configuracao deve ser texto."
        )

    if not content.strip():
        raise ValueError(
            "A configuracao nao pode estar vazia."
        )

    content_bytes = content.encode("utf-8")

    if len(content_bytes) > MAX_CONFIG_SIZE:
        raise ValueError(
            "A configuracao excede o limite de 256 KiB."
        )

    # O TemporaryDirectory remove os arquivos ao sair
    # do bloco, inclusive quando ocorre uma excecao.
    with tempfile.TemporaryDirectory(
        prefix="proxy-squid-"
    ) as temp_dir:

        config_path = Path(temp_dir) / "squid.conf"

        # Criacao exclusiva, somente para o usuario atual.
        fd = os.open(
            config_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(fd, "wb") as config_file:
            config_file.write(content_bytes)

        try:
            result = subprocess.run(
                [
                    SQUID_BINARY,
                    "-k",
                    "parse",
                    "-f",
                    str(config_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=PARSE_TIMEOUT,
                check=False,
            )

        except subprocess.TimeoutExpired:
            return {
                "valid": False,
                "exit_code": None,
                "messages": [
                    "A validacao excedeu o tempo limite."
                ],
            }

        # As mensagens do Squid podem reproduzir linhas
        # inteiras da configuracao. Por isso, nao devolvemos
        # o log bruto ao navegador.
        diagnostics = []

        for line in (
            result.stdout + "\n" + result.stderr
        ).splitlines():

            lowered = line.lower()

            if any(
                word in lowered
                for word in (
                    "fatal:",
                    "error:",
                    "warning:",
                    "bungled",
                )
            ):
                # Evita retornar configuracoes potencialmente
                # sensiveis nas mensagens de diagnostico.
                diagnostics.append(
                    "O Squid encontrou um erro ou aviso. "
                    "Consulte o diagnostico local."
                )
                break

        if result.returncode == 0:
            messages = (
                diagnostics
                or ["Configuracao sintaticamente valida."]
            )
        else:
            messages = (
                diagnostics
                or ["A validacao da configuracao falhou."]
            )

        return {
            "valid": result.returncode == 0,
            "exit_code": result.returncode,
            "messages": messages,
        }
