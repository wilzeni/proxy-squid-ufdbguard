"""
proxy manager
Cliente de comunicacao com o auxiliar administrativo.

Responsabilidades:
- Conectar ao socket Unix.
- Enviar requisicoes JSON.
- Receber respostas JSON.
- Tratar falhas de comunicacao.

Este modulo nao executa comandos privilegiados.
"""

import json
import re
import socket

from typing import Any


SOCKET_PATH = "/run/proxy-manager/admin.sock"

CONNECT_TIMEOUT = 5
REQUEST_TIMEOUT = 30

MAX_RESPONSE_SIZE = 64 * 1024


class SquidAdminError(Exception):
    """
    Erro de comunicacao com o auxiliar administrativo.
    """


def request_admin(
    action: str,
    *,
    content: str | None = None,
    expected_sha256: str | None = None,
    previous_sha256: str | None = None,
) -> dict[str, Any]:
    """
    Envia uma requisicao ao auxiliar via socket Unix.

    O auxiliar realiza suas proprias verificacoes
    de permissao, integridade e validacao.
    """

    allowed_actions = {
        "ping",
        "validate",
        "save",
        "apply",
        "rollback_status",
        "rollback",
    }

    if action not in allowed_actions:
        raise SquidAdminError(
            "Operacao administrativa desconhecida."
        )

    if action == "rollback_status" and any(v is not None for v in (content, expected_sha256, previous_sha256)):
        raise SquidAdminError("Campos de rollback invalidos.")
    if action == "rollback" and (content is not None or not all(
        isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
        for v in (expected_sha256, previous_sha256)
    )):
        raise SquidAdminError("Hashes de rollback invalidos.")
    if action != "rollback" and previous_sha256 is not None:
        raise SquidAdminError("Campo de rollback inesperado.")

    payload = {
        "action": action,
    }

    if content is not None:
        if not isinstance(content, str):
            raise SquidAdminError(
                "O conteudo deve ser texto."
            )

        payload["content"] = content

    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str):
            raise SquidAdminError(
                "O SHA-256 deve ser texto."
            )

        payload["expected_sha256"] = expected_sha256

    if previous_sha256 is not None:
        payload["previous_sha256"] = previous_sha256

    try:
        request_bytes = (
            json.dumps(
                payload,
                ensure_ascii=False,
            ).encode("utf-8")
            + b"\n"
        )

    except (TypeError, ValueError, UnicodeError) as error:
        raise SquidAdminError(
            "Nao foi possivel preparar a requisicao."
        ) from error

    # Mesmo limite de entrada definido no auxiliar.
    if len(request_bytes) > 512 * 1024:
        raise SquidAdminError(
            "A requisicao excede o limite permitido."
        )

    try:
        with socket.socket(
            socket.AF_UNIX,
            socket.SOCK_STREAM,
        ) as client:

            client.settimeout(CONNECT_TIMEOUT)
            client.connect(SOCKET_PATH)

            client.settimeout(REQUEST_TIMEOUT)

            client.sendall(request_bytes)

            with client.makefile("rb") as response:
                response_bytes = response.readline(
                    MAX_RESPONSE_SIZE + 1
                )

    except socket.timeout as error:
        raise SquidAdminError(
            "Tempo limite de comunicacao com o auxiliar."
        ) from error

    except (ConnectionError, OSError) as error:
        raise SquidAdminError(
            "Nao foi possivel comunicar com "
            "o auxiliar administrativo."
        ) from error

    if not response_bytes:
        raise SquidAdminError(
            "O auxiliar encerrou a conexao sem responder."
        )

    if len(response_bytes) > MAX_RESPONSE_SIZE:
        raise SquidAdminError(
            "A resposta do auxiliar excedeu o limite."
        )

    if not response_bytes.endswith(b"\n"):
        raise SquidAdminError(
            "Resposta incompleta do auxiliar."
        )

    try:
        result = json.loads(
            response_bytes.decode("utf-8")
        )

    except (ValueError, UnicodeError) as error:
        raise SquidAdminError(
            "O auxiliar retornou uma resposta invalida."
        ) from error

    if not isinstance(result, dict):
        raise SquidAdminError(
            "Formato de resposta inesperado."
        )

    if not isinstance(result.get("ok"), bool):
        raise SquidAdminError(
            "A resposta nao possui um estado valido."
        )

    return result


def ping_admin() -> dict[str, Any]:
    """
    Testa a comunicacao com o auxiliar.
    """

    return request_admin("ping")


def validate_squid_config(
    content: str,
) -> dict[str, Any]:
    """
    Solicita validacao de uma configuracao proposta.
    """

    return request_admin(
        "validate",
        content=content,
    )


def save_squid_config(
    content: str,
    expected_sha256: str,
) -> dict[str, Any]:
    """
    Solicita a gravacao de uma configuracao.

    Nao aplica a configuracao ao Squid.
    """

    return request_admin(
        "save",
        content=content,
        expected_sha256=expected_sha256,
    )


def apply_squid_config(
    expected_sha256: str,
) -> dict[str, Any]:
    """
    Solicita a aplicacao da configuracao existente.

    Nao altera o arquivo squid.conf.
    """

    return request_admin(
        "apply",
        expected_sha256=expected_sha256,
    )
