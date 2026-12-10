"""
proxy manager
Cliente administrativo do ufdbGuard.

Responsabilidades:
- Comunicar com proxy-ufdb-admin.socket.
- Enviar requisicoes JSON.
- Receber respostas JSON.
- Tratar erros de comunicacao.

Este modulo nao executa comandos privilegiados.
"""

import json
import re
import socket

from typing import Any


SOCKET_PATH = (
    "/run/proxy-manager/ufdb-admin.sock"
)

_UNSET = object()

CONNECT_TIMEOUT = 5
REQUEST_TIMEOUT = 75
BLACKLIST_REQUEST_TIMEOUT = 120

MAX_REQUEST_SIZE = 512 * 1024
MAX_RESPONSE_SIZE = 64 * 1024


class UfdbAdminError(Exception):
    """
    Erro de comunicacao com o auxiliar administrativo.
    """


def request_ufdb_admin(
    action: str,
    *,
    content: str | None = None,
    expected_sha256: str | None = None,
    previous_sha256: str | None = None,
    name: str | None = None,
    expected_compiled_sha256: Any = _UNSET,
    confirm: Any = _UNSET,
    confirm_configured: Any = _UNSET,
) -> dict[str, Any]:
    """
    Envia requisicoes ao auxiliar ufdbGuard.

    O auxiliar realiza a validacao, a gravacao
    e o reload com controles de integridade.
    """

    allowed_actions = {
        "ping",
        "validate",
        "save",
        "apply",
        "rollback_status",
        "rollback",
        "blacklist_update",
        "blacklist_create",
        "blacklist_local_update",
        "blacklist_delete",
    }

    if action not in allowed_actions:
        raise UfdbAdminError(
            "Operacao administrativa desconhecida."
        )

    required_fields = {
        "ping": set(),
        "validate": {"content"},
        "save": {"content", "expected_sha256"},
        "apply": {"expected_sha256"},
        "rollback_status": set(),
        "rollback": {"expected_sha256", "previous_sha256"},
        "blacklist_update": {"name", "content", "expected_sha256"},
        "blacklist_create": {"name", "content"},
        "blacklist_local_update": {"name", "content", "expected_sha256"},
        "blacklist_delete": {
            "name",
            "expected_sha256",
            "expected_compiled_sha256",
            "confirm",
        },
    }

    supplied_fields = set()

    if name is not None:
        if (
            not isinstance(name, str)
            or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,64}", name
            )
        ):
            raise UfdbAdminError(
                "Nome de categoria invalido."
            )

        supplied_fields.add("name")

    if content is not None:
        if not isinstance(content, str):
            raise UfdbAdminError(
                "O conteudo deve ser texto."
            )

        supplied_fields.add("content")

    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str):
            raise UfdbAdminError(
                "O SHA-256 deve ser texto."
            )

        supplied_fields.add("expected_sha256")

    if previous_sha256 is not None:
        if not isinstance(previous_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", previous_sha256):
            raise UfdbAdminError("SHA-256 de rollback invalido.")
        supplied_fields.add("previous_sha256")
    if action == "rollback" and (not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256)):
        raise UfdbAdminError("SHA-256 atual invalido.")

    if expected_compiled_sha256 is not _UNSET:

        if (
            expected_compiled_sha256 is not None
            and (
                not isinstance(expected_compiled_sha256, str)
                or not re.fullmatch(
                    r"[a-f0-9]{64}",
                    expected_compiled_sha256,
                )
            )
        ):
            raise UfdbAdminError(
                "SHA-256 compilado invalido."
            )

        supplied_fields.add("expected_compiled_sha256")

    if confirm is not _UNSET:

        if confirm is not True:
            raise UfdbAdminError(
                "Confirmacao explicita obrigatoria."
            )

        supplied_fields.add("confirm")

    if action == "blacklist_delete":

        if (
            not isinstance(expected_sha256, str)
            or not re.fullmatch(
                r"[a-f0-9]{64}",
                expected_sha256,
            )
        ):
            raise UfdbAdminError("SHA-256 invalido.")

    expected_fields = required_fields[action].copy()

    if confirm_configured is not _UNSET:

        if (
            action != "blacklist_delete"
            or type(confirm_configured) is not bool
        ):
            raise UfdbAdminError(
                "Confirmacao de risco invalida."
            )

        supplied_fields.add("confirm_configured")
        expected_fields.add("confirm_configured")

    if supplied_fields != expected_fields:
        raise UfdbAdminError(
            "Campos administrativos invalidos."
        )

    payload = {
        "action": action,
    }

    if name is not None:
        payload["name"] = name

    if content is not None:
        payload["content"] = content

    if expected_sha256 is not None:
        payload["expected_sha256"] = expected_sha256

    if previous_sha256 is not None:
        payload["previous_sha256"] = previous_sha256

    if expected_compiled_sha256 is not _UNSET:
        payload["expected_compiled_sha256"] = (
            expected_compiled_sha256
        )

    if confirm is not _UNSET:
        payload["confirm"] = confirm

    if confirm_configured is not _UNSET:
        payload["confirm_configured"] = confirm_configured

    try:
        request_bytes = (
            json.dumps(
                payload,
                ensure_ascii=False,
            ).encode("utf-8")
            + b"\n"
        )

    except (ValueError, TypeError, UnicodeError) as error:
        raise UfdbAdminError(
            "Falha ao preparar a requisicao."
        ) from error

    if len(request_bytes) > MAX_REQUEST_SIZE:
        raise UfdbAdminError(
            "Requisicao excede o limite permitido."
        )

    try:
        with socket.socket(
            socket.AF_UNIX,
            socket.SOCK_STREAM,
        ) as client:

            client.settimeout(CONNECT_TIMEOUT)
            client.connect(SOCKET_PATH)

            client.settimeout(
                BLACKLIST_REQUEST_TIMEOUT
                if action in {
                    "blacklist_update",
                    "blacklist_create",
                    "blacklist_local_update",
                    "blacklist_delete",
                }
                else REQUEST_TIMEOUT
            )
            client.sendall(request_bytes)

            with client.makefile("rb") as reader:
                response_bytes = reader.readline(
                    MAX_RESPONSE_SIZE + 1
                )

    except socket.timeout as error:
        raise UfdbAdminError(
            "Tempo limite na comunicacao administrativa."
        ) from error

    except (ConnectionError, OSError) as error:
        raise UfdbAdminError(
            "Falha na comunicacao com o auxiliar ufdbGuard."
        ) from error

    if not response_bytes:
        raise UfdbAdminError(
            "O auxiliar encerrou a conexao sem responder."
        )

    if len(response_bytes) > MAX_RESPONSE_SIZE:
        raise UfdbAdminError(
            "Resposta administrativa muito grande."
        )

    if not response_bytes.endswith(b"\n"):
        raise UfdbAdminError(
            "Resposta administrativa incompleta."
        )

    try:
        result = json.loads(
            response_bytes.decode("utf-8")
        )

    except (ValueError, UnicodeError) as error:
        raise UfdbAdminError(
            "O auxiliar retornou JSON invalido."
        ) from error

    if (
        not isinstance(result, dict)
        or not isinstance(result.get("ok"), bool)
    ):
        raise UfdbAdminError(
            "Formato de resposta inesperado."
        )

    return result


def ping_ufdb_admin() -> dict[str, Any]:
    """
    Verifica a comunicacao com o auxiliar.
    """
    return request_ufdb_admin("ping")


def validate_ufdb_config(
    content: str,
) -> dict[str, Any]:
    """
    Valida a configuracao proposta.
    """
    return request_ufdb_admin(
        "validate",
        content=content,
    )


def save_ufdb_config(
    content: str,
    expected_sha256: str,
) -> dict[str, Any]:
    """
    Grava uma configuracao validada.

    Nao executa reload.
    """
    return request_ufdb_admin(
        "save",
        content=content,
        expected_sha256=expected_sha256,
    )


def apply_ufdb_config(
    expected_sha256: str,
) -> dict[str, Any]:
    """
    Solicita reload da configuracao existente.

    Nao altera o arquivo.
    """
    return request_ufdb_admin(
        "apply",
        expected_sha256=expected_sha256,
    )



def update_ufdb_blacklist(
    name: str,
    content: str,
    expected_sha256: str,
) -> dict[str, Any]:
    """Solicita publicacao e reload de uma blacklist."""

    return request_ufdb_admin(
        "blacklist_update",
        name=name,
        content=content,
        expected_sha256=expected_sha256,
    )



def create_ufdb_blacklist(
    name: str,
    content: str,
) -> dict[str, Any]:
    """Solicita criacao de uma blacklist local, sem reload."""

    return request_ufdb_admin(
        "blacklist_create",
        name=name,
        content=content,
    )


def update_local_ufdb_blacklist(
    name: str,
    content: str,
    expected_sha256: str,
) -> dict[str, Any]:
    """Solicita atualizacao de uma blacklist local, sem reload."""

    return request_ufdb_admin(
        "blacklist_local_update",
        name=name,
        content=content,
        expected_sha256=expected_sha256,
    )



def delete_local_ufdb_blacklist(
    name: str,
    expected_sha256: str,
    expected_compiled_sha256: str | None,
    *,
    confirm: bool,
    confirm_configured: bool = False,
) -> dict[str, Any]:
    """Solicita exclusao recuperavel de blacklist local."""

    return request_ufdb_admin(
        "blacklist_delete",
        name=name,
        expected_sha256=expected_sha256,
        expected_compiled_sha256=expected_compiled_sha256,
        confirm=confirm,
        confirm_configured=confirm_configured,
    )
