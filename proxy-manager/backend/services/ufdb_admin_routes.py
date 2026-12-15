"""
proxy manager
Rotas administrativas do ufdbGuard.

Endpoints:
    POST /api/ufdbguard/config/save
    POST /api/ufdbguard/config/apply

Protecoes:
- Sessao autenticada.
- Origem HTTPS autorizada.
- Host esperado.
- Requisicoes JSON.
- Limite de tamanho.
- Validacao SHA-256.
- Bloqueio temporario das operacoes HTTP.

O processamento privilegiado ocorre exclusivamente
no auxiliar proxy-ufdb-admin.
"""

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool

from backend.services.squid_admin_routes import (
    InvalidAdminPayload,
    authorize_admin_request,
    read_admin_payload,
    validate_sha256,
    error_response,
    admin_result_response,
)

from backend.services.ufdb_admin import (
    UfdbAdminError,
    save_ufdb_config,
    apply_ufdb_config,
)


router = APIRouter()


# ============================================================
# PROTECAO TEMPORARIA
# ============================================================

# Sera habilitada somente apos a revisao de seguranca
# das diretivas que executam scripts no ufdbGuard.
UFDB_HTTP_OPERATIONS_ENABLED = True


MAX_CONFIG_SIZE = 256 * 1024


# ============================================================
# SAVE
# ============================================================

@router.post("/api/ufdbguard/config/save")
async def api_save_ufdb_config(request: Request):
    """
    Valida e grava o ufdbGuard.conf.

    Nao executa reload.
    """

    authorization_error = authorize_admin_request(
        request
    )

    if authorization_error is not None:
        return authorization_error

    if not UFDB_HTTP_OPERATIONS_ENABLED:
        return error_response(
            "Gravacao HTTP do ufdbGuard ainda nao habilitada.",
            503,
        )

    try:
        payload = await read_admin_payload(request)

    except InvalidAdminPayload as error:
        return error_response(
            str(error),
            error.status_code,
        )

    if set(payload) != {
        "content",
        "expected_sha256",
    }:
        return error_response(
            "Campos da requisicao invalidos.",
            400,
        )

    content = payload["content"]
    expected_sha256 = payload["expected_sha256"]

    if not isinstance(content, str):
        return error_response(
            "O conteudo deve ser texto.",
            400,
        )

    try:
        content_size = len(
            content.encode("utf-8")
        )

    except UnicodeError:
        return error_response(
            "Conteudo UTF-8 invalido.",
            400,
        )

    if (
        content_size == 0
        or content_size > MAX_CONFIG_SIZE
        or "\x00" in content
    ):
        return error_response(
            "Conteudo vazio, invalido ou muito grande.",
            413,
        )

    if not validate_sha256(expected_sha256):
        return error_response(
            "SHA-256 original invalido.",
            400,
        )

    try:
        result = await run_in_threadpool(
            save_ufdb_config,
            content,
            expected_sha256,
        )

    except UfdbAdminError:
        return error_response(
            "Falha na comunicacao com o auxiliar "
            "administrativo do ufdbGuard. "
            "Verifique o arquivo antes de tentar novamente.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return admin_result_response(result)


# ============================================================
# APPLY
# ============================================================

@router.post("/api/ufdbguard/config/apply")
async def api_apply_ufdb_config(request: Request):
    """
    Solicita o reload do ufdbGuard.

    Nao modifica o ufdbGuard.conf.
    """

    authorization_error = authorize_admin_request(
        request
    )

    if authorization_error is not None:
        return authorization_error

    if not UFDB_HTTP_OPERATIONS_ENABLED:
        return error_response(
            "Reload HTTP do ufdbGuard ainda nao habilitado.",
            503,
        )

    try:
        payload = await read_admin_payload(request)

    except InvalidAdminPayload as error:
        return error_response(
            str(error),
            error.status_code,
        )

    if set(payload) != {"expected_sha256"}:
        return error_response(
            "Campos da requisicao invalidos.",
            400,
        )

    expected_sha256 = payload["expected_sha256"]

    if not validate_sha256(expected_sha256):
        return error_response(
            "SHA-256 invalido.",
            400,
        )

    try:
        result = await run_in_threadpool(
            apply_ufdb_config,
            expected_sha256,
        )

    except UfdbAdminError:
        return error_response(
            "Falha na comunicacao com o auxiliar "
            "administrativo do ufdbGuard. "
            "Verifique o estado do servico "
            "antes de tentar novamente.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return admin_result_response(result)
