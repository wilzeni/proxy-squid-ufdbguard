"""
proxy manager
Rotas administrativas do Squid.

Endpoints:
    POST /api/squid/config/save
    POST /api/squid/config/apply

Protecoes:
- Sessao autenticada.
- Origem HTTPS autorizada.
- Host esperado.
- Requisicoes JSON.
- Limite de tamanho.
- Validacao do SHA-256.
"""

import json
import re

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from backend.services.admin_contract import lock_busy_contract

from backend.services.sessions import (
    SESSION_COOKIE_NAME,
    verify_session,
)

from backend.services.squid_admin import (
    SquidAdminError,
    save_squid_config,
    apply_squid_config,
)


# ============================================================
# CONFIGURACOES
# ============================================================

router = APIRouter()

from backend.services.deployment import (
    public_hostname, public_origin,
)

ADMIN_ORIGIN = public_origin()
ADMIN_HOST = public_hostname()

# Bloqueio temporario de operacoes privilegiadas.
# Sera habilitado apos os testes de seguranca.
ADMIN_OPERATIONS_ENABLED = True


MAX_CONFIG_SIZE = 256 * 1024
MAX_REQUEST_SIZE = 512 * 1024

SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


# ============================================================
# RESPOSTAS
# ============================================================

def json_response(data, status_code=200):
    """
    Devolve JSON sem armazenamento em cache.
    """

    response = JSONResponse(
        content=data,
        status_code=status_code,
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    return response


def error_response(message, status_code, **fields):
    """
    Padroniza as respostas de erro.
    """

    return json_response(
        {
            "ok": False,
            "detail": message,
            **fields,
        },
        status_code=status_code,
    )


# ============================================================
# AUTORIZACAO
# ============================================================

def authorize_admin_request(request):
    """
    Confirma a sessao e a origem da requisicao.

    As operacoes administrativas somente devem
    ser utilizadas pelo painel HTTPS.
    """

    token = request.cookies.get(
        SESSION_COOKIE_NAME
    )

    if not verify_session(token):
        return error_response(
            "Sessao nao autenticada.",
            401,
        )

    origin = request.headers.get("origin", "")

    if origin != ADMIN_ORIGIN:
        return error_response(
            "Origem nao autorizada.",
            403,
        )

    host = request.headers.get(
        "host", ""
    ).lower()

    if host != ADMIN_HOST:
        return error_response(
            "Host nao autorizado.",
            403,
        )

    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/json":
        return error_response(
            "A requisicao deve utilizar JSON.",
            415,
        )

    return None


# ============================================================
# LEITURA DAS REQUISICOES
# ============================================================

class InvalidAdminPayload(Exception):
    """
    Requisicao administrativa invalida.
    """

    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


async def read_admin_payload(request):
    """
    Le o JSON com limite de tamanho.

    Evita aceitar requisicoes excessivamente
    grandes antes de processar seus dados.
    """

    data = bytearray()

    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_REQUEST_SIZE:
            raise InvalidAdminPayload(
                "Requisicao muito grande.",
                413,
            )

        data.extend(chunk)

    if not data:
        raise InvalidAdminPayload(
            "Requisicao vazia."
        )

    try:
        payload = json.loads(
            data.decode("utf-8")
        )

    except (ValueError, UnicodeError):
        raise InvalidAdminPayload(
            "JSON invalido."
        )

    if not isinstance(payload, dict):
        raise InvalidAdminPayload(
            "A requisicao deve conter um objeto JSON."
        )

    return payload


def validate_sha256(value):
    """
    Confirma o formato do SHA-256 recebido.
    """

    return (
        isinstance(value, str)
        and SHA256_PATTERN.fullmatch(value) is not None
    )


# ============================================================
# INTERPRETACAO DE RESULTADOS
# ============================================================

def admin_result_response(result):
    """
    Converte o resultado do auxiliar em uma
    resposta HTTP apropriada.
    """

    busy = lock_busy_contract(result)
    if busy is not None:
        return json_response(*busy)

    if result.get("recovery_required") is True:
        return json_response({**result, "retry_allowed": False}, 503)

    if result.get("status_uncertain") is True:
        return json_response({**result, "retry_allowed": False}, 502)

    if result.get("ok") is True:
        return json_response(result, 200)

    if result.get("conflict") is True:
        return json_response(result, 409)

    if result.get("validation") is not None:
        return json_response(result, 422)

    return json_response(result, 400)


# ============================================================
# SAVE
# ============================================================

@router.post("/api/squid/config/save")
async def api_save_squid_config(request: Request):
    """
    Solicita a validacao e gravacao do squid.conf.

    Nao aplica a configuracao ao Squid.
    """

    authorization_error = authorize_admin_request(
        request
    )

    if authorization_error is not None:
        return authorization_error

    if not ADMIN_OPERATIONS_ENABLED:
        return error_response(
            "Gravacao administrativa ainda nao habilitada.",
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
    ):
        return error_response(
            "Tamanho da configuracao invalido.",
            413,
        )

    if not validate_sha256(expected_sha256):
        return error_response(
            "SHA-256 original invalido.",
            400,
        )

    try:
        result = await run_in_threadpool(
            save_squid_config,
            content,
            expected_sha256,
        )

    except SquidAdminError:
        return error_response(
            "Falha na comunicacao com o "
            "auxiliar administrativo. Verifique o estado antes de repetir.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return admin_result_response(result)


# ============================================================
# APPLY
# ============================================================

@router.post("/api/squid/config/apply")
async def api_apply_squid_config(request: Request):
    """
    Solicita a aplicacao do squid.conf existente.

    Nao modifica o arquivo de configuracao.
    """

    authorization_error = authorize_admin_request(
        request
    )

    if authorization_error is not None:
        return authorization_error

    if not ADMIN_OPERATIONS_ENABLED:
        return error_response(
            "Aplicacao administrativa ainda nao habilitada.",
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
            apply_squid_config,
            expected_sha256,
        )

    except SquidAdminError:
        return error_response(
            "Falha na comunicacao com o "
            "auxiliar administrativo. "
            "Verifique o estado do Squid "
            "antes de tentar novamente.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return admin_result_response(result)
