"""
proxy manager
Rotas administrativas das Blacklists ufdbGuard.

GET /api/ufdbguard/blacklists
GET /api/ufdbguard/blacklists/{name}

POST /api/ufdbguard/blacklists/{name}/update
"""

import re

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool

from backend.services.admin_contract import lock_busy_contract

from backend.services.squid_admin_routes import (
    InvalidAdminPayload,
    authorize_admin_request,
    read_admin_payload,
    validate_sha256,
)

from backend.services.ufdb_admin import (
    UfdbAdminError,
    update_ufdb_blacklist,
    create_ufdb_blacklist,
    update_local_ufdb_blacklist,
    delete_local_ufdb_blacklist,
)
from fastapi.responses import JSONResponse

from backend.services.sessions import verify_session

from backend.services.ufdb_blacklists import (
    configured_categories,
    known_categories,
    list_ufdb_blacklists,
    read_ufdb_blacklist,
    valid_local_name,
)


router = APIRouter()

RESPONSE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def json_result(data, status_code=200):
    return JSONResponse(
        content=data,
        status_code=status_code,
        headers=RESPONSE_HEADERS,
    )


def require_blacklist_session(request: Request):
    """
    Reutiliza a sessao assinada do proxy manager.
    """

    token = request.cookies.get("proxy_session")

    if not token or not verify_session(token):
        return json_result(
            {
                "ok": False,
                "detail": "Sessao nao autenticada.",
            },
            401,
        )

    return None


# ============================================================
# LISTAR BLACKLISTS
# ============================================================

@router.get("/api/ufdbguard/blacklists")
def api_list_ufdb_blacklists(request: Request):
    authorization_error = require_blacklist_session(
        request
    )

    if authorization_error is not None:
        return authorization_error

    try:
        result = list_ufdb_blacklists()

    except (OSError, ValueError, UnicodeError):
        return json_result(
            {
                "ok": False,
                "detail": "Falha ao consultar blacklists.",
            },
            503,
        )

    return json_result(result)


# ============================================================
# CONSULTAR DOMINIOS DE UMA BLACKLIST
# ============================================================

@router.get("/api/ufdbguard/blacklists/{name}")
def api_read_ufdb_blacklist(
    name: str,
    request: Request,
):
    authorization_error = require_blacklist_session(
        request
    )

    if authorization_error is not None:
        return authorization_error

    try:
        categories = known_categories()

    except (OSError, ValueError, UnicodeError):
        return json_result(
            {
                "ok": False,
                "detail": "Falha ao consultar categorias.",
            },
            503,
        )

    if name not in categories:
        return json_result(
            {
                "ok": False,
                "detail": "Blacklist nao encontrada.",
            },
            404,
        )

    try:
        result = read_ufdb_blacklist(name)

    except (OSError, ValueError, UnicodeError):
        return json_result(
            {
                "ok": False,
                "detail": "Falha ao ler arquivo domains.",
            },
            503,
        )

    return json_result(result)



# ============================================================
# ATUALIZACAO ADMINISTRATIVA
# ============================================================

BLACKLIST_HTTP_OPERATIONS_ENABLED = True
BLACKLIST_HTTP_CREATE_ENABLED = True
BLACKLIST_HTTP_LOCAL_UPDATE_ENABLED = True
BLACKLIST_HTTP_DELETE_ENABLED = True
BLACKLIST_HTTP_CONFIGURED_DELETE_ENABLED = False

MAX_BLACKLIST_SIZE = 256 * 1024

BLACKLIST_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]{1,64}$"
)


def blacklist_error(message, status_code, **fields):
    return json_result(
        {
            "ok": False,
            "detail": message,
            **fields,
        },
        status_code,
    )



# ============================================================
# VALIDACAO COMPARTILHADA
# ============================================================

def validate_blacklist_content(content, *, allow_empty=False):

    if not isinstance(content, str):
        return blacklist_error(
            "Conteudo deve ser texto.", 400
        )

    try:
        encoded = content.encode("utf-8")
    except UnicodeError:
        return blacklist_error(
            "Conteudo UTF-8 invalido.", 400
        )

    if len(encoded) > MAX_BLACKLIST_SIZE:
        return blacklist_error(
            "Blacklist excede o tamanho permitido.", 413
        )

    if (
        b"\x00" in encoded
        or b"\r" in encoded
        or any(
            byte < 32 and byte not in (9, 10)
            for byte in encoded
        )
    ):
        return blacklist_error(
            "Conteudo invalido.", 400
        )

    if not encoded and allow_empty:
        return None

    if not any(
        line.strip()
        and not line.lstrip().startswith("#")
        for line in content.splitlines()
    ):
        return blacklist_error(
            "A blacklist precisa conter dominios.", 400
        )

    return None


def administrative_result(result, mode, name):

    busy = lock_busy_contract(result)
    if busy is not None:
        return json_result(*busy)

    if (
        result.get("status_uncertain")
        or result.get("recovery_required")
    ):
        return json_result(
            {
                **result,
                "retry_allowed": False,
            },
            503,
        )

    if result.get("ok") is True:

        if mode == "create":

            valid = (
                result.get("created") is True
                and result.get("configured") is False
                and result.get("applied") is False
                and result.get("reload_executed") is False
                and isinstance(result.get("compiled"), bool)
                and result.get("category") == name
            )

            if valid:
                return json_result(result, 201)

        elif mode == "local":

            valid = (
                result.get("configured") is False
                and result.get("applied") is False
                and result.get("reload_executed") is False
            )

            if valid:

                if (
                    result.get("unchanged") is True
                    and result.get("saved") is False
                ):
                    return json_result(result)

                if (
                    result.get("saved") is True
                    and result.get("reload_required") is False
                    and isinstance(result.get("compiled"), bool)
                ):
                    return json_result(result)

        else:

            if result.get("unchanged") is True:
                return json_result(result)

            if all(
                result.get(field) is True
                for field in (
                    "saved",
                    "applied",
                    "reload_confirmed",
                )
            ):
                return json_result(result)

        return blacklist_error(
            "Resultado administrativo incompleto.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    if result.get("conflict") is True:
        return json_result(
            {
                **result,
                "retry_allowed": False,
            },
            409,
        )

    field = "created" if mode == "create" else "saved"

    if result.get(field) is False:
        return json_result(result, 422)

    return json_result(
        {
            **result,
            "status_uncertain": True,
            "retry_allowed": False,
        },
        503,
    )


# ============================================================
# ATUALIZACAO DE BLACKLISTS
# ============================================================

@router.post("/api/ufdbguard/blacklists/{name}/update")
async def api_update_ufdb_blacklist(
    name: str,
    request: Request,
):

    authorization_error = authorize_admin_request(request)

    if authorization_error is not None:
        return authorization_error

    if not BLACKLIST_HTTP_OPERATIONS_ENABLED:
        return blacklist_error(
            "Atualizacao de blacklists desabilitada.", 503
        )

    if not BLACKLIST_NAME_PATTERN.fullmatch(name):
        return blacklist_error(
            "Nome de categoria invalido.", 400
        )

    try:
        payload = await read_admin_payload(request)

    except InvalidAdminPayload as error:
        return blacklist_error(
            str(error), error.status_code
        )

    if not isinstance(payload, dict) or set(payload) != {
        "content", "expected_sha256"
    }:
        return blacklist_error(
            "Campos da requisicao invalidos.", 400
        )

    content = payload["content"]
    expected_sha256 = payload["expected_sha256"]

    if (
        not isinstance(expected_sha256, str)
        or not validate_sha256(expected_sha256)
    ):
        return blacklist_error("SHA-256 invalido.", 400)

    try:
        categories = await run_in_threadpool(
            configured_categories
        )

        is_local = name not in categories

        if is_local:
            known = await run_in_threadpool(
                known_categories
            )

            if name not in known or not valid_local_name(name):
                return blacklist_error(
                    "Blacklist nao encontrada.", 404
                )

    except (OSError, ValueError, UnicodeError):
        return blacklist_error(
            "Falha ao consultar categorias.", 503
        )

    if is_local and not BLACKLIST_HTTP_LOCAL_UPDATE_ENABLED:
        return blacklist_error(
            "Atualizacao local desabilitada.", 503
        )

    validation_error = validate_blacklist_content(
        content,
        allow_empty=is_local,
    )

    if validation_error is not None:
        return validation_error

    operation = (
        update_local_ufdb_blacklist
        if is_local else update_ufdb_blacklist
    )

    try:
        result = await run_in_threadpool(
            operation,
            name,
            content,
            expected_sha256,
        )

    except UfdbAdminError:
        return blacklist_error(
            "Resposta administrativa nao confirmada. "
            "Verifique a blacklist antes de repetir.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return administrative_result(
        result,
        "local" if is_local else "configured",
        name,
    )


# ============================================================
# CRIACAO DE BLACKLISTS
# ============================================================

@router.post("/api/ufdbguard/blacklists/create")
async def api_create_ufdb_blacklist(request: Request):

    authorization_error = authorize_admin_request(request)

    if authorization_error is not None:
        return authorization_error

    if not BLACKLIST_HTTP_CREATE_ENABLED:
        return blacklist_error(
            "Criacao de blacklists desabilitada.", 503
        )

    try:
        payload = await read_admin_payload(request)

    except InvalidAdminPayload as error:
        return blacklist_error(
            str(error), error.status_code
        )

    if not isinstance(payload, dict) or set(payload) != {
        "name", "content"
    }:
        return blacklist_error(
            "Campos da requisicao invalidos.", 400
        )

    name = payload["name"]
    content = payload["content"]

    if not valid_local_name(name):
        return blacklist_error(
            "Nome de categoria invalido.", 400
        )

    validation_error = validate_blacklist_content(
        content,
        allow_empty=True,
    )

    if validation_error is not None:
        return validation_error

    try:
        result = await run_in_threadpool(
            create_ufdb_blacklist,
            name,
            content,
        )

    except UfdbAdminError:
        return blacklist_error(
            "Criacao nao confirmada. "
            "Verifique a blacklist antes de repetir.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    return administrative_result(
        result,
        "create",
        name,
    )



# ============================================================
# EXCLUSAO DE BLACKLISTS LOCAIS
# ============================================================

def deletion_error(message, status_code, **fields):

    return blacklist_error(
        message,
        status_code,
        deleted=False,
        reload_executed=False,
        status_uncertain=False,
        recovery_required=False,
        retry_allowed=False,
        **fields,
    )


@router.post("/api/ufdbguard/blacklists/{name}/delete")
async def api_delete_ufdb_blacklist(
    name: str,
    request: Request,
):

    authorization_error = authorize_admin_request(request)

    if authorization_error is not None:
        return authorization_error

    if not BLACKLIST_HTTP_DELETE_ENABLED:

        return deletion_error(
            "Exclusao de blacklists desabilitada.",
            503,
            disabled=True,
        )

    if not valid_local_name(name):

        return deletion_error(
            "Nome de categoria invalido.",
            400,
        )

    try:

        payload = await read_admin_payload(request)

    except InvalidAdminPayload as error:

        return deletion_error(
            str(error),
            error.status_code,
        )

    if (
        not isinstance(payload, dict)
        or set(payload) not in (
            {
                "expected_sha256",
                "expected_compiled_sha256",
                "confirm",
            },
            {
                "expected_sha256",
                "expected_compiled_sha256",
                "confirm",
                "confirm_configured",
            },
        )
        or payload.get("confirm") is not True
    ):

        return deletion_error(
            "Campos invalidos ou confirmacao ausente.",
            400,
        )

    confirm_configured = payload.get(
        "confirm_configured", False
    )

    if type(confirm_configured) is not bool:
        return deletion_error(
            "Confirmacao de risco invalida.", 400
        )

    source_sha = payload["expected_sha256"]
    binary_sha = payload["expected_compiled_sha256"]

    if (
        not isinstance(source_sha, str)
        or not re.fullmatch(r"[a-f0-9]{64}", source_sha)
    ):

        return deletion_error(
            "SHA-256 de origem invalido.",
            400,
        )

    if binary_sha is not None and (
        not isinstance(binary_sha, str)
        or not re.fullmatch(r"[a-f0-9]{64}", binary_sha)
    ):

        return deletion_error(
            "SHA-256 compilado invalido.",
            400,
        )

    try:

        configured = await run_in_threadpool(
            configured_categories
        )

        is_configured = name in configured

        if not is_configured and any(
            item.casefold() == name.casefold()
            for item in configured
        ):
            return deletion_error(
                "Nome divergente da categoria configurada.",
                409,
            )

        if is_configured:

            if not confirm_configured:
                return deletion_error(
                    "Confirmacao de risco obrigatoria.",
                    422,
                )

            if not BLACKLIST_HTTP_CONFIGURED_DELETE_ENABLED:
                return deletion_error(
                    "Exclusao configurada desabilitada.",
                    503,
                    disabled=True,
                )

            try:
                await run_in_threadpool(
                    read_ufdb_blacklist, name
                )
            except FileNotFoundError:
                return deletion_error(
                    "Arquivos da categoria ausentes.",
                    404,
                )

        elif confirm_configured:

            return deletion_error(
                "Categoria nao configurada. Atualize a consulta.",
                409,
            )

        known = await run_in_threadpool(
            known_categories
        )

        if name not in known:

            return deletion_error(
                "Blacklist nao encontrada.",
                404,
            )

    except (OSError, ValueError, UnicodeError):

        return deletion_error(
            "Falha ao consultar categorias.",
            503,
        )

    try:

        result = await run_in_threadpool(
            delete_local_ufdb_blacklist,
            name,
            source_sha,
            binary_sha,
            confirm=True,
            confirm_configured=confirm_configured,
        )

    except UfdbAdminError:

        return blacklist_error(
            "Exclusao nao confirmada. "
            "Verifique o estado antes de repetir.",
            502,
            status_uncertain=True,
            retry_allowed=False,
        )

    busy = lock_busy_contract(result)
    if busy is not None:
        return json_result(*busy)

    if (
        result.get("status_uncertain")
        or result.get("recovery_required")
    ):

        return json_result(
            {
                **result,
                "retry_allowed": False,
            },
            503,
        )

    if result.get("ok") is True:

        valid = (
            result.get("deleted") is True
            and result.get("category") == name
            and result.get("configured") is is_configured
            and result.get(
                "configuration_cleanup_required"
            ) is is_configured
            and result.get("applied") is False
            and result.get("reload_executed") is False
            and result.get("reload_required") is False
            and result.get("backup_created") is True
            and result.get("sha256") == source_sha
            and "compiled_sha256" in result
            and result["compiled_sha256"] == binary_sha
            and result.get("status_uncertain") is False
            and result.get("recovery_required") is False
            and isinstance(result.get("backup_id"), str)
            and re.fullmatch(
                r"[a-f0-9]{32}",
                result["backup_id"],
            )
            and result.get("backup_name")
                == "deleted-" + result["backup_id"]
        )

        if valid:

            return json_result(
                {
                    **result,
                    "retry_allowed": False,
                },
                200,
            )

    elif (
        result.get("ok") is False
        and result.get("deleted") is False
        and result.get("status_uncertain") is False
        and result.get("reload_executed") is False
    ):

        message = str(result.get("error", ""))

        if result.get("disabled") is True:
            status_code = 503

        elif (
            result.get("conflict") is True
            or message.startswith("Conflito:")
        ):
            status_code = 409

        else:
            status_code = 422

        return json_result(
            {
                **result,
                "retry_allowed": False,
            },
            status_code,
        )

    return blacklist_error(
        "Resultado administrativo incompleto.",
        502,
        status_uncertain=True,
        retry_allowed=False,
    )
