"""Authenticated single-level rollback API. No filesystem or reload access."""
from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from backend.services import squid_admin_routes as sq_routes, ufdb_admin_routes as uf_routes
from backend.services.squid_admin import request_admin, SquidAdminError
from backend.services.ufdb_admin import request_ufdb_admin, UfdbAdminError

router = APIRouter()


async def operation(request: Request, service: str, restore: bool):
    denied = sq_routes.authorize_admin_request(request)
    if denied is not None:
        return denied
    squid = service == "squid"
    enabled = sq_routes.ADMIN_OPERATIONS_ENABLED if squid else uf_routes.UFDB_HTTP_OPERATIONS_ENABLED
    if not enabled:
        return sq_routes.error_response("Operacao administrativa desabilitada.", 503)
    try:
        payload = await sq_routes.read_admin_payload(request)
    except sq_routes.InvalidAdminPayload as exc:
        return sq_routes.error_response(str(exc), exc.status_code)
    kwargs = {}
    if restore:
        if (set(payload) != {"expected_sha256", "previous_sha256", "confirm"}
                or payload["confirm"] is not True
                or not all(sq_routes.validate_sha256(payload[k]) for k in ("expected_sha256", "previous_sha256"))):
            return sq_routes.error_response("Confirmacao e hashes de rollback obrigatorios.", 400)
        kwargs = {k: payload[k] for k in ("expected_sha256", "previous_sha256")}
    elif payload != {}:
        return sq_routes.error_response("Campos da requisicao invalidos.", 400)
    client = request_admin if squid else request_ufdb_admin
    try:
        result = await run_in_threadpool(client, "rollback" if restore else "rollback_status", **kwargs)
    except (SquidAdminError, UfdbAdminError):
        return sq_routes.error_response("Comunicacao nao confirmada. Verifique o arquivo antes de repetir.", 502,
                                        status_uncertain=True, retry_allowed=False)
    if ("lock_busy" in result or result.get("ok") is not True
            or result.get("status_uncertain") is True or result.get("recovery_required") is True):
        return sq_routes.admin_result_response(result)
    if restore:
        if (result.get("saved") is not True or result.get("restored") is not True
                or result.get("applied") is not False or result.get("sha256") != kwargs["previous_sha256"]):
            return sq_routes.error_response("Restauracao nao confirmada. Verifique o arquivo antes de repetir.", 502)
        return sq_routes.json_response({"ok": True, "saved": True, "restored": True, "applied": False, "sha256": result["sha256"]})
    available = result.get("available")
    previous = result.get("previous_sha256")
    current = result.get("sha256")
    if (type(available) is not bool or not sq_routes.validate_sha256(current)
            or (available and (not sq_routes.validate_sha256(previous) or current == previous))
            or (not available and previous is not None)):
        return sq_routes.error_response("Estado de rollback invalido.", 502)
    return sq_routes.json_response({"ok": True, "available": available, "sha256": current, "previous_sha256": previous})


@router.post("/api/squid/config/rollback/status")
async def squid_status(request: Request):
    return await operation(request, "squid", False)


@router.post("/api/squid/config/rollback")
async def squid_restore(request: Request):
    return await operation(request, "squid", True)


@router.post("/api/ufdbguard/config/rollback/status")
async def ufdb_status(request: Request):
    return await operation(request, "ufdbguard", False)


@router.post("/api/ufdbguard/config/rollback")
async def ufdb_restore(request: Request):
    return await operation(request, "ufdbguard", True)
