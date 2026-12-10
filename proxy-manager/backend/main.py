from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
)
from fastapi.staticfiles import StaticFiles

from backend.services.auth import authenticate
from backend.services.audit import AdministrativeAudit
from backend.services.metrics import get_system_metrics
from backend.services.sessions import (
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
    create_session,
    verify_session,
    reserve_login,
    revoke_session,
    SessionStoreError,
)
from backend.services.squid import (
    get_metrics as get_squid_metrics,
)
from backend.services.squid_config import read_squid_config
from backend.services.ufdb_config import read_ufdb_config
from backend.services.squid_admin_routes import (
    router as squid_admin_router,
)
from backend.services.system import get_all_services_status


# ============================================================
# DIRETORIOS DA APLICACAO
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


# ============================================================
# CONFIGURACOES DE SEGURANCA
# ============================================================

from backend.services.deployment import public_hostname, public_origin

PUBLIC_HOSTNAME = public_hostname()
ALLOWED_ORIGINS = {public_origin()}



# ============================================================
# APLICACAO FASTAPI
# ============================================================

app = FastAPI(
    title="Proxy Manager",
    description="Administracao do Squid e ufdbGuard",
    version="0.3.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def enforce_http_boundary(request: Request, call_next):
    # Guard against alternate hosts and missing/foreign Origin on all mutations.
    # The per-route session, Origin and payload checks remain in place.
    if request.headers.get("host", "").lower() != PUBLIC_HOSTNAME:
        response = JSONResponse({"detail": "Host nao autorizado"}, status_code=403)
    elif request.method not in {"GET", "HEAD", "OPTIONS"} and request.headers.get("origin") not in ALLOWED_ORIGINS:
        response = JSONResponse({"detail": "Origem nao autorizada"}, status_code=403)
    else:
        response = await call_next(request)
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Register outside the HTTP boundary to also audit rejected mutations.
app.add_middleware(AdministrativeAudit)


# ============================================================
# ROTAS ADMINISTRATIVAS DO SQUID
# ============================================================

# Registra as operacoes de gravacao e aplicacao.
#
# A autorizacao e os bloqueios temporarios sao
# implementados em:
#
# backend/services/squid_admin_routes.py
#
# ADMIN_OPERATIONS_ENABLED permanece False
# ate a conclusao dos testes de seguranca.

from backend.services.ufdb_admin_routes import router as ufdb_admin_router
from backend.services.ufdb_blacklists_routes import router as ufdb_blacklists_router

from backend.services.rollback_routes import router as rollback_router

app.include_router(rollback_router)
app.include_router(squid_admin_router)
app.include_router(ufdb_admin_router)
app.include_router(ufdb_blacklists_router)


# ============================================================
# ARQUIVOS ESTATICOS
# ============================================================

# Apenas recursos publicos sao disponibilizados
# diretamente pelo servidor.

app.mount(
    "/static/css",
    StaticFiles(
        directory=FRONTEND_DIR / "css"
    ),
    name="css",
)

app.mount(
    "/static/js",
    StaticFiles(
        directory=FRONTEND_DIR / "js"
    ),
    name="js",
)

app.mount(
    "/static/fonts",
    StaticFiles(
        directory=FRONTEND_DIR / "fonts"
    ),
    name="fonts",
)


# ============================================================
# FUNCOES DE SEGURANCA
# ============================================================

def is_authenticated(request: Request) -> bool:
    """
    Verifica se o navegador possui uma sessao valida.
    """

    token = request.cookies.get(
        SESSION_COOKIE_NAME
    )

    return verify_session(token)


def valid_post_origin(request: Request) -> bool:
    """
    Verifica a origem de requisicoes POST.

    Somente origens autorizadas podem enviar
    formularios de login ou logout.
    """

    return (
        request.headers.get("host", "").lower() == PUBLIC_HOSTNAME
        and request.headers.get("origin") in ALLOWED_ORIGINS
    )


def no_cache(response):
    """
    Impede o armazenamento de paginas
    administrativas no cache do navegador.
    """

    response.headers["Cache-Control"] = "no-store"

    return response


# ============================================================
# DASHBOARD
# ============================================================

@app.get("/")
def dashboard(request: Request):
    """
    Exibe o painel administrativo.

    Exige uma sessao autenticada.
    """

    if not is_authenticated(request):
        return RedirectResponse(
            url="/login",
            status_code=303,
        )

    return no_cache(
        FileResponse(
            FRONTEND_DIR / "index.html"
        )
    )


# ============================================================
# PAGINA DE LOGIN
# ============================================================

@app.get("/login")
def login_page(request: Request):
    """
    Exibe a pagina de autenticacao.

    Usuarios autenticados sao redirecionados
    para o dashboard.
    """

    if is_authenticated(request):
        return RedirectResponse(
            url="/",
            status_code=303,
        )

    return no_cache(
        FileResponse(
            FRONTEND_DIR / "login.html"
        )
    )


# ============================================================
# PROCESSAMENTO DO LOGIN
# ============================================================

@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    """
    Autentica o administrador e cria a sessao.
    """

    if not valid_post_origin(request):
        return JSONResponse(
            {
                "detail": "Origem nao autorizada"
            },
            status_code=403,
        )

    try:
        # request.client is derived by Uvicorn from the trusted loopback proxy.
        # Deployment MUST overwrite X-Forwarded-For at Nginx and restrict forwarding trust.
        if request.client is None or not reserve_login(request.client.host):
            return no_cache(JSONResponse({'detail': 'Muitas tentativas. Tente novamente.'}, status_code=429, headers={'Retry-After': '60'}))
        version = authenticate(username, password)
        if version is None:
            return no_cache(RedirectResponse(url='/login?error=1', status_code=303))
        token = create_session(version, request.cookies.get(SESSION_COOKIE_NAME))
    except (SessionStoreError, OSError, ValueError, KeyError, TypeError):
        return no_cache(JSONResponse({'detail': 'Autenticacao temporariamente indisponivel.'}, status_code=503))

    response = RedirectResponse(
        url="/",
        status_code=303,
    )

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )

    return no_cache(response)


# ============================================================
# LOGOUT
# ============================================================

@app.post("/logout")
def logout(request: Request):
    """
    Encerra a sessao do administrador.
    """

    if not valid_post_origin(request):
        return JSONResponse(
            {
                "detail": "Origem nao autorizada"
            },
            status_code=403,
        )

    try:
        revoke_session(request.cookies.get(SESSION_COOKIE_NAME))
    except SessionStoreError:
        return no_cache(JSONResponse({'detail': 'Logout nao confirmado. Tente novamente.'}, status_code=503))

    response = RedirectResponse(
        url="/login",
        status_code=303,
    )

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        samesite="strict",
        secure=True,
        httponly=True,
    )

    return no_cache(response)


# ============================================================
# API - STATUS DOS SERVICOS
# ============================================================

@app.get("/api/status")
def status(request: Request):
    """
    Retorna o estado dos servicos monitorados.
    """

    if not is_authenticated(request):
        return JSONResponse(
            {
                "detail": "Nao autenticado"
            },
            status_code=401,
        )

    return no_cache(
        JSONResponse({
            "services": get_all_services_status()
        })
    )


# ============================================================
# API - METRICAS DO SISTEMA
# ============================================================

@app.get("/api/metrics")
def metrics(request: Request):
    """
    Retorna CPU, memoria, discos e uptime.
    """

    if not is_authenticated(request):
        return JSONResponse(
            {
                "detail": "Nao autenticado"
            },
            status_code=401,
        )

    return no_cache(
        JSONResponse(
            get_system_metrics()
        )
    )


# ============================================================
# API - MONITORAMENTO DO SQUID
# ============================================================

@app.get("/api/squid")
def squid_metrics(request: Request):
    """
    Retorna estatisticas do Squid e seus helpers.

    Utiliza o mecanismo de cache implementado
    em backend/services/squid.py.

    Esta operacao e somente de leitura.
    """

    if not is_authenticated(request):
        return JSONResponse(
            {
                "detail": "Nao autenticado"
            },
            status_code=401,
        )

    return no_cache(
        JSONResponse(
            get_squid_metrics()
        )
    )


# ============================================================
# API - HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health(request: Request):
    """
    Verifica se a aplicacao esta respondendo.

    Exige uma sessao autenticada.
    """

    if not is_authenticated(request):
        return JSONResponse(
            {
                "detail": "Nao autenticado"
            },
            status_code=401,
        )

    return JSONResponse({
        "status": "ok"
    })


# ============================================================
# API - LEITURA DO SQUID.CONF
# ============================================================

@app.get("/api/squid/config")
def squid_config(request: Request):
    """
    Retorna o conteudo do squid.conf.

    Exige uma sessao autenticada.

    A operacao e somente de leitura.
    Nenhuma alteracao e realizada no arquivo.
    """

    if not is_authenticated(request):
        return no_cache(
            JSONResponse(
                {
                    "detail": "Nao autenticado"
                },
                status_code=401,
            )
        )

    try:
        config = read_squid_config()

    except (OSError, ValueError):
        return no_cache(
            JSONResponse(
                {
                    "detail": (
                        "Nao foi possivel ler "
                        "a configuracao do Squid"
                    )
                },
                status_code=500,
            )
        )

    return no_cache(
        JSONResponse(config)
    )


# ============================================================
# API - LEITURA DO UFDBGUARD.CONF
# ============================================================

@app.get("/api/ufdbguard/config")
def ufdbguard_config(request: Request):
    """
    Retorna o conteudo do ufdbGuard.conf.

    Exige uma sessao autenticada.
    Operacao exclusivamente de leitura.
    """

    if not is_authenticated(request):
        return no_cache(
            JSONResponse(
                {"detail": "Nao autenticado"},
                status_code=401,
            )
        )

    try:
        config = read_ufdb_config()

    except (OSError, ValueError):
        return no_cache(
            JSONResponse(
                {
                    "detail": (
                        "Nao foi possivel ler "
                        "a configuracao do ufdbGuard"
                    )
                },
                status_code=500,
            )
        )

    return no_cache(
        JSONResponse(config)
    )


@app.get('/api/session/status')
def session_status(request: Request):
    valid = is_authenticated(request)
    return no_cache(JSONResponse({'ok': valid}, status_code=200 if valid else 401))


@app.post('/api/session/activity')
def session_activity(request: Request):
    if request.headers.get('origin') not in ALLOWED_ORIGINS or request.headers.get('host', '').lower() != PUBLIC_HOSTNAME:
        return no_cache(JSONResponse({'detail': 'Origem nao autorizada'}, status_code=403))
    valid = verify_session(request.cookies.get(SESSION_COOKIE_NAME), activity=True)
    return no_cache(JSONResponse({'ok': valid}, status_code=200 if valid else 401))
