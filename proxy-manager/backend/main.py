import time
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
)
from fastapi.staticfiles import StaticFiles

from backend.services.auth import verify_credentials
from backend.services.metrics import get_system_metrics
from backend.services.sessions import (
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
    create_session,
    verify_session,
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

from backend.services.deployment import public_origin

ALLOWED_ORIGINS = {public_origin()}

LOGIN_WINDOW = 60
MAX_FAILED_LOGINS = 5

failed_logins = deque()


# ============================================================
# APLICACAO FASTAPI
# ============================================================

app = FastAPI(
    title="proxy manager",
    description="Administracao do Squid e ufdbGuard",
    version="0.3.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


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

    origin = request.headers.get("origin")

    if not origin:
        origin = request.headers.get("referer")

    if not origin:
        return False

    try:
        parsed = urlsplit(origin)

        normalized = (
            f"{parsed.scheme}://{parsed.netloc}"
        )

        return normalized in ALLOWED_ORIGINS

    except ValueError:
        return False


def login_is_blocked() -> bool:
    """
    Limita tentativas incorretas de login.
    """

    now = time.monotonic()

    while (
        failed_logins
        and now - failed_logins[0] > LOGIN_WINDOW
    ):
        failed_logins.popleft()

    return len(failed_logins) >= MAX_FAILED_LOGINS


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

    if login_is_blocked():
        return JSONResponse(
            {
                "detail": (
                    "Muitas tentativas. "
                    "Tente novamente."
                )
            },
            status_code=429,
        )

    if not verify_credentials(
        username,
        password,
    ):
        failed_logins.append(
            time.monotonic()
        )

        return RedirectResponse(
            url="/login?error=1",
            status_code=303,
        )

    token = create_session(username)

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

    response = RedirectResponse(
        url="/login",
        status_code=303,
    )

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        samesite="strict",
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
