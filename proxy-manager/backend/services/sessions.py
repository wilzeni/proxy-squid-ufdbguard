
import hashlib
import hmac
import json

from pathlib import Path

from itsdangerous import (
    URLSafeTimedSerializer,
    BadSignature,
    SignatureExpired,
)


# Arquivos protegidos no Debian
SESSION_KEY_FILE = Path(
    "/etc/proxy-manager/session.key"
)

CREDENTIALS_FILE = Path(
    "/etc/proxy-manager/admin.json"
)


# Configuracoes das sessoes
SESSION_COOKIE_NAME = "proxy_session"
SESSION_MAX_AGE = 3600  # 1 hora em segundos
SESSION_SALT = "proxy-manager-session-v1"


def get_serializer():
    """
    Prepara o mecanismo de assinatura das sessoes.
    """

    secret_key = SESSION_KEY_FILE.read_text(
        encoding="utf-8"
    ).strip()

    if len(secret_key) != 64 or any(
        char not in "0123456789abcdef"
        for char in secret_key
    ):
        raise ValueError(
            "Chave de sessao invalida."
        )

    return URLSafeTimedSerializer(
        secret_key=secret_key,
        salt=SESSION_SALT,
    )


def get_credentials():
    """
    Le as credenciais armazenadas no Debian.
    """

    with CREDENTIALS_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:
        return json.load(file)


def get_credentials_version(password_hash):
    """
    Calcula um identificador das credenciais atuais.
    """

    return hashlib.sha256(
        password_hash.encode("utf-8")
    ).hexdigest()


def create_session(username: str) -> str:
    """
    Cria uma sessao assinada para um usuario
    previamente autenticado.
    """

    credentials = get_credentials()

    if not hmac.compare_digest(
        username,
        credentials["username"]
    ):
        raise ValueError(
            "Usuario nao corresponde ao administrador."
        )

    version = get_credentials_version(
        credentials["password_hash"]
    )

    session_data = {
        "username": username,
        "version": version,
    }

    serializer = get_serializer()

    return serializer.dumps(session_data)


def verify_session(token: str | None) -> bool:
    """
    Verifica assinatura, expiracao e credenciais.

    Retorna True somente para sessoes validas.
    """

    if not token:
        return False

    try:
        serializer = get_serializer()

        session_data = serializer.loads(
            token,
            max_age=SESSION_MAX_AGE,
        )

        credentials = get_credentials()

        expected_version = get_credentials_version(
            credentials["password_hash"]
        )

        username_valid = hmac.compare_digest(
            session_data["username"],
            credentials["username"]
        )

        version_valid = hmac.compare_digest(
            session_data["version"],
            expected_version
        )

        return username_valid and version_valid

    except (
        BadSignature,
        SignatureExpired,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ):
        return False
