import json
import hmac

from pathlib import Path
from pwdlib import PasswordHash


CREDENTIALS_FILE = Path(
    "/etc/proxy-manager/admin.json"
)

password_hasher = PasswordHash.recommended()


def verify_credentials(username: str, password: str) -> bool:
    """
    Verifica o usuário e a senha do administrador.

    Retorna True quando as credenciais estão corretas.
    Retorna False quando estão incorretas.
    """

    if not username or not password:
        return False

    try:
        with CREDENTIALS_FILE.open(
            "r",
            encoding="utf-8"
        ) as file:
            credentials = json.load(file)

        stored_username = credentials["username"]
        stored_hash = credentials["password_hash"]

        username_valid = hmac.compare_digest(
            username.encode("utf-8"),
            stored_username.encode("utf-8")
        )

        password_valid = password_hasher.verify(
            password,
            stored_hash
        )

        return username_valid and password_valid

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ):
        return False
