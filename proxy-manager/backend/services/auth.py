import json
import hmac
from pwdlib import PasswordHash
from backend.services import sessions

password_hasher = PasswordHash.recommended()


def authenticate(username: str, password: str) -> str | None:
    """Return the version of the exact credential snapshot verified, or None."""
    if not username or not password or len(username) > 64 or len(password) > 256:
        return None
    try:
        credentials = json.loads(sessions.CREDENTIALS_FILE.read_text(encoding='utf-8'))
        stored_username = credentials['username']
        stored_hash = credentials['password_hash']
        username_valid = hmac.compare_digest(username.encode('utf-8'), stored_username.encode('utf-8'))
        password_valid = password_hasher.verify(password, stored_hash)
        return sessions.credential_version(credentials) if username_valid and password_valid else None
    except (OSError, ValueError, KeyError, TypeError):
        return None
