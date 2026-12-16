#!/usr/bin/python3

"""
proxy manager
Squid Administrative Helper

Operacoes:
    ping      - Testar comunicacao
    validate  - Validar configuracao proposta
    save      - Validar e substituir squid.conf
    apply     - Solicitar recarga do Squid
"""

import fcntl
import hashlib
import json
import logging
import os
import pwd
import re
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile

from pathlib import Path
from proxy_config_rollback import RollbackStore
from proxy_admin_lock import LockBusyError, lock_busy_result


# ============================================================
# CONSTANTES
# ============================================================

SOCKET_FD = 3

WEB_USER = "web-admin"

SQUID_BINARY = "/usr/sbin/squid"
SQUID_CONF = Path("/etc/squid/squid.conf")

TEMP_ROOT = Path("/run/proxy-squid-admin")
LOCK_FILE = Path("/var/lib/proxy-squid-admin/save.lock")
ROLLBACK = RollbackStore("/var/lib/proxy-squid-admin")

MAX_CONFIG_SIZE = 256 * 1024
MAX_REQUEST_SIZE = MAX_CONFIG_SIZE * 2

PARSE_TIMEOUT = 10
RELOAD_TIMEOUT = 20

HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
)

logger = logging.getLogger("proxy-squid-admin")


# ============================================================
# FUNCOES AUXILIARES
# ============================================================

def web_admin_identity():
    """
    Resolve dinamicamente UID e GID do web-admin.
    """

    user = pwd.getpwnam(WEB_USER)

    return user.pw_uid, user.pw_gid


def calculate_hash(content):
    """
    Calcula o SHA-256 de um conteudo em bytes.
    """

    return hashlib.sha256(content).hexdigest()


def same_file_version(first, second):
    """
    Compara os metadados relevantes de duas leituras.
    """

    return (
        first.st_dev == second.st_dev
        and first.st_ino == second.st_ino
        and first.st_mtime_ns == second.st_mtime_ns
        and first.st_ctime_ns == second.st_ctime_ns
        and first.st_size == second.st_size
    )


def read_current_config():
    """
    Le o squid.conf sem seguir links simbolicos.

    Confirma o tipo, proprietario e permissoes.
    """

    fd = os.open(
        SQUID_CONF,
        os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
    )

    with os.fdopen(fd, "rb") as file:

        info = os.fstat(file.fileno())

        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(
                "O squid.conf nao e um arquivo regular."
            )

        if info.st_uid != 0 or info.st_gid != 0:
            raise ValueError(
                "Proprietario inesperado do squid.conf."
            )

        if stat.S_IMODE(info.st_mode) != 0o644:
            raise ValueError(
                "Permissoes inesperadas do squid.conf."
            )

        if info.st_size > MAX_CONFIG_SIZE:
            raise ValueError("O squid.conf excede o limite permitido.")

        content = file.read(MAX_CONFIG_SIZE + 1)
        after = os.fstat(file.fileno())
        current = os.stat(SQUID_CONF, follow_symlinks=False)

        if len(content) > MAX_CONFIG_SIZE or len(content) != after.st_size:
            raise ValueError("Leitura incompleta ou arquivo muito grande.")

        if not same_file_version(info, after) or not same_file_version(after, current):
            raise ValueError("O squid.conf mudou durante a leitura.")

    return content, after


def validate_content_type(content):
    """
    Verifica tipo, tamanho e caracteres proibidos.
    """

    if not isinstance(content, str):
        raise ValueError(
            "O conteudo deve ser texto."
        )

    if not content.strip():
        raise ValueError(
            "A configuracao nao pode estar vazia."
        )

    if "\x00" in content:
        raise ValueError(
            "A configuracao contem caractere NUL."
        )

    encoded = content.encode("utf-8")

    if len(encoded) > MAX_CONFIG_SIZE:
        raise ValueError(
            "Configuracao muito grande."
        )

    return encoded


def acquire_lock():
    """Acquire the common Squid administrative lock."""
    from proxy_admin_lock import acquire_admin_lock
    return acquire_admin_lock(LOCK_FILE)


# ============================================================
# VALIDACAO
# ============================================================

def classify_squid_parse(result):
    """Strict, version-specific Squid 5.7 parser diagnostic policy.

    Do not return raw parser output: it may contain configuration secrets.
    Unknown diagnostics fail closed. Processing lines are informational.
    """
    import re

    def verdict(valid, message):
        return {
            "ok": True,
            "valid": valid,
            "exit_code": result.returncode,
            "messages": [message],
        }

    if result.returncode != 0:
        return verdict(False, "O Squid encontrou um erro na configuracao.")

    stamp = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\|\s*")
    startup = re.compile(
        r"Startup: Initialized Authentication Scheme '(?:basic|digest|negotiate|ntlm)'"
    )
    seen_file = False
    seen_directive = False
    seen_end = False
    ipv6_warnings = 0
    for stream_name, stream in (("stdout", result.stdout), ("stderr", result.stderr)):
        if not isinstance(stream, str):
            return verdict(False, "Saida do parser indisponivel.")
        for raw in stream.splitlines():
            if not raw.strip():
                continue
            match = stamp.match(raw)
            if not match:
                return verdict(False, "Diagnostico do parser nao reconhecido.")
            line = raw[match.end():]
            if line.startswith("Processing Configuration File: "):
                seen_file = True
            elif line.startswith("Processing: "):
                seen_directive = True
            elif line == "Initializing https:// proxy context":
                seen_end = True
            elif line in (
                "Startup: Initializing Authentication Schemes ...",
                "Startup: Initialized Authentication.",
            ) or startup.fullmatch(line):
                continue
            elif line == "aclIpParseIpData: IPv6 has not been enabled." and stream_name == "stderr":
                # The lab's AF_UNIX-only systemd sandbox emits this exact
                # message twice even for the known-good IPv4 configuration.
                # Additional occurrences or different diagnostics fail closed.
                ipv6_warnings += 1
                if ipv6_warnings > 2:
                    return verdict(False, "Quantidade inesperada de avisos IPv6 do parser.")
            elif line.startswith("aclParseAccessLine:"):
                return verdict(False, "O parser rejeitou uma regra de acesso ACL.")
            else:
                return verdict(False, "Diagnostico do parser nao autorizado; revise a configuracao.")

    if not (seen_file and seen_directive and seen_end):
        return verdict(False, "Analise do parser incompleta ou nao comprovada.")
    return verdict(True, "Configuracao sintaticamente valida.")


def validate_config(content):
    """
    Executa squid -k parse como web-admin.
    """

    try:
        encoded = validate_content_type(content)

    except (ValueError, UnicodeError) as error:
        return {
            "ok": True,
            "valid": False,
            "messages": [str(error)],
        }

    uid, gid = web_admin_identity()

    with tempfile.TemporaryDirectory(
        prefix="squid-validate-",
        dir=TEMP_ROOT,
    ) as directory:

        os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)

        config_path = Path(directory) / "squid.conf"

        fd = os.open(
            config_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(fd, "wb") as file:
            file.write(encoded)

        os.chown(config_path, 0, gid)
        os.chmod(config_path, 0o640)

        try:
            result = subprocess.run(
                [
                    SQUID_BINARY,
                    "-k",
                    "parse",
                    "-f",
                    str(config_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=PARSE_TIMEOUT,
                check=False,
                user=uid,
                group=gid,
                extra_groups=[],
            )

        except subprocess.TimeoutExpired:
            return {
                "ok": True,
                "valid": False,
                "messages": [
                    "A validacao excedeu o tempo limite."
                ],
            }

    return classify_squid_parse(result)


# ============================================================
# GRAVACAO
# ============================================================

def save_config(content, expected_sha256, *, rollback_sha256=None):
    """
    Valida e substitui o squid.conf.
    """

    if (
        not isinstance(expected_sha256, str)
        or not HASH_PATTERN.fullmatch(expected_sha256)
    ):
        return {
            "ok": False,
            "saved": False,
            "error": "SHA-256 original invalido.",
        }

    try:
        new_content = validate_content_type(content) if rollback_sha256 is None else None

    except (ValueError, UnicodeError) as error:
        return {
            "ok": False,
            "saved": False,
            "error": str(error),
        }

    with acquire_lock():

        original, original_info = read_current_config()

        current_sha256 = calculate_hash(original)

        if current_sha256 != expected_sha256:
            return {
                "ok": False,
                "saved": False,
                "conflict": True,
                "error": (
                    "O squid.conf foi alterado "
                    "desde a ultima leitura."
                ),
            }

        if rollback_sha256 is not None:
            try:
                content = ROLLBACK.previous(original, rollback_sha256).decode("utf-8")
                new_content = validate_content_type(content)
            except (OSError, ValueError) as error:
                return {"ok": False, "saved": False, "error": str(error)}

        if new_content == original:
            return {
                "ok": True,
                "saved": False,
                "unchanged": True,
                "sha256": current_sha256,
                "message": "Nenhuma alteracao necessaria.",
            }

        validation = validate_config(content)

        if not validation.get("valid", False):
            return {
                "ok": False,
                "saved": False,
                "validation": validation,
                "error": (
                    "A configuracao nao passou "
                    "na validacao."
                ),
            }

        latest, latest_info = read_current_config()

        if (
            calculate_hash(latest) != current_sha256
            or not same_file_version(
                original_info,
                latest_info,
            )
        ):
            return {
                "ok": False,
                "saved": False,
                "conflict": True,
                "error": (
                    "O squid.conf mudou durante "
                    "a validacao."
                ),
            }

        temporary_path = None

        try:
            fd, temporary_path = tempfile.mkstemp(
                prefix=".proxy-squid-",
                suffix=".tmp",
                dir=SQUID_CONF.parent,
            )

            with os.fdopen(fd, "wb") as file:

                file.write(new_content)

                os.fchown(file.fileno(), 0, 0)
                os.fchmod(file.fileno(), 0o644)

                file.flush()
                os.fsync(file.fileno())

            final_content, final_info = (
                read_current_config()
            )

            if (
                calculate_hash(final_content)
                != current_sha256
                or not same_file_version(
                    original_info,
                    final_info,
                )
            ):
                return {
                    "ok": False,
                    "saved": False,
                    "conflict": True,
                    "error": (
                        "O squid.conf mudou antes "
                        "da gravacao."
                    ),
                }

            # Commit intent before replacing the live configuration.
            d = os.open(SQUID_CONF.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(d)
            finally: os.close(d)
            intent = ROLLBACK.prepare(original, new_content, restoring=rollback_sha256 is not None)
            after_intent, info = read_current_config()
            if after_intent != original or not same_file_version(original_info, info):
                return {"ok": False, "saved": False, "conflict": True, "error": "Configuracao mudou antes da substituicao."}
            os.replace(
                temporary_path,
                SQUID_CONF,
            )

            temporary_path = None

            try:
                directory_fd = os.open(
                    SQUID_CONF.parent,
                    os.O_RDONLY | os.O_DIRECTORY,
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                ROLLBACK.finish(intent, read_current_config()[0])
            except (OSError, ValueError):
                return {"ok": False, "saved": True, "applied": False,
                        "status_uncertain": True, "sha256": calculate_hash(new_content),
                        "error": "Gravacao realizada; estado final de rollback nao confirmado."}
            new_sha256 = calculate_hash(new_content)

            logger.info(
                "squid.conf atualizado; sha256=%s",
                new_sha256,
            )

            return {
                "ok": True,
                "saved": True,
                "restored": rollback_sha256 is not None,
                "applied": False,
                "sha256": new_sha256,
                "message": (
                    "Configuracao salva. "
                    "A aplicacao ainda esta pendente."
                ),
            }

        finally:
            if temporary_path is not None:
                try:
                    os.unlink(temporary_path)
                except FileNotFoundError:
                    pass


# ============================================================
# APLICACAO
# ============================================================

def apply_config(expected_sha256):
    """
    Valida a versao existente e solicita
    a recarga de squid.service pelo systemd.

    Nao modifica o squid.conf.
    """

    if (
        not isinstance(expected_sha256, str)
        or not HASH_PATTERN.fullmatch(expected_sha256)
    ):
        return {
            "ok": False,
            "reload_requested": False,
            "error": "SHA-256 invalido.",
        }

    with acquire_lock():

        original, original_info = read_current_config()

        current_sha256 = calculate_hash(original)

        if current_sha256 != expected_sha256:
            return {
                "ok": False,
                "reload_requested": False,
                "conflict": True,
                "error": (
                    "O squid.conf foi alterado "
                    "desde a ultima leitura."
                ),
            }

        try:
            content = original.decode("utf-8")

        except UnicodeDecodeError:
            return {
                "ok": False,
                "reload_requested": False,
                "error": (
                    "O squid.conf nao utiliza "
                    "UTF-8 valido."
                ),
            }

        validation = validate_config(content)

        if not validation.get("valid", False):
            return {
                "ok": False,
                "reload_requested": False,
                "validation": validation,
                "error": (
                    "A configuracao nao passou "
                    "na validacao."
                ),
            }

        latest, latest_info = read_current_config()

        if (
            calculate_hash(latest) != current_sha256
            or not same_file_version(
                original_info,
                latest_info,
            )
        ):
            return {
                "ok": False,
                "reload_requested": False,
                "conflict": True,
                "error": (
                    "O squid.conf mudou durante "
                    "a validacao."
                ),
            }

        logger.info(
            "Recarga solicitada; sha256=%s",
            current_sha256,
        )

        try:
            result = subprocess.run(
                [
                    "/usr/bin/systemctl",
                    "reload",
                    "squid.service",
                ],
                capture_output=True,
                text=True,
                timeout=RELOAD_TIMEOUT,
                check=False,
            )

        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "reload_requested": True,
                "status_uncertain": True,
                "error": (
                    "Tempo limite excedido. "
                    "Verifique o estado do Squid."
                ),
            }

        if result.returncode != 0:
            return {
                "ok": False,
                "reload_requested": True,
                "reload_succeeded": False,
                "error": (
                    "O systemd nao concluiu "
                    "a recarga do Squid."
                ),
            }

        try:
            status = subprocess.run(
                [
                    "/usr/bin/systemctl",
                    "is-active",
                    "--quiet",
                    "squid.service",
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )

            active = status.returncode == 0

        except subprocess.TimeoutExpired:
            active = False

        logger.info(
            "Recarga concluida; squid_active=%s; "
            "sha256=%s",
            active,
            current_sha256,
        )

        return {
            "ok": active,
            "reload_requested": True,
            "reload_succeeded": True,
            "squid_active": active,
            "sha256": current_sha256,
            "message": (
                "Recarga concluida pelo systemd. "
                "Squid ativo."
                if active
                else
                "Recarga concluida, mas nao foi "
                "possivel confirmar o Squid ativo."
            ),
        }


# ============================================================
# SOCKET UNIX
# ============================================================

class AdminHandler(socketserver.StreamRequestHandler):
    """
    Processa uma requisicao por conexao.
    """

    def send_response(self, data):
        response = json.dumps(
            data,
            ensure_ascii=False,
        ).encode("utf-8")

        self.wfile.write(response + b"\n")

    def handle(self):

        self.request.settimeout(30)

        try:
            credentials = self.request.getsockopt(
                socket.SOL_SOCKET,
                socket.SO_PEERCRED,
                struct.calcsize("3i"),
            )

            pid, uid, gid = struct.unpack(
                "3i",
                credentials,
            )

            allowed_uid, _ = web_admin_identity()

            if uid != allowed_uid:
                self.send_response({
                    "ok": False,
                    "error": "Acesso negado.",
                })
                return

            request_data = self.rfile.readline(
                MAX_REQUEST_SIZE + 1
            )

            if len(request_data) > MAX_REQUEST_SIZE:
                self.send_response({
                    "ok": False,
                    "error": "Requisicao muito grande.",
                })
                return

            request = json.loads(request_data)

            if not isinstance(request, dict):
                raise ValueError(
                    "A requisicao deve ser um objeto JSON."
                )

            action = request.get("action")

            if action == "ping":
                response = {
                    "ok": True,
                    "service": "proxy-squid-admin",
                    "uid": uid,
                }

            elif action == "validate":
                response = validate_config(
                    request.get("content")
                )

            elif action == "save":
                response = save_config(
                    request.get("content"),
                    request.get("expected_sha256"),
                )

            elif action == "rollback_status" and set(request) == {"action"}:
                with acquire_lock():
                    response = ROLLBACK.status(read_current_config()[0])

            elif action == "rollback" and set(request) == {"action", "expected_sha256", "previous_sha256"} and isinstance(request["previous_sha256"], str):
                response = save_config(None, request["expected_sha256"], rollback_sha256=request["previous_sha256"])

            elif action == "apply":
                response = apply_config(
                    request.get("expected_sha256")
                )

            else:
                response = {
                    "ok": False,
                    "error": "Operacao nao autorizada.",
                }

            self.send_response(response)

        except LockBusyError:
            self.send_response(lock_busy_result())

        except (
            ValueError,
            UnicodeError,
            json.JSONDecodeError,
        ):
            self.send_response({
                "ok": False,
                "error": "Requisicao invalida.",
            })

        except Exception:
            logger.exception(
                "Falha ao processar requisicao administrativa."
            )

            try:
                self.send_response({
                    "ok": False,
                    "error": "Erro interno do auxiliar.",
                    "status_uncertain": True,
                    "retry_allowed": False,
                })

            except OSError:
                pass


# ============================================================
# SERVIDOR
# ============================================================

def main():
    """
    Recebe o socket Unix fornecido pelo systemd.
    """

    sock = socket.socket(fileno=SOCKET_FD)

    server = socketserver.UnixStreamServer(
        "/run/proxy-manager/admin.sock",
        AdminHandler,
        bind_and_activate=False,
    )

    server.socket.close()
    server.socket = sock

    server.serve_forever()


if __name__ == "__main__":
    main()
