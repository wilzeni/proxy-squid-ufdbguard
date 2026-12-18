#!/usr/bin/env python3

"""
proxy manager
Auxiliar administrativo do ufdbGuard.

Operacoes habilitadas:
- ping
- validate

Operacoes ainda bloqueadas:
- save
- apply

A validacao e executada como usuario ufdb.
O arquivo de producao nao e modificado.
"""

import json
import logging
import os
import pwd
import re
import socket
import struct
import subprocess
import tempfile

from pathlib import Path
from proxy_ufdb_save import save_ufdb_config, read_snapshot, exclusive_lock, ROLLBACK
from proxy_admin_lock import LockBusyError, lock_busy_result
from proxy_ufdb_policy import check_ufdb_edit_policy
from proxy_ufdb_apply import apply_ufdb_config
from proxy_ufdb_blacklist_update import update_existing_blacklist
from proxy_ufdb_blacklist_create import create_local_blacklist
from proxy_ufdb_blacklist_delete import (
    delete_local_blacklist,
    validate_request as validate_delete_request,
    pending_transaction as delete_pending_transaction,
    JOURNAL_DIR as DELETE_JOURNAL_DIR,
)
from proxy_ufdb_blacklist_local import update_local_blacklist


# ============================================================
# CONFIGURACOES
# ============================================================

WEB_USER = "web-admin"
UFDB_USER = "ufdb"

UFDB_BINARY = "/usr/local/ufdbguard/bin/ufdbguardd"

KERBEROS_CACHE = (
    "FILE:/run/ufdb-kerberos/krb5cc"
)

MAX_CONFIG_SIZE = 256 * 1024
MAX_REQUEST_SIZE = 512 * 1024
MAX_OUTPUT_SIZE = 128 * 1024

VERIFY_TIMEOUT = 30

# Bloqueio temporario da gravacao real.
UFDB_SAVE_ENABLED = True
UFDB_APPLY_ENABLED = True
BLACKLIST_UPDATE_ENABLED = True
BLACKLIST_CREATE_ENABLED = True
BLACKLIST_LOCAL_UPDATE_ENABLED = True
BLACKLIST_DELETE_ENABLED = True
BLACKLIST_CONFIGURED_DELETE_ENABLED = False


# ============================================================
# EXCECAO CONHECIDA
# ============================================================

KNOWN_CHECKED_ERROR = (
    "UFDBloadDatabase: "
    "/var/ufdbguard/blacklists/checked/"
    "domains.ufdb[.ufdb] does not exist"
)


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
)

logger = logging.getLogger("proxy-ufdb-admin")


# ============================================================
# RESPOSTAS
# ============================================================

def send_response(connection, data):
    """
    Envia uma resposta JSON terminada em newline.
    """

    encoded = json.dumps(
        data,
        ensure_ascii=False,
    ).encode("utf-8")

    connection.sendall(encoded + b"\n")


def invalid_validation(message):
    """
    Padroniza os resultados de validacao rejeitada.
    """

    return {
        "ok": True,
        "valid": False,
        "errors": [message],
        "warnings": [],
        "known_errors": [],
    }


# ============================================================
# ANALISAR RESULTADO DO UFDBGUARD
# ============================================================

def analyze_validation(output, exit_code):
    """
    Analisa as mensagens de ufdbguardd -C verify.

    O ufdbGuard 1.35.8 pode retornar exit code 0
    mesmo quando encontra um FATAL ERROR.
    """

    errors = []
    warnings = []
    known_errors = []

    for line in output.splitlines():

        fatal = re.search(
            r"FATAL ERROR:\s*(.*)",
            line,
            flags=re.IGNORECASE,
        )

        if fatal:
            errors.append(
                "FATAL ERROR: " + fatal.group(1).strip()
            )
            continue

        error = re.search(
            r"\bERROR:\s*(.*)",
            line,
            flags=re.IGNORECASE,
        )

        if error:
            message = error.group(1).strip()

            if message == KNOWN_CHECKED_ERROR:
                known_errors.append(message)
            else:
                errors.append(
                    "ERROR: " + message
                )

            continue

        warning = re.search(
            r"\bWARNING:\s*(.*)",
            line,
            flags=re.IGNORECASE,
        )

        if warning:
            warnings.append(
                warning.group(1).strip()
            )

    if exit_code != 0:
        errors.append(
            f"Validador retornou codigo {exit_code}."
        )

    # A verificacao precisa confirmar que carregou
    # um arquivo de configuracao.
    if "configuration file:" not in output.lower():
        errors.append(
            "O validador nao confirmou a leitura "
            "do arquivo de configuracao."
        )

    return {
        "ok": True,
        "valid": len(errors) == 0,
        "exit_code": exit_code,
        "errors": errors,
        "warnings": warnings,
        "known_errors": known_errors,
    }


# ============================================================
# VALIDACAO DO CONTEUDO
# ============================================================

def validate_content(content):
    """
    Verifica tipo, codificacao e tamanho.
    """

    if not isinstance(content, str):
        raise ValueError(
            "O conteudo deve ser texto."
        )

    try:
        encoded = content.encode("utf-8")

    except UnicodeError as error:
        raise ValueError(
            "Conteudo UTF-8 invalido."
        ) from error

    if not encoded:
        raise ValueError(
            "A configuracao esta vazia."
        )

    if len(encoded) > MAX_CONFIG_SIZE:
        raise ValueError(
            "A configuracao excede o limite permitido."
        )

    if b"\x00" in encoded:
        raise ValueError(
            "A configuracao contem bytes invalidos."
        )

    return encoded


# ============================================================
# EXECUTOR DE VALIDACAO
# ============================================================

def validate_ufdb_config(content):
    """
    Executa ufdbguardd -C verify numa copia temporaria.

    O subprocesso utiliza a identidade do usuario ufdb.

    Nao modifica o ufdbGuard.conf original.
    Nao solicita reload.
    """

    try:
        encoded = validate_content(content)

    except (ValueError, UnicodeError) as error:
        return invalid_validation(str(error))

    # Verificar a politica antes de executar ufdbguardd.
    try:
        current_bytes, _ = read_snapshot()
        current_text = current_bytes.decode("utf-8")

    except (OSError, ValueError, UnicodeError):
        return invalid_validation(
            "Nao foi possivel conferir a configuracao atual."
        )

    policy = check_ufdb_edit_policy(
        current_text,
        content,
    )

    if policy.get("allowed") is not True:
        response = invalid_validation(
            policy.get(
                "error",
                "Alteracao bloqueada pela politica.",
            )
        )
        response["policy_denied"] = True
        return response

    ufdb = pwd.getpwnam(UFDB_USER)

    uid = ufdb.pw_uid
    gid = ufdb.pw_gid

    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "KRB5CCNAME": KERBEROS_CACHE,
    }

    with tempfile.TemporaryDirectory(
        prefix="proxy-ufdb-verify-",
    ) as directory:

        os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)

        config_path = (
            Path(directory) / "ufdbGuard.conf"
        )

        fd = os.open(
            config_path,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW,
            0o600,
        )

        with os.fdopen(fd, "wb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())

        os.chown(config_path, 0, gid)
        os.chmod(config_path, 0o640)

        try:
            result = subprocess.run(
                [
                    UFDB_BINARY,
                    "-c",
                    str(config_path),
                    "-C",
                    "verify",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=VERIFY_TIMEOUT,
                check=False,
                user=uid,
                group=gid,
                extra_groups=[],
                env=environment,
                cwd="/",
            )

        except subprocess.TimeoutExpired:
            return invalid_validation(
                "A validacao excedeu o tempo limite."
            )

        except OSError:
            return invalid_validation(
                "Nao foi possivel executar o validador."
            )

        output = (
            result.stdout
            + "\n"
            + result.stderr
        )

        if (
            len(output.encode("utf-8"))
            > MAX_OUTPUT_SIZE
        ):
            return invalid_validation(
                "A saida da validacao excedeu o limite."
            )

        return analyze_validation(
            output,
            result.returncode,
        )


# ============================================================
# SOCKET UNIX
# ============================================================

def dispatch_blacklist_delete(payload):

    def rejection(message, **fields):

        return {
            "ok": False,
            "deleted": False,
            "applied": False,
            "reload_executed": False,
            "status_uncertain": False,
            "recovery_required": False,
            "retry_allowed": False,
            **fields,
            "error": message,
        }

    if not BLACKLIST_DELETE_ENABLED:

        return rejection(
            "Exclusao de blacklists desabilitada.",
            disabled=True,
        )

    expected_fields = {
        "action",
        "name",
        "expected_sha256",
        "expected_compiled_sha256",
        "confirm",
    }

    if (
        not isinstance(payload, dict)
        or set(payload) not in (
            expected_fields,
            expected_fields | {"confirm_configured"},
        )
        or payload.get("action") != "blacklist_delete"
        or payload.get("confirm") is not True
    ):
        return rejection(
            "Campos invalidos ou confirmacao ausente."
        )

    confirm_configured = payload.get(
        "confirm_configured", False
    )

    if type(confirm_configured) is not bool:

        return rejection(
            "Confirmacao de risco invalida."
        )

    if (
        confirm_configured
        and not BLACKLIST_CONFIGURED_DELETE_ENABLED
    ):

        return rejection(
            "Exclusao de categorias configuradas desabilitada.",
            disabled=True,
        )

    name = payload["name"]
    source_sha = payload["expected_sha256"]
    binary_sha = payload["expected_compiled_sha256"]

    try:

        validate_delete_request(
            name,
            source_sha,
            binary_sha,
        )

    except (ValueError, TypeError) as exc:

        return rejection(str(exc))

    try:

        result = delete_local_blacklist(
            name,
            source_sha,
            binary_sha,
            confirm_configured=confirm_configured,
        )

        if not isinstance(result, dict):

            raise RuntimeError(
                "Resposta de exclusao invalida."
            )

        result["retry_allowed"] = False

        if result.get("ok") is not True:

            if delete_pending_transaction(
                DELETE_JOURNAL_DIR
            ):
                result["recovery_required"] = True

        return result

    except LockBusyError:
        return lock_busy_result()

    except Exception:

        return rejection(
            "Resultado administrativo nao confirmado.",
            category=name,
            status_uncertain=True,
            recovery_required=True,
        )


def handle_client(connection):
    try:
        _handle_client(connection)
    except LockBusyError:
        send_response(connection, lock_busy_result())


def _handle_client(connection):
    """
    Recebe uma requisicao e verifica o UID
    do processo que abriu a conexao.
    """

    connection.settimeout(40)

    credentials = connection.getsockopt(
        socket.SOL_SOCKET,
        socket.SO_PEERCRED,
        struct.calcsize("3i"),
    )

    pid, uid, gid = struct.unpack(
        "3i",
        credentials,
    )

    allowed_uid = pwd.getpwnam(
        WEB_USER
    ).pw_uid

    if uid != allowed_uid:
        send_response(
            connection,
            {
                "ok": False,
                "error": "Acesso negado.",
            },
        )
        return

    with connection.makefile("rb") as reader:
        request_bytes = reader.readline(
            MAX_REQUEST_SIZE + 1
        )

    if (
        not request_bytes
        or len(request_bytes) > MAX_REQUEST_SIZE
        or not request_bytes.endswith(b"\n")
    ):
        send_response(
            connection,
            {
                "ok": False,
                "error": "Requisicao invalida.",
            },
        )
        return

    try:
        request = json.loads(
            request_bytes.decode("utf-8")
        )

    except (UnicodeError, ValueError):
        send_response(
            connection,
            {
                "ok": False,
                "error": "JSON invalido.",
            },
        )
        return

    if not isinstance(request, dict):
        send_response(
            connection,
            {
                "ok": False,
                "error": "Formato invalido.",
            },
        )
        return

    action = request.get("action")

    # ========================================================
    # PING
    # ========================================================

    if action == "ping":

        if set(request) != {"action"}:
            send_response(
                connection,
                {
                    "ok": False,
                    "error": "Campos invalidos.",
                },
            )
            return

        response = {
            "ok": True,
            "service": "proxy-ufdb-admin",
        }

    # ========================================================
    # VALIDATE
    # ========================================================

    elif action == "validate":

        if set(request) != {
            "action",
            "content",
        }:
            response = {
                "ok": False,
                "error": "Campos invalidos.",
            }

        else:
            response = validate_ufdb_config(
                request["content"]
            )

    # ========================================================
    # SAVE
    # ========================================================

    elif action == "save":

        if set(request) != {
            "action",
            "content",
            "expected_sha256",
        }:
            response = {
                "ok": False,
                "error": "Campos invalidos.",
            }

        elif not UFDB_SAVE_ENABLED:
            response = {
                "ok": False,
                "saved": False,
                "error": "Gravacao ufdbGuard desabilitada.",
            }

        else:
            response = save_ufdb_config(
                request["content"],
                request["expected_sha256"],
                validate_ufdb_config,
            )

    # ========================================================
    # APPLY
    # ========================================================

    elif action == "rollback_status" and set(request) == {"action"}:
        with exclusive_lock():
            response = ROLLBACK.status(read_snapshot()[0])

    elif action == "rollback" and set(request) == {"action", "expected_sha256", "previous_sha256"} and isinstance(request["previous_sha256"], str):
        if not UFDB_SAVE_ENABLED:
            response = {"ok": False, "saved": False, "error": "Gravacao ufdbGuard desabilitada."}
        else:
            response = save_ufdb_config(None, request["expected_sha256"], validate_ufdb_config,
                                        rollback_sha256=request["previous_sha256"])

    elif action == "apply":

        if set(request) != {
            "action",
            "expected_sha256",
        }:
            response = {
                "ok": False,
                "applied": False,
                "error": "Campos invalidos.",
            }

        elif not UFDB_APPLY_ENABLED:
            response = {
                "ok": False,
                "applied": False,
                "error": "Reload ufdbGuard desabilitado.",
            }

        else:
            response = apply_ufdb_config(
                request["expected_sha256"],
                validate_ufdb_config,
            )

    # ========================================================
    # BLACKLIST UPDATE
    # ========================================================

    elif action == "blacklist_update":

        if set(request) != {
            "action",
            "name",
            "content",
            "expected_sha256",
        }:
            response = {
                "ok": False,
                "saved": False,
                "applied": False,
                "error": "Campos invalidos.",
            }

        elif not BLACKLIST_UPDATE_ENABLED:
            response = {
                "ok": False,
                "saved": False,
                "applied": False,
                "error": "Atualizacao de Blacklists desabilitada.",
            }

        else:
            response = update_existing_blacklist(
                request["name"],
                request["content"],
                request["expected_sha256"],
            )

    # ========================================================
    # BLACKLIST CREATE
    # ========================================================

    elif action == "blacklist_delete":

        send_response(
            connection,
            dispatch_blacklist_delete(request),
        )

        return

    elif action == "blacklist_create":

        if set(request) != {
            "action",
            "name",
            "content",
        }:
            response = {
                "ok": False,
                "created": False,
                "applied": False,
                "error": "Campos invalidos.",
            }

        elif (
            not isinstance(request["name"], str)
            or not isinstance(request["content"], str)
        ):
            response = {
                "ok": False,
                "created": False,
                "applied": False,
                "error": "Tipos de campos invalidos.",
            }

        elif not BLACKLIST_CREATE_ENABLED:
            response = {
                "ok": False,
                "created": False,
                "applied": False,
                "error": "Criacao de Blacklists desabilitada.",
            }

        else:
            response = create_local_blacklist(
                request["name"],
                request["content"],
            )

    # ========================================================
    # BLACKLIST LOCAL UPDATE
    # ========================================================

    elif action == "blacklist_local_update":

        if set(request) != {
            "action",
            "name",
            "content",
            "expected_sha256",
        }:
            response = {
                "ok": False,
                "saved": False,
                "applied": False,
                "error": "Campos invalidos.",
            }

        elif not all(
            isinstance(request[field], str)
            for field in (
                "name",
                "content",
                "expected_sha256",
            )
        ):
            response = {
                "ok": False,
                "saved": False,
                "applied": False,
                "error": "Tipos de campos invalidos.",
            }

        elif not BLACKLIST_LOCAL_UPDATE_ENABLED:
            response = {
                "ok": False,
                "saved": False,
                "applied": False,
                "error": "Atualizacao local desabilitada.",
            }

        else:
            response = update_local_blacklist(
                request["name"],
                request["content"],
                request["expected_sha256"],
            )

    # ========================================================
    # OPERACOES NAO AUTORIZADAS
    # ========================================================

    else:
        response = {
            "ok": False,
            "error": "Operacao nao autorizada.",
        }

    send_response(
        connection,
        response,
    )


# ============================================================
# SERVIDOR
# ============================================================

def main():
    """
    Recebe o socket Unix disponibilizado
    pelo systemd no descritor 3.
    """

    server = socket.socket(
        fileno=3
    )

    logger.info(
        "Auxiliar administrativo ufdbGuard iniciado."
    )

    while True:
        connection, _ = server.accept()

        with connection:
            try:
                handle_client(connection)

            except Exception:
                logger.exception(
                    "Falha ao processar requisicao administrativa."
                )

                try:
                    send_response(
                        connection,
                        {
                            "ok": False,
                            "error": "Erro interno.",
                            "status_uncertain": True,
                            "retry_allowed": False,
                        },
                    )

                except OSError:
                    pass


if __name__ == "__main__":
    main()
