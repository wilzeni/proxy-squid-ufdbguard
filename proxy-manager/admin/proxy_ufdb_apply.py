"""
proxy manager
Reload controlado do ufdbGuard.

- Confere SHA-256 do arquivo de producao.
- Valida a configuracao antes do reload.
- Impede reload se o arquivo mudar durante a validacao.
- Executa exclusivamente systemctl reload ufdbguard.service.
- Nao altera arquivos e nao executa restart.
"""

import re
import subprocess

from proxy_ufdb_save import (
    check_config_directory,
    exclusive_lock,
    file_hash,
    read_snapshot,
    same_version,
)


SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")

SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "ufdbguard.service"

STATUS_TIMEOUT = 5
RELOAD_TIMEOUT = 20


def rejected(message, **details):
    return {
        "ok": False,
        "applied": False,
        "error": message,
        **details,
    }


def service_active():
    """
    Consulta exclusivamente o status do ufdbGuard.
    """
    result = subprocess.run(
        [SYSTEMCTL, "is-active", "--quiet", SERVICE],
        capture_output=True,
        text=True,
        timeout=STATUS_TIMEOUT,
        check=False,
    )

    return result.returncode == 0


def apply_ufdb_config(expected_sha256, validator):
    """
    Recarrega a configuracao quando sua versao
    e a validacao forem confirmadas.
    """

    if (
        not isinstance(expected_sha256, str)
        or not SHA256_PATTERN.fullmatch(expected_sha256)
    ):
        return rejected("SHA-256 invalido.")

    with exclusive_lock():
        # Impedir alteracoes enquanto uma transacao
        # de blacklist exigir recuperacao.
        from proxy_ufdb_blacklist_journal import pending_transaction

        try:
            journal_pending = pending_transaction(
                "/var/lib/proxy-ufdb-admin"
            )
        except (OSError, ValueError):
            return {
                "ok": False,
                "saved": False,
                "applied": False,
                "recovery_required": True,
                "error": "Nao foi possivel verificar o journal.",
            }

        if journal_pending:
            return {
                "ok": False,
                "saved": False,
                "applied": False,
                "recovery_required": True,
                "error": (
                    "Transacao de blacklist pendente. "
                    "Operacao bloqueada ate recuperacao."
                ),
            }

        check_config_directory()

        original, version = read_snapshot()
        current_sha256 = file_hash(original)

        if current_sha256 != expected_sha256:
            return rejected(
                "O ufdbGuard.conf mudou desde a gravacao.",
                conflict=True,
            )

        try:
            content = original.decode("utf-8")
        except UnicodeError:
            return rejected(
                "Configuracao de producao nao e UTF-8."
            )

        from proxy_ufdb_blacklist_update import (
            require_configured_tables,
            verify_configured_content,
            recheck_configured_content,
        )

        try:
            require_configured_tables(original)
            integrity_token = verify_configured_content(original)

        except (OSError, ValueError) as error:
            return rejected(str(error))

        validation = validator(content)

        if (
            not isinstance(validation, dict)
            or validation.get("ok") is not True
            or validation.get("valid") is not True
        ):
            return rejected(
                "Configuracao rejeitada pelo validador.",
                validation=validation,
            )

        # Confirma que a configuracao nao mudou
        # enquanto estava sendo validada.
        check_config_directory()

        current, current_version = read_snapshot()

        if (
            not same_version(version, current_version)
            or current != original
        ):
            return rejected(
                "O arquivo mudou durante a validacao.",
                conflict=True,
            )

        try:
            if not service_active():
                return rejected(
                    "O ufdbGuard nao esta ativo. "
                    "Reload cancelado."
                )

            # Recheck after status lookup and native validation, before HUP.
            latest, latest_version = read_snapshot()
            if latest != original or not same_version(version, latest_version):
                return rejected("Configuracao mudou antes do reload.", conflict=True)
            try:
                recheck_configured_content(original, integrity_token)
            except (OSError, ValueError) as error:
                return rejected(str(error), conflict=True)
            result = subprocess.run(
                [SYSTEMCTL, "reload", SERVICE],
                capture_output=True,
                text=True,
                timeout=RELOAD_TIMEOUT,
                check=False,
            )

        except subprocess.TimeoutExpired:
            return rejected(
                "O comando de reload excedeu o tempo limite. "
                "Verifique o estado do servico.",
                status_uncertain=True,
            )

        except OSError:
            return rejected(
                "Falha ao executar systemctl."
            )

        if result.returncode != 0:
            message = (
                result.stderr.strip()
                or result.stdout.strip()
                or "Falha desconhecida."
            )

            return rejected(
                "Reload nao confirmado: " + message[:1000]
            )

        try:
            active = service_active()
        except (subprocess.TimeoutExpired, OSError):
            return rejected(
                "Reload executado, mas nao foi possivel "
                "confirmar o estado do servico.",
                status_uncertain=True,
            )

        if not active:
            return rejected(
                "O ufdbGuard nao esta ativo apos o reload."
            )

        return {
            "ok": True,
            "applied": True,
            "sha256": current_sha256,
            "message": (
                "Comando de reload concluido. "
                "Servico permanece ativo."
            ),
            "warnings": validation.get("warnings", []),
            "known_errors": validation.get(
                "known_errors", []
            ),
        }
