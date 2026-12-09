"""
proxy manager
Executor de validacao da configuracao do ufdbGuard.

Executa ufdbguardd -C verify em uma copia temporaria
da configuracao, utilizando o usuario ufdb.

Destinado ao futuro auxiliar administrativo privilegiado.
Nao deve receber acesso direto por uma rota HTTP.
"""

import os
import pwd
import subprocess
import tempfile

from pathlib import Path

from backend.services.ufdb_validator import (
    analyze_ufdb_validation,
)


UFDB_BINARY = "/usr/local/ufdbguard/bin/ufdbguardd"

KERBEROS_CACHE = "FILE:/run/ufdb-kerberos/krb5cc"

MAX_CONFIG_SIZE = 256 * 1024
MAX_OUTPUT_SIZE = 128 * 1024
VERIFY_TIMEOUT = 30


def validate_ufdb_config(content: str) -> dict:
    """
    Valida uma configuracao proposta sem modificar
    o arquivo de producao.

    Requer execucao pelo auxiliar privilegiado
    para preparar o arquivo temporario e executar
    o validador com a identidade do usuario ufdb.
    """

    if not isinstance(content, str):
        return {
            "ok": True,
            "valid": False,
            "errors": ["O conteudo deve ser texto."],
            "warnings": [],
            "known_errors": [],
        }

    try:
        encoded = content.encode("utf-8")

    except UnicodeError:
        return {
            "ok": True,
            "valid": False,
            "errors": ["Conteudo UTF-8 invalido."],
            "warnings": [],
            "known_errors": [],
        }

    if (
        not encoded
        or len(encoded) > MAX_CONFIG_SIZE
        or b"\x00" in encoded
    ):
        return {
            "ok": True,
            "valid": False,
            "errors": ["Conteudo vazio, invalido ou muito grande."],
            "warnings": [],
            "known_errors": [],
        }

    ufdb_user = pwd.getpwnam("ufdb")

    uid = ufdb_user.pw_uid
    gid = ufdb_user.pw_gid

    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "KRB5CCNAME": KERBEROS_CACHE,
    }

    with tempfile.TemporaryDirectory(
        prefix="proxy-ufdb-verify-",
    ) as directory:

        # Permite somente a root e ao grupo ufdb
        # acessar o diretorio temporario.
        os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)

        config_path = Path(directory) / "ufdbGuard.conf"

        fd = os.open(
            config_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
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
            return {
                "ok": True,
                "valid": False,
                "errors": [
                    "A validacao excedeu o tempo limite."
                ],
                "warnings": [],
                "known_errors": [],
            }

        except OSError:
            return {
                "ok": True,
                "valid": False,
                "errors": [
                    "Nao foi possivel executar o validador."
                ],
                "warnings": [],
                "known_errors": [],
            }

        output = result.stdout + "\n" + result.stderr

        if len(output.encode("utf-8")) > MAX_OUTPUT_SIZE:
            return {
                "ok": True,
                "valid": False,
                "errors": [
                    "A saida da validacao excedeu o limite."
                ],
                "warnings": [],
                "known_errors": [],
            }

        analysis = analyze_ufdb_validation(
            output,
            result.returncode,
        )

        # Nao aceitar uma execucao silenciosa que nao
        # confirmou ter lido um arquivo de configuracao.
        if "configuration file:" not in output.lower():
            analysis["valid"] = False
            analysis["errors"].append(
                "O validador nao confirmou a leitura "
                "do arquivo de configuracao."
            )

        return analysis
