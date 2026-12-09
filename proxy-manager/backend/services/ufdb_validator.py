"""
proxy manager
Interpretacao dos resultados de ufdbguardd -C verify.

A versao 1.35.8 pode retornar exit code 0
mesmo quando existem erros de sintaxe.
"""

import re


KNOWN_CHECKED_ERROR = (
    "UFDBloadDatabase: "
    "/var/ufdbguard/blacklists/checked/"
    "domains.ufdb[.ufdb] does not exist"
)


def analyze_ufdb_validation(output: str, exit_code: int) -> dict:
    """
    Analisa stdout e stderr do validador.

    Apenas o erro conhecido da tabela checked
    recebe tratamento excepcional.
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
            errors.append("FATAL ERROR: " + fatal.group(1))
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
                errors.append("ERROR: " + message)

            continue

        warning = re.search(
            r"\bWARNING:\s*(.*)",
            line,
            flags=re.IGNORECASE,
        )

        if warning:
            warnings.append(warning.group(1).strip())

    if exit_code != 0:
        errors.append(
            f"Validador retornou codigo {exit_code}."
        )

    return {
        "ok": True,
        "valid": len(errors) == 0,
        "exit_code": exit_code,
        "errors": errors,
        "warnings": warnings,
        "known_errors": known_errors,
    }
