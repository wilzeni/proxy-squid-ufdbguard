"""proxy manager - verificacao de reload do ufdbGuard."""

import re


HUP = (
    "===== HUP signal received to reload "
    "the configuration and database ====="
)

RELOADING = 'Changing daemon status to "reloading"'
RELOADED = 'Changing daemon status to "reloaded"'

LOADED = (
    "the new configuration and database "
    "are loaded for ufdbguardd 1.35.8"
)

LOG_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2} "
    r"\[(\d+)\]\s+(.*)$"
)

TABLE_PATTERN = re.compile(
    r'^loading URL table from '
    r'"/var/ufdbguard/blacklists/'
    r'([A-Za-z0-9_-]+)/domains"$'
)


KNOWN_WARNINGS = frozenset({
    "ERROR: UFDBloadDatabase: "
    "/var/ufdbguard/blacklists/checked/domains.ufdb[.ufdb] "
    "does not exist",

    "ERROR: UFDBreadLicenseStatus: cannot open license "
    "status file '/var/ufdbguard/blacklists/license-status'  "
    "errno 2 No such file or directory",
})


class ReloadEvidence:
    """Identifica a sequencia de carregamento de um reload."""

    def __init__(self, pid, expected_categories):
        self.pid = int(pid)
        self.expected = set(expected_categories)

        if not self.expected:
            raise ValueError("Categorias esperadas ausentes.")

        self.started = False
        self.reloading = False
        self.loaded = False
        self.reloaded = False
        self.tables = set()
        self.errors = []
        self.warnings = []

    def feed(self, line):
        match = LOG_PATTERN.fullmatch(line.rstrip("\n"))

        if not match:
            return

        pid, message = match.groups()

        if int(pid) != self.pid:
            return

        message = message.strip()

        if message.startswith(("PASS ", "BLOCK ")):
            return

        if message == HUP:
            if self.started:
                self.errors.append(
                    "Novo HUP recebido durante a verificacao."
                )
                return

            self.started = True
            return

        if not self.started:
            return

        if message in KNOWN_WARNINGS:
            self.warnings.append(message)
            return

        if re.search(
            r"\bFATAL ERROR\b|\bERROR:",
            message,
            re.IGNORECASE,
        ):
            self.errors.append(message[:300])
            return

        if message == RELOADING:
            self.reloading = True
            return

        table = TABLE_PATTERN.fullmatch(message)

        if table and self.reloading:
            self.tables.add(table.group(1))
            return

        if message == LOADED and self.reloading:
            self.loaded = True
            return

        if message == RELOADED and self.loaded:
            self.reloaded = True

    @property
    def missing(self):
        return sorted(self.expected - self.tables)

    @property
    def confirmed(self):
        return (
            self.started
            and self.reloading
            and self.loaded
            and self.reloaded
            and not self.missing
            and not self.errors
        )

    def summary(self):
        return {
            "started": self.started,
            "reloading": self.reloading,
            "loaded": self.loaded,
            "reloaded": self.reloaded,
            "expected_tables": len(self.expected),
            "observed_tables": len(
                self.tables & self.expected
            ),
            "missing_tables": self.missing,
            "errors": self.errors,
            "warnings": self.warnings,
            "confirmed": self.confirmed,
        }


def observe_reload(
    log_path,
    log_uid,
    pid,
    categories,
    request_reload,
    check_health,
    timeout=20,
):
    """Confirma um reload pelos eventos novos do daemon."""

    import os
    import stat
    import time

    evidence = ReloadEvidence(pid, categories)

    fd = os.open(
        log_path,
        os.O_RDONLY |
        os.O_NOFOLLOW |
        os.O_NONBLOCK |
        os.O_CLOEXEC,
    )

    try:
        initial = os.fstat(fd)

        if (
            not stat.S_ISREG(initial.st_mode)
            or initial.st_uid != log_uid
            or initial.st_mode & 0o022
        ):
            raise RuntimeError(
                "Arquivo de log inseguro."
            )

        if not check_health():
            raise RuntimeError(
                "Servicos indisponiveis antes do reload."
            )

        position = os.lseek(fd, 0, os.SEEK_END)
        identity = (initial.st_dev, initial.st_ino)

        deadline = time.monotonic() + timeout

        request_reload()

        pending = b""
        received = 0

        while time.monotonic() < deadline:

            current = os.stat(
                log_path,
                follow_symlinks=False,
            )

            if (
                (current.st_dev, current.st_ino) != identity
                or current.st_size < position
            ):
                raise RuntimeError(
                    "Log rotacionado ou truncado durante reload."
                )

            chunk = os.read(fd, 65536)

            if chunk:
                position += len(chunk)
                received += len(chunk)

                if received > 4194304:
                    raise RuntimeError(
                        "Limite de leitura do log excedido."
                    )

                pending += chunk

                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)

                    evidence.feed(
                        line.decode(
                            "utf-8",
                            errors="replace",
                        )
                    )

                if len(pending) > 65536:
                    raise RuntimeError(
                        "Linha de log excessivamente longa."
                    )

                if evidence.errors:
                    raise RuntimeError(
                        "Erro durante carregamento: "
                        + "; ".join(evidence.errors)[:500]
                    )

            if evidence.confirmed:

                if not check_health():
                    raise RuntimeError(
                        "Servicos indisponiveis apos reload."
                    )

                final = os.stat(
                    log_path,
                    follow_symlinks=False,
                )

                if (
                    (final.st_dev, final.st_ino) != identity
                    or final.st_size < position
                ):
                    raise RuntimeError(
                        "Log alterado durante verificacao."
                    )

                return evidence.summary()

            time.sleep(0.1)

        raise RuntimeError(
            "Timeout aguardando confirmacao do reload."
            " Tabelas ausentes: "
            + ", ".join(evidence.missing)
        )

    finally:
        os.close(fd)
