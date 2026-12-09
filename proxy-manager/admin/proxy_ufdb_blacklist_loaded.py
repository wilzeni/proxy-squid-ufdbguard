"""proxy manager - evidencia de categorias carregadas."""

import os
import re
import stat
import hashlib
import subprocess

from datetime import datetime

from proxy_ufdb_save import (
    read_snapshot,
    same_version,
)

from proxy_ufdb_blacklist_update import (
    _expected_reload_categories,
    UID,
)

from proxy_ufdb_blacklist_reload import (
    HUP,
    RELOADING,
    RELOADED,
    LOADED,
    LOG_PATTERN,
    TABLE_PATTERN,
    KNOWN_WARNINGS,
)


LOG_PATH = "/var/ufdbguard/logs/ufdbguardd.log"

CONFIG_MESSAGE = (
    "configuration file: "
    "/usr/local/ufdbguard/etc/ufdbGuard.conf"
)

DUMP_BEGIN = "===== new configuration ====="
DUMP_END = "===== end new configuration ====="

DUMP_TABLE_PATTERN = re.compile(
    r'^domainlist[ \t]+'
    r'"/var/ufdbguard/blacklists/'
    r'([A-Za-z0-9_-]+)/domains"$'
)

MAX_SCAN = 640 * 1024 * 1024
MAX_LINE = 65536


class LoadedEvidence:

    def __init__(self, pid, process_start):

        self.pid = int(pid)
        self.process_start = process_start

        self.reset()

    def reset(self):

        self.phase = 0
        self.invalid = False

        self.hup_time = None
        self.config_seen = False

        self.tables = set()
        self.dump_tables = set()

        self.database_ok = False
        self.configuration_ok = False

    def advance(self, expected, new):

        if self.phase != expected:
            self.invalid = True
        else:
            self.phase = new

    def feed(self, line):

        match = LOG_PATTERN.fullmatch(
            line.rstrip("\n")
        )

        if not match:
            return

        pid, message = match.groups()

        if int(pid) != self.pid:
            return

        message = message.strip()

        if message.startswith(("PASS ", "BLOCK ")):
            return

        if message == HUP:

            self.reset()

            self.hup_time = datetime.strptime(
                line[:19],
                "%Y-%m-%d %H:%M:%S",
            )

            if (
                self.hup_time < self.process_start
                or self.hup_time > datetime.now()
            ):
                self.invalid = True

            self.phase = 1
            return

        if self.invalid:
            return

        if message in KNOWN_WARNINGS:
            return

        if (
            1 <= self.phase <= 5
            and re.search(
                r"\bFATAL ERROR\b|\bERROR:",
                message,
                re.IGNORECASE,
            )
        ):
            self.invalid = True
            return

        if message == RELOADING:
            self.advance(1, 2)
            return

        if message == CONFIG_MESSAGE:

            if self.phase != 2:
                self.invalid = True
            else:
                self.config_seen = True

            return

        if message.startswith("configuration file:"):

            self.invalid = True
            return

        if message == (
            "reading configuration file and database ..."
        ):

            if self.phase != 2:
                self.invalid = True

            return

        if message.startswith("loading URL table from "):

            table = TABLE_PATTERN.fullmatch(message)

            if (
                self.phase != 2
                or not self.config_seen
                or table is None
                or table.group(1) in self.tables
            ):
                self.invalid = True
                return

            self.tables.add(table.group(1))
            return

        if message == LOADED:
            self.advance(2, 3)
            return

        if message == DUMP_BEGIN:
            self.advance(3, 4)
            return

        if re.match(r"^domainlist[ \t]+", message):

            table = DUMP_TABLE_PATTERN.fullmatch(message)

            if (
                self.phase != 4
                or table is None
                or table.group(1) in self.dump_tables
            ):
                self.invalid = True
                return

            self.dump_tables.add(table.group(1))
            return

        if message.startswith("database status:"):

            if self.phase == 4:
                self.database_ok = (
                    message == "database status: up to date"
                )

            return

        if message.startswith("configuration status:"):

            if self.phase == 4:
                self.configuration_ok = (
                    message == "configuration status: ok"
                )

            return

        if message == DUMP_END:
            self.advance(4, 5)
            return

        if message == RELOADED:
            self.advance(5, 6)
            return

        if message.startswith(
            "Changing daemon status to "
        ):
            self.invalid = True

    @property
    def confirmed(self):

        return (
            not self.invalid
            and self.phase == 6
            and self.config_seen
            and bool(self.tables)
            and self.tables == self.dump_tables
            and self.database_ok
            and self.configuration_ok
        )


def daemon_identity():

    result = subprocess.run(
        [
            "/usr/bin/systemctl",
            "show",
            "--no-pager",
            "-p", "MainPID",
            "-p", "InvocationID",
            "-p", "ActiveState",
            "-p", "ExecMainStartTimestamp",
            "ufdbguard.service",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
        env={
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
        },
    )

    fields = dict(
        line.split("=", 1)
        for line in result.stdout.splitlines()
        if "=" in line
    )

    pid = int(fields["MainPID"])

    if (
        pid <= 0
        or fields["ActiveState"] != "active"
        or not fields.get("InvocationID")
    ):
        raise RuntimeError(
            "Estado do ufdbGuard indisponivel."
        )

    timestamp = re.search(
        r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}",
        fields["ExecMainStartTimestamp"],
    )

    if timestamp is None:
        raise RuntimeError(
            "Inicio do daemon nao identificado."
        )

    started = datetime.strptime(
        timestamp.group(),
        "%Y-%m-%d %H:%M:%S",
    )

    return pid, fields["InvocationID"], started


def confirm_loaded_categories():
    """
    Confirma as categorias pelo ultimo reload completo.

    Nao executa reload.
    Nao modifica configuracoes.
    """

    config, config_info = read_snapshot()

    expected = _expected_reload_categories(config)

    identity = daemon_identity()

    evidence = LoadedEvidence(
        identity[0],
        identity[2],
    )

    fd = os.open(
        LOG_PATH,
        os.O_RDONLY |
        os.O_NOFOLLOW |
        os.O_NONBLOCK |
        os.O_CLOEXEC,
    )

    with os.fdopen(fd, "rb") as handle:

        initial = os.fstat(handle.fileno())

        if (
            not stat.S_ISREG(initial.st_mode)
            or initial.st_uid != UID
            or initial.st_mode & 0o022
            or initial.st_size > MAX_SCAN
        ):
            raise RuntimeError(
                "Arquivo de log inseguro ou muito grande."
            )

        total = 0

        pid_marker = (
            f"[{identity[0]}]".encode("ascii")
        )

        while True:

            line = handle.readline(MAX_LINE + 1)

            if not line:
                break

            total += len(line)

            if total > MAX_SCAN:
                raise RuntimeError(
                    "Limite de leitura do log excedido."
                )

            if (
                len(line) > MAX_LINE
                or not line.endswith(b"\n")
            ):
                raise RuntimeError(
                    "Linha incompleta ou excessivamente longa."
                )

            if pid_marker not in line[:64]:
                continue

            if b"] PASS " in line or b"] BLOCK " in line:
                continue

            evidence.feed(
                line.decode("utf-8", errors="replace")
            )

        final = os.fstat(handle.fileno())

        current = os.stat(
            LOG_PATH,
            follow_symlinks=False,
        )

        if (
            (initial.st_dev, initial.st_ino)
                != (current.st_dev, current.st_ino)
            or final.st_size != total
            or current.st_size != total
        ):
            raise RuntimeError(
                "Log alterado ou rotacionado durante leitura."
            )

    if daemon_identity() != identity:
        raise RuntimeError(
            "Identidade do daemon alterada."
        )

    current_config, current_info = read_snapshot()

    if (
        current_config != config
        or not same_version(config_info, current_info)
    ):
        raise RuntimeError(
            "Configuracao alterada durante verificacao."
        )

    if not evidence.confirmed:
        raise RuntimeError(
            "Ultimo carregamento nao comprovado."
        )

    if evidence.tables != expected:
        raise RuntimeError(
            "Categorias carregadas divergem da configuracao."
        )

    return {
        "confirmed": True,
        "pid": identity[0],
        "invocation_id": identity[1],
        "categories": sorted(evidence.tables),
        "reload_started": evidence.hup_time.isoformat(),
        "config_sha256": hashlib.sha256(config).hexdigest(),
        "scanned_bytes": total,
    }
