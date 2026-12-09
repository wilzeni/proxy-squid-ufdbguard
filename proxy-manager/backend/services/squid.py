
"""
Coleta de métricas do Squid para o proxy manager.
"""

import re
import subprocess
import threading
import time

from pathlib import Path


SQUIDCLIENT = "/usr/bin/squidclient"
ACCESS_LOG = Path("/var/log/squid/access.log")

WINDOW_SECONDS = 300
CACHE_SECONDS = 15
READ_CHUNK_SIZE = 64 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024

_cache_lock = threading.Lock()
_cache_time = 0.0
_cache_data = None


def query_cache_manager(report):
    """Consulta um relatório do Cache Manager do Squid."""

    result = subprocess.run(
        [
            SQUIDCLIENT,
            "-h", "127.0.0.1",
            "-p", "3128",
            f"mgr:{report}",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Falha ao consultar mgr:{report}"
        )

    if not re.match(
        r"^HTTP/\d(?:\.\d)? 200\b",
        result.stdout,
    ):
        raise RuntimeError(
            f"Cache Manager recusou mgr:{report}"
        )

    return result.stdout


def parse_helpers(report):
    """Extrai os dados dos processos auxiliares."""

    match = re.search(
        r"number active:\s*(\d+)\s+of\s+(\d+)"
        r"\s+\((\d+)\s+shutting down\)",
        report,
        re.IGNORECASE,
    )

    queue = re.search(
        r"queue length:\s*(\d+)",
        report,
        re.IGNORECASE,
    )

    if not match or not queue:
        raise ValueError(
            "Formato de estatísticas dos helpers inesperado"
        )

    return {
        "active": int(match.group(1)),
        "maximum": int(match.group(2)),
        "shutting_down": int(match.group(3)),
        "queue": int(queue.group(1)),
    }


def parse_file_descriptors(report):
    """Extrai os descritores utilizados e disponíveis."""

    maximum = re.search(
        r"Maximum number of file descriptors:\s*(\d+)",
        report,
        re.IGNORECASE,
    )

    used = re.search(
        r"Number of file desc currently in use:\s*(\d+)",
        report,
        re.IGNORECASE,
    )

    if not maximum or not used:
        raise ValueError(
            "Formato de descritores inesperado"
        )

    return {
        "used": int(used.group(1)),
        "maximum": int(maximum.group(1)),
    }


def count_recent_client_ips():
    """
    Conta IPs distintos nos últimos cinco minutos.

    Lê o access.log de trás para frente, em blocos.
    Para ao encontrar um registro anterior à janela.
    """

    cutoff = time.time() - WINDOW_SECONDS
    clients = set()
    bytes_read = 0
    pending = b""

    with ACCESS_LOG.open("rb") as logfile:
        logfile.seek(0, 2)
        position = logfile.tell()

        while position > 0 and bytes_read < MAX_LOG_BYTES:
            chunk_size = min(
                READ_CHUNK_SIZE,
                position,
                MAX_LOG_BYTES - bytes_read,
            )

            position -= chunk_size
            logfile.seek(position)

            chunk = logfile.read(chunk_size)
            bytes_read += len(chunk)

            lines = (chunk + pending).split(b"\n")
            pending = lines[0]

            for line in reversed(lines[1:]):
                fields = line.split(None, 3)

                if len(fields) < 3:
                    continue

                try:
                    timestamp = float(fields[0])
                except ValueError:
                    continue

                if timestamp < cutoff:
                    return {
                        "count": len(clients),
                        "complete": True,
                    }

                clients.add(
                    fields[2].decode(
                        "ascii",
                        errors="replace",
                    )
                )

        if position == 0 and pending:
            fields = pending.split(None, 3)

            if len(fields) >= 3:
                try:
                    timestamp = float(fields[0])
                except ValueError:
                    timestamp = 0

                if timestamp >= cutoff:
                    clients.add(
                        fields[2].decode(
                            "ascii",
                            errors="replace",
                        )
                    )

    return {
        "count": len(clients),
        "complete": position == 0,
    }


def collect_metrics():
    """Agrupa as métricas, isolando falhas por indicador."""

    data = {
        "kerberos": None,
        "redirectors": None,
        "file_descriptors": None,
        "active_clients_5m": None,
        "errors": {},
        "collected_at": int(time.time()),
    }

    reports = (
        (
            "kerberos",
            "negotiateauthenticator",
            parse_helpers,
        ),
        (
            "redirectors",
            "redirector",
            parse_helpers,
        ),
        (
            "file_descriptors",
            "info",
            parse_file_descriptors,
        ),
    )

    for name, report, parser in reports:
        try:
            data[name] = parser(
                query_cache_manager(report)
            )
        except (
            OSError,
            ValueError,
            RuntimeError,
            subprocess.TimeoutExpired,
        ):
            data["errors"][name] = (
                "Não foi possível consultar o Squid"
            )

    try:
        data["active_clients_5m"] = (
            count_recent_client_ips()
        )
    except (OSError, ValueError):
        data["errors"]["active_clients_5m"] = (
            "Não foi possível consultar o access.log"
        )

    return data


def get_metrics():
    """Retorna métricas com cache de 15 segundos."""

    global _cache_time, _cache_data

    with _cache_lock:
        now = time.monotonic()

        if (
            _cache_data is not None
            and now - _cache_time < CACHE_SECONDS
        ):
            return _cache_data

        data = collect_metrics()

        _cache_data = data
        _cache_time = time.monotonic()

        return data
