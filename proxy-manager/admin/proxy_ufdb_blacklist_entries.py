"""
proxy manager
Validacao de entradas para arquivos domains.

Nao modifica arquivos.
Nao executa ufdbGenTable nem reload.
"""

import ipaddress
import re

from urllib.parse import urlsplit


MAX_SIZE = 256 * 1024

LABEL = re.compile(
    r"^[A-Za-z0-9]"
    r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)

BAD_PERCENT = re.compile(
    r"%(?![0-9A-Fa-f]{2})"
)


def validate_entry(entry):
    if (
        not entry.isascii()
        or any(char.isspace() for char in entry)
    ):
        raise ValueError(
            "Espacos ou caracteres nao ASCII na entrada."
        )

    if (
        any(char in entry for char in "\\?#")
        or BAD_PERCENT.search(entry)
    ):
        raise ValueError(
            "URL/caminho contem caracteres nao autorizados."
        )

    if entry.lower().startswith(
        ("http://", "https://")
    ):
        target = entry

    elif "://" in entry or entry.startswith("//"):
        raise ValueError(
            "Esquema de URL nao permitido."
        )

    else:
        target = "//" + entry

    try:
        parsed = urlsplit(target)
        host = parsed.hostname
        port = parsed.port

    except ValueError as error:
        raise ValueError(
            "Host ou porta invalidos."
        ) from error

    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(
            "Host ausente ou credenciais nao permitidas."
        )

    if (
        parsed.query
        or parsed.fragment
        or parsed.netloc.endswith(":")
    ):
        raise ValueError(
            "Consulta, fragmento ou porta vazia nao permitidos."
        )

    if "[" in parsed.netloc or "]" in parsed.netloc:
        raise ValueError(
            "Endereco IPv6 ainda nao homologado."
        )

    if port is not None and not 1 <= port <= 65535:
        raise ValueError(
            "Porta fora do intervalo permitido."
        )

    if len(host) > 253:
        raise ValueError(
            "Host excede 253 caracteres."
        )

    try:
        address = ipaddress.ip_address(host)

    except ValueError:
        labels = host.split(".")

        if (
            len(labels) < 2
            or any(
                not LABEL.fullmatch(label)
                for label in labels
            )
            or all(label.isdecimal() for label in labels)
        ):
            raise ValueError(
                "Nome de dominio invalido."
            )

    else:
        if address.version != 4:
            raise ValueError(
                "Apenas IPv4 foi homologado."
            )

    if parsed.path:
        return "url"

    if port is not None:
        return "host_port"

    return "host"


def validate_content(content):
    if not isinstance(content, str):
        raise ValueError(
            "Conteudo deve ser texto."
        )

    try:
        encoded = content.encode("utf-8")

    except UnicodeError as error:
        raise ValueError(
            "UTF-8 invalido."
        ) from error

    if (
        not encoded
        or len(encoded) > MAX_SIZE
        or b"\r" in encoded
        or b"\x00" in encoded
    ):
        raise ValueError(
            "Conteudo vazio, invalido ou muito grande."
        )

    if (
        any(
            byte < 32 and byte not in (9, 10)
            for byte in encoded
        )
        or b"\x7f" in encoded
    ):
        raise ValueError(
            "Caracteres de controle nao permitidos."
        )

    kinds = {
        "host": 0,
        "host_port": 0,
        "url": 0,
    }

    count = 0

    for number, line in enumerate(
        content.split("\n"),
        1,
    ):
        if (
            not line.strip()
            or line.lstrip().startswith("#")
        ):
            continue

        if line != line.strip():
            raise ValueError(
                f"Linha {number}: "
                "espacos externos nao permitidos."
            )

        try:
            kind = validate_entry(line)

        except ValueError as error:
            raise ValueError(
                f"Linha {number}: {error}"
            ) from error

        kinds[kind] += 1
        count += 1

    if count == 0:
        raise ValueError(
            "A lista precisa ter pelo menos uma entrada."
        )

    return {
        "entries": count,
        "formats": kinds,
    }
