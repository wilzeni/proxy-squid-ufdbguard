"""proxy manager — transacao administrativa de blacklist EXISTENTE.

IMPORTANTE: nao conectar a rotas HTTP nem executar contra producao ate
validacao, auditoria e permissao de escrita controlada no systemd.
Usar apenas com o flock administrativo; journal persistente obrigatorio.
"""

import hashlib
import os
import stat
import subprocess
import tempfile
from pathlib import Path

from proxy_ufdb_save import exclusive_lock, read_snapshot, same_version
from proxy_ufdb_blacklist_preflight import (
    NAME, SHA, LIMIT, ROOT, UID, GID, permitted_category, read_domains,
)
from proxy_ufdb_blacklist_publish import (
    MAX_BINARY, digest, publish_pair, read_regular, version,
)
from proxy_ufdb_blacklist_journal import (
    pending_transaction, begin_transaction, recover_transaction, clear_transaction,
)

JOURNAL_DIR = Path('/var/lib/proxy-ufdb-admin')
GEN = '/usr/local/bin/ufdbGenTable'
SYSTEMCTL = '/usr/bin/systemctl'
SERVICE = 'ufdbguard.service'
COMPILE_TIMEOUT = 30
RELOAD_TIMEOUT = 20
STATUS_TIMEOUT = 5


def reject(message, **details):
    return {'ok': False, 'saved': False, 'applied': False,
            'error': message, **details}


from proxy_ufdb_blacklist_entries import validate_content as validate_blacklist_entries


def _encode_checked(content):
    if not isinstance(content, str):
        raise ValueError('Conteudo deve ser texto.')
    try:
        encoded = content.encode('utf-8')
    except UnicodeError as exc:
        raise ValueError('Conteudo nao e UTF-8 valido.') from exc
    if (not encoded or len(encoded) > LIMIT or b'\x00' in encoded
            or b'\r' in encoded):
        raise ValueError('Conteudo vazio, invalido ou muito grande.')
    if not any(line.strip() and not line.lstrip().startswith(b'#')
               for line in encoded.splitlines()):
        raise ValueError('A lista deve conter pelo menos um dominio.')
    # Nao confiar apenas no retorno do ufdbGenTable: algumas entradas
    # invalidas podem ser apenas descartadas com aviso.
    if any(b < 32 and b not in (9, 10) for b in encoded):
        raise ValueError('Caracteres de controle nao sao permitidos.')
    validate_blacklist_entries(content)
    return encoded


def _safe_source_and_binary(name, expected_sha):
    current, info = read_domains(name)
    if digest(current) != expected_sha:
        raise ValueError('Conflito: domains foi alterado no servidor.')
    folder = ROOT / name
    fd = os.open(str(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        binary, binary_stat = read_regular(fd, 'domains.ufdb', MAX_BINARY)
        if not binary:
            raise ValueError('Tabela de producao vazia.')
    finally:
        os.close(fd)
    return current, info, binary, binary_stat


def _classify_compiler_output(output, table_name):
    """
    Classifica mensagens conhecidas do ufdbGenTable 1.35.8.

    Falha de forma conservadora diante de mensagens
    desconhecidas, inclusive quando o exit code e zero.
    """

    if not isinstance(output, str):
        raise ValueError("Saida do compilador invalida.")

    if len(output.encode("utf-8", errors="replace")) > 131072:
        raise ValueError(
            "Saida do compilador excedeu o limite permitido."
        )

    accepted = []

    redundant_suffix = (
        " is not added because it was already "
        "matched by a previous URL"
    )

    truncated_prefix = (
        'warning: the tableName is truncated to "'
    )

    for raw in output.splitlines():
        line = raw.strip()

        if not line:
            continue

        if (
            line.startswith("URL ")
            and line.endswith(redundant_suffix)
        ):
            address = line[
                len("URL "):-len(redundant_suffix)
            ]

            if not address or len(address) > 4096:
                raise ValueError(
                    "Aviso de redundancia malformado."
                )

            accepted.append(line)
            continue

        optimization_suffix = " has optimised subdomains or paths"

        if (
            line.startswith("URL ")
            and line.endswith(optimization_suffix)
        ):
            address = line[
                len("URL "):-len(optimization_suffix)
            ]

            if not address or len(address) > 4096:
                raise ValueError(
                    "Aviso de otimizacao malformado."
                )

            validate_blacklist_entries(address)

            accepted.append(line)
            continue

        if (
            line.startswith(truncated_prefix)
            and line.endswith('"')
        ):
            truncated_name = line[
                len(truncated_prefix):-1
            ]

            if (
                len(table_name) > 15
                and truncated_name == table_name[:15]
            ):
                accepted.append(line)
                continue

        raise ValueError(
            "Mensagem nao reconhecida do ufdbGenTable: "
            + line[:300]
        )

    return "\n".join(accepted)[:2000]


def _compile_temp(name, encoded, *, timeout=COMPILE_TIMEOUT):
    """Gera tabela como ufdb fora do caminho de producao."""
    with tempfile.TemporaryDirectory(prefix='proxy-bl-build-') as directory:
        os.chown(directory, 0, GID)
        os.chmod(directory, 0o770)
        source = Path(directory) / 'domains'
        binary = Path(directory) / 'domains.ufdb'
        fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), 0o644)
            os.fchown(out.fileno(), UID, GID)
            out.write(encoded)
            out.flush()
            os.fsync(out.fileno())
        result = subprocess.run(
            [GEN, '-F', '2.2', '-n', '-W', '-t', name, '-d', str(source), '-o', str(binary)],
            user=UID, group=GID, extra_groups=[], umask=0o022,
            capture_output=True, text=True,
            timeout=min(COMPILE_TIMEOUT, timeout), check=False,
        )
        if result.returncode != 0:
            raise ValueError('ufdbGenTable rejeitou a compilacao.')
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            built, info = read_regular(dir_fd, 'domains.ufdb', MAX_BINARY)
        finally:
            os.close(dir_fd)
        if not built or info.st_uid != UID or stat.S_IMODE(info.st_mode) != 0o644:
            raise ValueError('Tabela gerada tem tamanho, dono ou permissao inesperados.')
        # Avisos do compilador nao sao silenciosamente considerados sucesso
        # de todas as entradas. Retornamos uma amostra para revisao.
        warnings = _classify_compiler_output(
            result.stdout + '\n' + result.stderr,
            name,
        )
        return built, warnings


def _service_active():
    result = subprocess.run(
        [SYSTEMCTL, 'is-active', '--quiet', SERVICE],
        capture_output=True, text=True, timeout=STATUS_TIMEOUT, check=False,
    )
    return result.returncode == 0



def _expected_reload_categories(config):
    """Identifica todas as categorias declaradas."""

    import re

    from proxy_ufdb_blacklist_preflight import (
        CATEGORY,
        DOMAINLIST,
    )

    text = config.decode("utf-8")

    if re.search(
        r"(?im)^[ \t]*include\b",
        text,
    ):
        raise ValueError(
            "Configuracao com include nao homologada."
        )

    expected = set()

    matches = list(CATEGORY.finditer(text))

    category_count = len(re.findall(
        r"(?m)^[ \t]*category\b",
        text,
    ))

    domainlist_count = len(re.findall(
        r"(?m)^[ \t]*domainlist\b",
        text,
    ))

    if (
        not matches
        or len(matches) != category_count
        or len(matches) != domainlist_count
    ):
        raise ValueError(
            "Estrutura de categorias nao reconhecida."
        )

    for match in matches:

        name = match.group(1)
        body = match.group(2)

        if not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_-]{0,63}",
            name,
        ):
            raise ValueError(
                "Nome de categoria invalido."
            )

        references = DOMAINLIST.findall(body)

        if references != [f"{name}/domains"]:
            raise ValueError(
                "Domainlist inesperada: " + name
            )

        if name in expected:
            raise ValueError(
                "Categoria duplicada: " + name
            )

        expected.add(name)

    return expected


def verify_configured_content(config):
    import time
    from proxy_ufdb_blacklist_integrity import verify_pairs, BUDGET
    return verify_pairs(ROOT, _expected_reload_categories(config),
                        _compile_temp, _encode_checked, time.monotonic() + BUDGET)


def recheck_configured_content(config, token):
    import time
    from proxy_ufdb_blacklist_integrity import recheck
    recheck(ROOT, _expected_reload_categories(config), token, time.monotonic() + 2.0)


def _reload_and_check():
    import re

    from proxy_ufdb_blacklist_reload import observe_reload

    config, config_info = read_snapshot()

    require_configured_tables(config)
    integrity_token = verify_configured_content(config)

    expected = _expected_reload_categories(config)

    def main_pid():
        result = subprocess.run(
            [
                SYSTEMCTL,
                "show",
                "--value",
                "-p", "MainPID",
                SERVICE,
            ],
            capture_output=True,
            text=True,
            timeout=STATUS_TIMEOUT,
            check=True,
        )

        return int(result.stdout.strip())

    pid = main_pid()

    if pid <= 0:
        raise RuntimeError(
            "PID do ufdbGuard indisponivel."
        )

    def healthy():
        squid = subprocess.run(
            [
                SYSTEMCTL,
                "is-active",
                "--quiet",
                "squid.service",
            ],
            capture_output=True,
            timeout=STATUS_TIMEOUT,
            check=False,
        )

        return (
            squid.returncode == 0
            and _service_active()
            and main_pid() == pid
        )

    def request():
        current, current_info = read_snapshot()
        if current != config or not same_version(config_info, current_info):
            raise ValueError('Configuracao mudou antes do reload.')
        recheck_configured_content(config, integrity_token)
        result = subprocess.run(
            [SYSTEMCTL, "reload", SERVICE],
            capture_output=True,
            text=True,
            timeout=RELOAD_TIMEOUT,
            check=False,
        )

        if result.returncode != 0:
            raise RuntimeError(
                "systemctl reload nao confirmou a operacao."
            )

    return observe_reload(
        "/var/ufdbguard/logs/ufdbguardd.log",
        UID,
        pid,
        expected,
        request,
        healthy,
        timeout=20,
    )
    # SIGHUP bem-sucedido nao prova que todas as categorias foram carregadas.
    # A aplicacao deve manter observabilidade de logs e testar a filtragem.


def update_existing_blacklist(name, content, expected_sha256):
    """Orquestra publicacao e reload com tentativa de recuperacao.

    NUNCA recebe caminho arbitrario. Permite apenas categoria declarada.
    Se o retorno for incerto, a transacao persiste e bloqueia novas escritas.
    """
    if not isinstance(name, str) or not NAME.fullmatch(name):
        return reject('Categoria invalida.')
    if not isinstance(expected_sha256, str) or not SHA.fullmatch(expected_sha256):
        return reject('SHA-256 invalido.')
    try:
        encoded = _encode_checked(content)
    except ValueError as exc:
        return reject(str(exc))

    with exclusive_lock():
        if pending_transaction(JOURNAL_DIR):
            return reject('Transacao anterior pendente. Requer recuperacao antes de nova gravacao.',
                          recovery_required=True)
        try:
            config, config_info = read_snapshot()

            require_configured_tables(config)
            integrity_token = verify_configured_content(config)

            if not permitted_category(config.decode('utf-8'), name):
                return reject('Categoria ausente ou declaracao domainlist nao autorizada.')
            original, source_info, old_binary, old_binary_info = _safe_source_and_binary(name, expected_sha256)
            if encoded == original:
                return {'ok': True, 'saved': False, 'unchanged': True,
                        'applied': False, 'sha256': expected_sha256}
            if not _service_active():
                return reject('ufdbGuard inativo; atualizacao cancelada.')
            compiled, warnings = _compile_temp(name, encoded)
            # Checar versionamento novamente apos uma compilacao potencialmente longa.
            current_config, config_info2 = read_snapshot()
            current, source_info2, binary2, binary_info2 = _safe_source_and_binary(name, expected_sha256)
            if (current_config != config or not same_version(config_info, config_info2)
                    or current != original or not same_version(source_info, source_info2)
                    or binary2 != old_binary or version(binary_info2) != version(old_binary_info)):
                return reject('Arquivos mudaram durante a compilacao.', conflict=True)
            recheck_configured_content(config, integrity_token)
        except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired) as exc:
            return reject(f'Validacao ou compilacao nao concluida: {exc}')

        # Journaling duravel ANTES de qualquer publicacao. Se begin falhar,
        # pode haver journal parcial: preservar e bloquear novas gravacoes.
        try:
            begin_transaction(JOURNAL_DIR, ROOT / name, expected_sha256)
        except Exception:
            return reject('Nao foi possivel preparar journal persistente.',
                          recovery_required=pending_transaction(JOURNAL_DIR))

        reload_started = False

        try:
            published = publish_pair(
                ROOT / name, encoded, compiled, expected_sha256, UID, GID,
            )
            reload_started = True
            reload_evidence = _reload_and_check()
        except Exception as exc:
            if reload_started:
                return {
                    "ok": False,
                    "saved": True,
                    "applied": False,
                    "reload_confirmed": False,
                    "status_uncertain": True,
                    "recovery_required": True,
                    "sha256": digest(encoded),
                    "error": (
                        "Carregamento nao confirmado. "
                        "Journal preservado. "
                        "Nenhum novo reload automatico executado. "
                        + str(exc)[:500]
                    ),
                }

            # Se publicar/recarregar falhar, tentar restaurar a dupla antiga.
            # Sem reload confirmado da versao anterior, MANTER o journal.
            try:
                restored = recover_transaction(JOURNAL_DIR, ROOT)
                _reload_and_check()
                clear_transaction(JOURNAL_DIR)
                return reject('Atualizacao nao aplicada; arquivos anteriores restaurados e reload solicitado.',
                              restored=restored.get('restored') is True)
            except Exception:
                return reject('CRITICO: estado de publicacao/reload incerto. '
                              'Journal preservado; intervenha antes de nova gravacao.',
                              recovery_required=True, status_uncertain=True)

        # Nao reverter arquivos ja aplicados somente por falha na limpeza.
        try:
            clear_transaction(JOURNAL_DIR)
        except Exception:
            return {'ok': False, 'saved': True, 'applied': True,
                    'sha256': digest(encoded), 'recovery_required': True,
                    'error': 'Reload executado, mas journal nao foi limpo; bloqueadas novas atualizacoes.'}

        return {'ok': True, 'saved': True, 'applied': True,
                'sha256': digest(encoded), 'compiled_sha256': digest(compiled),
                'compile_output': warnings, 'category': name,
                'reload_confirmed': True,
                'reload_warnings': reload_evidence["warnings"],
                'message': 'Arquivos publicados; carregamento das tabelas confirmado com Squid e ufdbGuard ativos.'}



def require_configured_tables(config):
    """Bloqueia reload com arquivos configurados ausentes."""

    categories = _expected_reload_categories(config)

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    root_fd = os.open(ROOT, flags)

    try:
        for name in sorted(categories):

            try:
                directory_fd = os.open(
                    name, flags, dir_fd=root_fd
                )

                try:
                    for filename in ("domains", "domains.ufdb"):

                        info = os.stat(
                            filename,
                            dir_fd=directory_fd,
                            follow_symlinks=False,
                        )

                        if (
                            not stat.S_ISREG(info.st_mode)
                            or (
                                filename == "domains.ufdb"
                                and info.st_size == 0
                            )
                        ):
                            raise ValueError(
                                "Arquivo de categoria invalido."
                            )

                finally:
                    os.close(directory_fd)

            except (OSError, ValueError) as error:

                raise ValueError(
                    "Categoria configurada sem arquivos validos: "
                    + name
                    + ". Regularize a configuracao antes do reload."
                ) from error

    finally:
        os.close(root_fd)
