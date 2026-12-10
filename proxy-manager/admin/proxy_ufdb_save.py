"""
proxy manager
Gravacao protegida do ufdbGuard.conf.

- Controle de concorrencia com flock.
- Verificacao da versao original por SHA-256.
- Validacao obrigatoria antes de gravar.
- Substituicao atomica.
- Preservacao das permissoes root:root 644.
- Backup de rollback persistente; sem reload automatico.
"""

import contextlib
import fcntl
import hashlib
import os
import re
import stat
import tempfile

from pathlib import Path
from proxy_config_rollback import RollbackStore

from proxy_ufdb_policy import check_ufdb_edit_policy


# ============================================================
# CONFIGURACOES
# ============================================================

CONFIG_PATH = Path(
    "/usr/local/ufdbguard/etc/ufdbGuard.conf"
)

LOCK_PATH = Path(
    "/run/proxy-ufdb-admin/save.lock"
)

ROLLBACK = RollbackStore("/var/lib/proxy-ufdb-admin")
MAX_CONFIG_SIZE = 256 * 1024

SHA256_PATTERN = re.compile(
    r"^[a-f0-9]{64}$"
)


# ============================================================
# INTEGRIDADE
# ============================================================

def file_hash(data):
    return hashlib.sha256(data).hexdigest()


def same_version(a, b):
    return (
        a.st_dev == b.st_dev
        and a.st_ino == b.st_ino
        and a.st_size == b.st_size
        and a.st_mtime_ns == b.st_mtime_ns
        and a.st_ctime_ns == b.st_ctime_ns
    )


def check_config_directory():
    """
    Impede gravacao em diretorios inesperados,
    links simbolicos ou diretorios modificaveis
    por outros usuarios.
    """

    info = os.stat(
        CONFIG_PATH.parent,
        follow_symlinks=False,
    )

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_gid != 0
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        raise ValueError(
            "Diretorio de configuracao inseguro."
        )


def read_snapshot():
    """
    Le o arquivo original sem seguir links
    simbolicos e confirma sua integridade.
    """

    fd = os.open(
        CONFIG_PATH,
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
    )

    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or before.st_gid != 0
            or stat.S_IMODE(before.st_mode) != 0o644
            or before.st_size > MAX_CONFIG_SIZE
        ):
            raise ValueError(
                "Propriedade, permissoes ou tamanho "
                "inesperados no ufdbGuard.conf."
            )

        content = file.read(
            MAX_CONFIG_SIZE + 1
        )

        after = os.fstat(file.fileno())

    if (
        len(content) > MAX_CONFIG_SIZE
        or len(content) != after.st_size
    ):
        raise ValueError(
            "Leitura incompleta ou arquivo muito grande."
        )

    if not same_version(before, after):
        raise ValueError(
            "O arquivo mudou durante a leitura."
        )

    return content, after


# ============================================================
# BLOQUEIO DE GRAVACOES SIMULTANEAS
# ============================================================

@contextlib.contextmanager
def exclusive_lock():
    """
    Impede duas gravacoes simultaneas realizadas
    pelo auxiliar administrativo.
    """

    fd = os.open(
        LOCK_PATH,
        os.O_RDWR
        | os.O_CREAT
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
        0o600,
    )

    with os.fdopen(fd, "rb+") as lock:
        info = os.fstat(lock.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
        ):
            raise ValueError(
                "Arquivo de bloqueio inseguro."
            )

        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX,
        )

        try:
            yield

        finally:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_UN,
            )


# ============================================================
# GRAVACAO PROTEGIDA
# ============================================================

def save_ufdb_config(
    content,
    expected_sha256,
    validator,
    *, rollback_sha256=None,
):
    """
    Valida e substitui o ufdbGuard.conf.

    validator deve receber o conteudo e retornar
    um dicionario com ok=True e valid=True.

    Esta funcao nao executa reload.
    """

    if (
        not isinstance(expected_sha256, str)
        or not SHA256_PATTERN.fullmatch(
            expected_sha256
        )
    ):
        return {
            "ok": False,
            "saved": False,
            "error": "SHA-256 original invalido.",
        }

    if rollback_sha256 is not None:
        content = "rollback-placeholder"  # replaced under the lock below

    if not isinstance(content, str):
        return {
            "ok": False,
            "saved": False,
            "error": "Conteudo deve ser texto.",
        }

    try:
        encoded = content.encode("utf-8")

    except UnicodeError:
        return {
            "ok": False,
            "saved": False,
            "error": "Conteudo UTF-8 invalido.",
        }

    if (
        not encoded
        or len(encoded) > MAX_CONFIG_SIZE
        or b"\x00" in encoded
    ):
        return {
            "ok": False,
            "saved": False,
            "error": (
                "Conteudo vazio, invalido "
                "ou muito grande."
            ),
        }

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

        current, version = read_snapshot()

        current_sha256 = file_hash(current)

        if current_sha256 != expected_sha256:
            return {
                "ok": False,
                "saved": False,
                "conflict": True,
                "error": (
                    "O ufdbGuard.conf mudou "
                    "desde a ultima leitura."
                ),
            }

        if rollback_sha256 is not None:
            try:
                encoded = ROLLBACK.previous(current, rollback_sha256)
                content = encoded.decode("utf-8")
                if not encoded or b"\x00" in encoded:
                    raise ValueError("Backup invalido.")
            except (OSError, ValueError) as error:
                return {"ok": False, "saved": False, "error": str(error)}

        # Verificar a politica dentro do bloqueio exclusivo.
        try:
            current_text = current.decode("utf-8")

        except UnicodeError:
            return {
                "ok": False,
                "saved": False,
                "error": "Configuracao atual nao e UTF-8.",
            }

        policy = check_ufdb_edit_policy(
            current_text,
            content,
        )

        if policy.get("allowed") is not True:
            return {
                "ok": False,
                "saved": False,
                "policy_denied": True,
                "error": policy.get(
                    "error",
                    "Alteracao bloqueada pela politica.",
                ),
            }

        if encoded == current:
            return {
                "ok": True,
                "saved": False,
                "unchanged": True,
                "sha256": current_sha256,
                "message": (
                    "Nenhuma alteracao necessaria."
                ),
            }

        # A validacao ocorre antes da gravacao.
        validation = validator(content)

        if (
            not isinstance(validation, dict)
            or validation.get("ok") is not True
            or validation.get("valid") is not True
        ):
            return {
                "ok": False,
                "saved": False,
                "validation": validation,
                "error": (
                    "Configuracao rejeitada "
                    "pelo validador."
                ),
            }

        # Confirma que o arquivo permaneceu igual
        # durante a execucao do validador.
        check_config_directory()

        again, new_version = read_snapshot()

        if (
            not same_version(version, new_version)
            or again != current
        ):
            return {
                "ok": False,
                "saved": False,
                "conflict": True,
                "error": (
                    "O ufdbGuard.conf mudou "
                    "durante a validacao."
                ),
            }

        temporary = None

        try:
            # Arquivo temporario no mesmo filesystem
            # para permitir substituicao atomica.
            fd, temporary = tempfile.mkstemp(
                prefix=".proxy-ufdb-",
                suffix=".tmp",
                dir=CONFIG_PATH.parent,
            )

            with os.fdopen(fd, "wb") as file:
                os.fchown(
                    file.fileno(),
                    0,
                    0,
                )

                os.fchmod(
                    file.fileno(),
                    0o644,
                )

                file.write(encoded)
                file.flush()
                os.fsync(file.fileno())

            # Ultima verificacao antes de substituir.
            check_config_directory()

            last, last_version = read_snapshot()

            if (
                not same_version(
                    version,
                    last_version,
                )
                or last != current
            ):
                return {
                    "ok": False,
                    "saved": False,
                    "conflict": True,
                    "error": (
                        "O ufdbGuard.conf mudou "
                        "antes da gravacao."
                    ),
                }

            d = os.open(CONFIG_PATH.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try: os.fsync(d)
            finally: os.close(d)
            intent = ROLLBACK.prepare(current, encoded, restoring=rollback_sha256 is not None)
            check_config_directory()
            after_intent, info = read_snapshot()
            if after_intent != current or not same_version(version, info):
                return {"ok": False, "saved": False, "conflict": True, "error": "Configuracao mudou antes da substituicao."}
            os.replace(
                temporary,
                CONFIG_PATH,
            )

            temporary = None

            # Sincroniza a entrada do diretorio.
            try:
                parent_fd = os.open(
                    CONFIG_PATH.parent,
                    os.O_RDONLY
                    | os.O_DIRECTORY
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                )

                try:
                    os.fsync(parent_fd)

                finally:
                    os.close(parent_fd)

            except OSError:
                return {
                    "ok": False,
                    "saved": True,
                    "status_uncertain": True,
                    "sha256": file_hash(encoded),
                    "error": (
                        "Arquivo substituido; "
                        "sincronizacao final "
                        "nao confirmada."
                    ),
                }

            try:
                ROLLBACK.finish(intent, read_snapshot()[0])
            except (OSError, ValueError):
                return {"ok": False, "saved": True, "applied": False,
                        "status_uncertain": True, "sha256": file_hash(encoded),
                        "error": "Gravacao realizada; estado final de rollback nao confirmado."}
            return {
                "ok": True,
                "saved": True,
                "restored": rollback_sha256 is not None,
                "applied": False,
                "sha256": file_hash(encoded),
                "message": (
                    "Configuracao gravada. "
                    "Reload ainda pendente."
                ),
            }

        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)

                except FileNotFoundError:
                    pass
