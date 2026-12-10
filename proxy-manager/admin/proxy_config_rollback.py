"""Persistent single-level rollback; caller holds existing service flock.
No reload, no user-controlled paths. A durable intent precedes config replace.
"""
import base64
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

MAX_CONFIG = 256 * 1024
MAX_STATE = 1024 * 1024
SHA = re.compile(r'[a-f0-9]{64}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _hash(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError('SHA-256 de rollback invalido.')
    return value


def _slot(data, target):
    return {'target': _hash(target), 'sha256': digest(data),
            'content': base64.b64encode(data).decode('ascii')}


def _decode(slot):
    if slot is None:
        return None
    if not isinstance(slot, dict) or set(slot) != {'target', 'sha256', 'content'}:
        raise ValueError('Backup de rollback invalido.')
    _hash(slot['target'])
    _hash(slot['sha256'])
    if not isinstance(slot['content'], str):
        raise ValueError('Conteudo de rollback invalido.')
    data = base64.b64decode(slot['content'], validate=True)
    if len(data) > MAX_CONFIG or digest(data) != slot['sha256']:
        raise ValueError('Integridade do backup de rollback invalida.')
    return data


class RollbackStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / 'config-rollback.json'

    def _check_dir(self):
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('Diretorio de rollback inseguro.')

    def _read(self):
        self._check_dir()
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except FileNotFoundError:
            return {'version': 1, 'slot': None}
        with os.fdopen(fd, 'rb') as f:
            a = os.fstat(f.fileno())
            if not stat.S_ISREG(a.st_mode) or a.st_uid != 0 or stat.S_IMODE(a.st_mode) != 0o600 or a.st_nlink != 1 or a.st_size > MAX_STATE:
                raise ValueError('Arquivo de rollback inseguro.')
            raw = f.read(MAX_STATE + 1)
            b = os.fstat(f.fileno())
            if len(raw) != b.st_size or len(raw) > MAX_STATE or (a.st_size,a.st_mtime_ns,a.st_ctime_ns) != (b.st_size,b.st_mtime_ns,b.st_ctime_ns):
                raise ValueError('Arquivo de rollback mudou durante leitura.')
        obj = json.loads(raw)
        if not isinstance(obj, dict) or type(obj.get('version')) is not int or obj['version'] != 1:
            raise ValueError('Formato de rollback invalido.')
        if set(obj) == {'version','slot'}:
            _decode(obj['slot'])
        elif set(obj) == {'version','before','after','old','new'}:
            before, after = _hash(obj['before']), _hash(obj['after'])
            if before == after:
                raise ValueError('Transacao de rollback invalida.')
            _decode(obj['old']); _decode(obj['new'])
            if obj['old'] is not None and obj['old']['target'] != before:
                raise ValueError('Backup anterior inconsistente.')
            if obj['new'] is not None and (obj['new']['target'] != after or obj['new']['sha256'] != before):
                raise ValueError('Backup novo inconsistente.')
            if obj['new'] is None and (obj['old'] is None or obj['old']['sha256'] != after):
                raise ValueError('Restauracao inconsistente.')
        else:
            raise ValueError('Campos de rollback invalidos.')
        return obj

    def _write(self, obj):
        self._check_dir()
        data = json.dumps(obj, separators=(',',':')).encode('ascii')
        if len(data) > MAX_STATE:
            raise ValueError('Estado de rollback muito grande.')
        fd, tmp = tempfile.mkstemp(prefix='.config-rollback-', dir=self.directory)
        try:
            with os.fdopen(fd,'wb') as f:
                os.fchmod(f.fileno(),0o600)
                f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,self.path)
            d = os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try: os.fsync(d)
            finally: os.close(d)
        finally:
            try: os.unlink(tmp)
            except FileNotFoundError: pass

    def _resolve(self, current):
        obj = self._read()
        h = digest(current)
        if 'slot' in obj:
            slot = obj['slot']
            return slot if slot is not None and slot['target'] == h else None
        if h == obj['before']:
            return obj['old']
        if h == obj['after']:
            return obj['new']
        raise ValueError('Transacao de rollback incerta: configuracao mudou fora do painel.')

    def status(self, current):
        slot = self._resolve(current)
        return {'ok': True, 'available': slot is not None, 'sha256': digest(current),
                'previous_sha256': slot['sha256'] if slot else None}

    def previous(self, current, expected_previous):
        slot = self._resolve(current)
        if slot is None or slot['sha256'] != _hash(expected_previous):
            raise ValueError('Backup de rollback indisponivel ou alterado.')
        return _decode(slot)

    def prepare(self, current, proposed, *, restoring=False):
        if current == proposed or len(current)>MAX_CONFIG or len(proposed)>MAX_CONFIG:
            raise ValueError('Transacao de rollback invalida.')
        old = self._resolve(current)
        if restoring and (old is None or _decode(old) != proposed):
            raise ValueError('Backup de rollback indisponivel ou alterado.')
        new = None if restoring else _slot(current,digest(proposed))
        intent = {'version':1,'before':digest(current),'after':digest(proposed),'old':old,'new':new}
        self._write(intent)
        return intent

    def finish(self, intent, current):
        # Caller has fsynced the configuration directory after replace.
        if self._read() != intent or digest(current) != intent['after']:
            raise ValueError('Nao foi possivel confirmar transacao de rollback.')
        self._write({'version':1,'slot':intent['new']})
