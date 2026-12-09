"""Bounded consistency checks for local UFDB 2.2 tables."""
import os
import re
import stat
import time
import subprocess
from datetime import datetime
from proxy_ufdb_blacklist_publish import read_regular, version, digest, MAX_SOURCE, MAX_BINARY

HEADER = re.compile(rb'UFDB 2\.2 ([A-Za-z0-9_-]{1,15}) ([1-9][0-9]{0,9}) key=([A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4}){3}) date=([0-9]{8}\.[0-9]{4}) ----L--- ([1-9][0-9]{0,9}) 0\n\n')
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,63}')
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# Experimental budget; not yet a production policy.
BUDGET = 8.0
MAX_CATEGORIES = 64
MAX_TOTAL_BYTES = 16 * 1024 * 1024

def normalized(raw, name):
    if not NAME.fullmatch(name) or not 99 < len(raw) <= MAX_BINARY:
        raise ValueError('Nome ou tamanho UFDB invalido.')
    m = HEADER.match(raw[:99])
    if not m:
        raise ValueError('Formato UFDB nao homologado.')
    tag, size, key, date, nodes = m.groups()
    datetime.strptime(date.decode('ascii'), '%Y%m%d.%H%M')
    payload = raw[99:]
    if (tag != name.encode('ascii')[:15] or int(size) != len(payload)
            or int(nodes) > 2147483647 or not payload.startswith(tag + b'\0')):
        raise ValueError('Cabecalho ou tag UFDB divergente.')
    return tag, int(size), int(nodes), payload

def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise ValueError('Orcamento global de verificacao excedido.')
    return left

def identity(info):
    return info.st_dev, info.st_ino

def snapshot(root, names, deadline):
    names = tuple(sorted(names))
    if not 0 < len(names) <= MAX_CATEGORIES or len(set(names)) != len(names):
        raise ValueError('Quantidade de categorias nao homologada.')
    records = []
    total = 0
    remaining(deadline)
    rootfd = os.open(root, DIR)
    try:
        rootid = identity(os.fstat(rootfd))
        for name in names:
            remaining(deadline)
            if not NAME.fullmatch(name):
                raise ValueError('Categoria invalida.')
            fd = os.open(name, DIR, dir_fd=rootfd)
            try:
                dirid = identity(os.fstat(fd))
                source, si = read_regular(fd, 'domains', MAX_SOURCE)
                binary, bi = read_regular(fd, 'domains.ufdb', MAX_BINARY)
                if not source or not binary or si.st_nlink != 1 or bi.st_nlink != 1:
                    raise ValueError('Par de arquivos inseguro ou vazio: ' + name)
                total += len(source) + len(binary)
                if total > MAX_TOTAL_BYTES:
                    raise ValueError('Limite agregado de dados excedido.')
                # Recheck pathname identity, not merely the open descriptor.
                for filename, info in [('domains', si), ('domains.ufdb', bi)]:
                    current = os.stat(filename, dir_fd=fd, follow_symlinks=False)
                    if not stat.S_ISREG(current.st_mode) or version(current) != version(info):
                        raise ValueError('Arquivo mudou durante leitura: ' + name)
                current = os.stat(name, dir_fd=rootfd, follow_symlinks=False)
                if not stat.S_ISDIR(current.st_mode) or identity(current) != dirid:
                    raise ValueError('Diretorio mudou durante leitura: ' + name)
                token = (name, dirid, version(si), version(bi), digest(source), digest(binary))
                records.append((token, source, binary))
            finally:
                os.close(fd)
        current = os.stat(root, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or identity(current) != rootid:
            raise ValueError('Raiz mudou durante leitura.')
    finally:
        os.close(rootfd)
    remaining(deadline)
    return rootid, records

def token_of(snap):
    return snap[0], tuple(record[0] for record in snap[1])

def recheck(root, names, token, deadline):
    if token_of(snapshot(root, names, deadline)) != token:
        raise ValueError('Tabelas mudaram durante verificacao.')

def verify_pairs(root, names, compiler, validate_source, deadline):
    names = tuple(names)
    snap = snapshot(root, names, deadline)
    for token, source, binary in snap[1]:
        name = token[0]
        expected = normalized(binary, name)
        validate_source(source.decode('utf-8'))
        try:
            compiled, warnings = compiler(name, source, timeout=remaining(deadline))
        except subprocess.TimeoutExpired as exc:
            raise ValueError('Compilacao excedeu orcamento global.') from exc
        remaining(deadline)
        if normalized(compiled, name) != expected:
            raise ValueError('Origem e tabela compilada divergentes: ' + name)
    token = token_of(snap)
    recheck(root, names, token, deadline)
    return token
