#!/usr/bin/python3
"""Establish initial ufdb evidence using the existing privileged apply socket."""
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

SOCKET = '/run/proxy-manager/ufdb-admin.sock'
STATE = '/var/lib/proxy-ufdb-admin'
MISSING = 'Ultimo carregamento nao comprovado.'
LOG_RACE = 'Log alterado ou rotacionado durante leitura.'
CLIENT = r'''import socket,sys
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(75)
    s.connect('/run/proxy-manager/ufdb-admin.sock')
    s.sendall(sys.stdin.buffer.read()+b'\n')
    with s.makefile('rb') as f:
        data=f.readline(1048577)
    if not data.endswith(b'\n') or len(data)>1048576:
        raise RuntimeError('Resposta incompleta ou excessiva')
    sys.stdout.buffer.write(data)
'''

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def stamp(value):
    match = re.search(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', value)
    require(match is not None, 'Timestamp systemd indisponivel')
    return datetime.strptime(match.group(), '%Y-%m-%d %H:%M:%S')

def startup_check(lines, pid, begin, end, log_pattern, hup, known):
    markers = ['database status: up to date', 'configuration status: ok',
               'Changing daemon status to "started"', 'Initialisation finished']
    phase = 0
    for line in lines:
        match = log_pattern.fullmatch(line.rstrip('\n'))
        if not match or int(match.group(1)) != pid:
            continue
        dt = stamp(line[:19])
        if dt < begin:
            continue
        msg = match.group(2).strip()
        if msg.startswith(('PASS ', 'BLOCK ')):
            continue
        require(dt <= datetime.now(), 'Registro futuro no log')
        require(msg != hup and not msg.startswith('===== HUP signal'), 'HUP anterior: recarga automatica bloqueada')
        if msg.startswith('Changing daemon status to ') and msg != markers[2]:
            raise RuntimeError('Mudanca de estado posterior ao startup')
        if re.search(r'\bFATAL ERROR\b|\bERROR:', msg, re.I) and msg not in known:
            raise RuntimeError('Erro nao autorizado no log do daemon')
        if msg in markers:
            require(dt <= end and phase < len(markers) and msg == markers[phase], 'Sequencia de startup divergente')
            phase += 1
    require(phase == len(markers), 'Startup incompleto ou ausente no log')

def decision(evidence, expected_hash, identity):
    require(evidence.get('confirmed') is True, 'Evidencia nao confirmada')
    require(evidence.get('config_sha256') == expected_hash, 'Hash da evidencia divergente')
    require((evidence.get('pid'), evidence.get('invocation_id')) == identity[:2], 'Identidade da evidencia divergente')

def apply_once(expected_hash):
    account = pwd.getpwnam('web-admin')
    result = subprocess.run(['/usr/bin/python3','-I','-B','-c',CLIENT],
                            input=json.dumps({'action':'apply','expected_sha256':expected_hash}),
                            capture_output=True, text=True, timeout=80, check=True,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    response = json.loads(result.stdout)
    require(isinstance(response,dict) and response.get('ok') is True and response.get('applied') is True
            and response.get('sha256') == expected_hash and not response.get('status_uncertain'),
            'Apply nao confirmado: '+str(response.get('error','resposta divergente'))[:300])

def main(check_only=False):
    sys.path.insert(0,'/usr/local/sbin')
    from proxy_ufdb_save import read_snapshot, same_version, check_config_directory
    from proxy_ufdb_blacklist_update import require_configured_tables, _expected_reload_categories, ROOT, UID
    from proxy_ufdb_blacklist_loaded import confirm_loaded_categories, daemon_identity, LOG_PATH, MAX_SCAN, MAX_LINE
    from proxy_ufdb_blacklist_reload import LOG_PATTERN, HUP, KNOWN_WARNINGS
    from proxy_ufdb_blacklist_journal import pending_transaction
    from proxy_ufdb_blacklist_delete import JOURNAL_DIR
    def snapshot():
        require(not pending_transaction(STATE) and not pending_transaction(JOURNAL_DIR), 'Transacao administrativa pendente')
        check_config_directory()
        conf, info = read_snapshot()
        require_configured_tables(conf)
        items=[]
        for category in sorted(_expected_reload_categories(conf)):
            for path in (ROOT/category/'domains', ROOT/category/'domains.ufdb'):
                s=path.lstat()
                require(stat.S_ISREG(s.st_mode), 'Tabela nao regular')
                items.append((str(path),s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
        return conf,info,tuple(items)
    def unchanged():
        current,version,tables=snapshot()
        require(current==conf and same_version(info,version) and tables==files and daemon_identity()==identity,'Estado alterado durante bootstrap')
    identity=daemon_identity()
    conf,info,files=snapshot()
    expected_hash=hashlib.sha256(conf).hexdigest()
    try:
        evidence=confirm_loaded_categories()
    except RuntimeError as exc:
        if str(exc)!=MISSING:
            raise
    else:
        decision(evidence,expected_hash,identity)
        unchanged()
        print('OK: evidencia existente; nenhum reload solicitado.',flush=True)
        return
    fields=dict(x.split('=',1) for x in subprocess.check_output(['/usr/bin/systemctl','show','--no-pager',
         '-p','InactiveExitTimestamp','-p','ActiveEnterTimestamp','-p','InvocationID','ufdbguard.service'],
         text=True,timeout=5,env={'LC_ALL':'C','PATH':'/usr/bin:/bin'}).splitlines() if '=' in x)
    begin,end=stamp(fields['InactiveExitTimestamp']),stamp(fields['ActiveEnterTimestamp'])
    require(fields['InvocationID']==identity[1] and begin<=identity[2]<=end<=datetime.now(),'Janela de inicializacao invalida')
    cutoff=int(begin.timestamp())*10**9
    require(max(info.st_ctime_ns,info.st_mtime_ns)<cutoff and all(max(x[-2:])<cutoff for x in files),
            'Configuracao ou tabelas alteradas desde inicio do servico')
    # Only use startup log as a gate for requesting a reload, never as loaded evidence.
    fd=os.open(LOG_PATH,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid==UID and not before.st_mode&0o022 and before.st_size<=MAX_SCAN,'Log inseguro')
        total=0
        def lines():
            nonlocal total
            while True:
                line=f.readline(MAX_LINE+1)
                if not line: break
                total+=len(line)
                require(total<=MAX_SCAN and len(line)<=MAX_LINE and line.endswith(b'\n'),'Log incompleto ou excessivo')
                yield line.decode('utf-8',errors='replace')
        # The missing checked table is not tolerated by this startup gate.
        startup_check(lines(),identity[0],begin,end,LOG_PATTERN,HUP,
                      {w for w in KNOWN_WARNINGS if w.startswith('ERROR: UFDBreadLicenseStatus:')})
        after=os.fstat(f.fileno()); current=os.stat(LOG_PATH,follow_symlinks=False)
        require((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino)==(current.st_dev,current.st_ino)
                and total==after.st_size==current.st_size,'Log mudou durante leitura')
    unchanged()
    if check_only:
        print('OK: pre-condicoes do bootstrap aprovadas; nenhum reload solicitado.',flush=True)
        return
    # Apply has its own administrative lock, transaction guard, hash check and validator.
    requested=datetime.now().replace(microsecond=0)
    print('Solicitando uma unica recarga administrativa; sha256='+expected_hash,flush=True)
    apply_once(expected_hash)
    deadline=time.monotonic()+25
    while True:
        try:
            evidence=confirm_loaded_categories()
        except RuntimeError as exc:
            if str(exc) not in (MISSING,LOG_RACE) or time.monotonic()>=deadline:
                raise
            time.sleep(0.5)
            continue
        decision(evidence,expected_hash,identity)
        require(datetime.fromisoformat(evidence['reload_started'])>=requested,'Evidencia anterior a solicitacao')
        unchanged()
        print('OK: recarga comprovada: '+json.dumps(evidence,ensure_ascii=False),flush=True)
        return

if __name__=='__main__':
    try:
        require(os.geteuid()==0,'Bootstrap exige identidade root')
        require(sys.argv[1:] in ([],['--check']),'Argumentos invalidos')
        main(sys.argv[1:]==['--check'])
    except Exception as exc:
        print('FALHA bootstrap: '+str(exc),file=sys.stderr,flush=True)
        sys.exit(1)
