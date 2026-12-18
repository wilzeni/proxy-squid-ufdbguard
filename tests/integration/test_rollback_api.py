"""Offline ASGI + real Unix transport to a simulated administrative peer.
Run with PYTHONPATH pointing to the generic app source; never production.
"""
import asyncio
import os
import sys
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from fastapi import FastAPI
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "proxy-manager"))
os.environ.setdefault("PROXY_MANAGER_HOSTNAME", "proxy.example.test")
from backend.services import sessions, squid_admin, ufdb_admin, rollback_routes, squid_admin_routes, ufdb_admin_routes

A, B = 'a'*64, 'b'*64
class ApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        p = Path(self.tmp.name)
        state = p/'state'; state.mkdir(mode=0o700)
        (p/'creds').write_text(json.dumps({'username':'test','password_hash':'fixture'}))
        self.enterContext(patch.multiple(sessions,STATE_DIR=state,CREDENTIALS_FILE=p/'creds'))
        self.token = sessions.create_session(sessions.current_version())
        self.app=FastAPI(); self.app.include_router(rollback_routes.router)
        self.http=httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),base_url='https://proxy.example.test')
        self.addAsyncCleanup(self.http.aclose)
        self.sockpath=str(p/'peer.sock')
        self.enterContext(patch.object(squid_admin,'SOCKET_PATH',self.sockpath))
        self.enterContext(patch.object(ufdb_admin,'SOCKET_PATH',self.sockpath))
        self.payload={'expected_sha256':A,'previous_sha256':B,'confirm':True}
    async def call(self,service,restore=True,payload=None,headers=None,auth=True,**kwargs):
        h={'Origin':'https://proxy.example.test','Content-Type':'application/json'}
        if auth: h['Cookie']='proxy_session='+self.token
        if headers: h.update(headers)
        url=f'/api/{service}/config/rollback'+('' if restore else '/status')
        if not kwargs: kwargs={'json':self.payload if payload is None and restore else ({} if payload is None else payload)}
        return await self.http.post(url,headers=h,**kwargs)
    async def test_security(self):
        for svc in ['squid','ufdbguard']:
            for restore in (True,False):
                for kw,status in [({'auth':False},401),({'headers':{'Cookie':'proxy_session=invalid'}},401),({'headers':{'Origin':'https://evil.example'}},403),({'headers':{'Origin':''}},403),({'headers':{'Host':'evil.example'}},403),({'headers':{'Content-Type':'text/plain'}},415),({'content':b'{'},400),({'content':b'x'*(512*1024+1)},413),({'payload':{'path':'/etc/passwd'}},400)]:
                    with self.subTest(svc=svc,restore=restore,expected=status):
                        r=await self.call(svc,restore,**kw); self.assertEqual(r.status_code,status); self.assertEqual(r.headers['cache-control'],'no-store')
            for payload in ({**self.payload,'confirm':1},{**self.payload,'previous_sha256':'bad'},{**self.payload,'expected_sha256':'bad'},{'expected_sha256':A,'previous_sha256':B},{**self.payload,'content':'bad'}):
                self.assertEqual((await self.call(svc,payload=payload)).status_code,400)
    async def test_flags(self):
        for svc,mod,flag in [('squid',squid_admin_routes,'ADMIN_OPERATIONS_ENABLED'),('ufdbguard',ufdb_admin_routes,'UFDB_HTTP_OPERATIONS_ENABLED')]:
            with patch.object(mod,flag,False):
                for restore in (False,True): self.assertEqual((await self.call(svc,restore)).status_code,503)
    async def peer(self,svc,restore,reply):
        # Single simulated peer, real socket and real JSON client; no commands run.
        path=Path(self.sockpath); path.unlink(missing_ok=True)
        server=socket.socket(socket.AF_UNIX); server.bind(self.sockpath); server.listen(1); server.settimeout(4)
        received=[]; errors=[]
        def serve():
            try:
                with server.accept()[0] as c:
                    c.settimeout(3)
                    with c.makefile('rb') as f: received.append(json.loads(f.readline()))
                    c.sendall(json.dumps(reply).encode()+b'\n')
            except Exception as e: errors.append(e)
        t=threading.Thread(target=serve); t.start()
        try: r=await self.call(svc,restore)
        finally: t.join(5); server.close(); path.unlink(missing_ok=True)
        self.assertFalse(errors); self.assertFalse(t.is_alive()); self.assertEqual(received,[{'action':'rollback','expected_sha256':A,'previous_sha256':B} if restore else {'action':'rollback_status'}]); self.assertEqual(r.headers['cache-control'],'no-store'); return r
    async def test_status(self):
        for svc in ['squid','ufdbguard']:
            for available in (False,True):
                data={'ok':True,'available':available,'sha256':A,'previous_sha256':B if available else None}
                r=await self.peer(svc,False,data); self.assertEqual(r.status_code,200); self.assertEqual(r.json(),data)
            r=await self.peer(svc,False,{'ok':True,'available':True,'sha256':A,'previous_sha256':None}); self.assertEqual(r.status_code,502)
    async def test_restore(self):
        for svc in ['squid','ufdbguard']:
            data={'ok':True,'saved':True,'restored':True,'applied':False,'sha256':B}
            r=await self.peer(svc,True,data); self.assertEqual(r.status_code,200); self.assertEqual(r.json(),data)
            for reply,status in [({'ok':False,'conflict':True},409),({'ok':False,'validation':{'valid':False}},422),({'ok':False,'status_uncertain':True},502),({**data,'applied':True},502),({**data,'sha256':A},502),({'ok':False,'error':'backup ausente'},400)]:
                r=await self.peer(svc,True,reply); self.assertEqual(r.status_code,status)
    async def test_unavailable_peer(self):
        for svc in ['squid','ufdbguard']:
            for restore in (False,True): self.assertEqual((await self.call(svc,restore)).status_code,502)
    async def test_credential_rotation(self):
        sessions.CREDENTIALS_FILE.write_text(json.dumps({'username':'test','password_hash':'changed'}))
        for svc in ['squid','ufdbguard']: self.assertEqual((await self.call(svc)).status_code,401)

if __name__=='__main__': unittest.main(verbosity=2)
