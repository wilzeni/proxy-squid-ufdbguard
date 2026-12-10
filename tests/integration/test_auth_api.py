"""ASGI tests with real Argon2id credentials and a temporary session store."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from argon2 import PasswordHasher
import os
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "proxy-manager"))
os.environ.setdefault("PROXY_MANAGER_HOSTNAME", "proxy.example.test")
from backend.main import app
from backend.services import sessions as s

BASE='https://proxy.example.test'
class AuthFixture:
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        p=Path(self.tmp.name); self.state=p/'state'; self.state.mkdir(mode=0o700)
        self.creds=p/'admin.json'; self.creds.write_text(json.dumps({'username':'admin','password_hash':PasswordHasher().hash('fixture-password')}))
        self.enterContext(patch.multiple(s,STATE_DIR=self.state,CREDENTIALS_FILE=self.creds))
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('192.0.2.1',12345)),base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)
    async def login(self,password='fixture-password',origin=BASE,host='proxy.example.test'):
        return await self.client.post('/login',data={'username':'admin','password':password},headers={'Origin':origin,'Host':host})
class Tests(AuthFixture, unittest.IsolatedAsyncioTestCase):
    async def test_login_cookie_logout_replay(self):
        r=await self.login(); self.assertEqual(r.status_code,303); cookie=r.headers['set-cookie'].lower()
        for attr in ('httponly','secure','samesite=strict','max-age=3600'): self.assertIn(attr,cookie)
        token=self.client.cookies.get(s.SESSION_COOKIE_NAME); self.assertEqual((await self.client.get('/api/session/status')).status_code,200)
        self.assertEqual((await self.client.post('/logout',headers={'Origin':BASE})).status_code,303)
        self.assertEqual((await self.client.get('/api/session/status',headers={'Cookie':f'proxy_session={token}'})).status_code,401)
    async def test_origin_host(self):
        self.assertEqual((await self.login(origin='https://evil.test')).status_code,403)
        self.assertEqual((await self.login(host='evil.test')).status_code,403)
        await self.login(); self.assertEqual((await self.client.post('/api/session/activity',headers={'Origin':'https://evil.test'})).status_code,403)
        self.assertEqual((await self.client.post('/logout',headers={'Origin':'https://evil.test'})).status_code,403)
        self.assertEqual((await self.client.get('/api/session/status')).status_code,200)
    async def test_limit(self):
        for _ in range(5): self.assertEqual((await self.login('wrong')).headers['location'],'/login?error=1')
        self.assertEqual((await self.login()).status_code,429)
    async def test_poll_and_activity(self):
        with patch.object(s.time,'time',return_value=10000.) as clock:
            # use explicit Cookie header, HTTP cookie expiry uses current wall clock
            token=s.create_session(s.current_version()); h={'Cookie':f'proxy_session={token}','Origin':BASE}
            clock.return_value=10899.; self.assertEqual((await self.client.get('/api/session/status',headers=h)).status_code,200)
            self.assertEqual((await self.client.post('/api/session/activity',headers=h)).status_code,200)
            clock.return_value=11000.; self.assertEqual((await self.client.get('/api/session/status',headers=h)).status_code,200)
            clock.return_value=11799.; self.assertEqual((await self.client.get('/api/session/status',headers=h)).status_code,401)
    async def test_rollback_auth_preserved(self):
        for path in ('/api/squid/config/rollback','/api/squid/config/rollback/status','/api/ufdbguard/config/rollback','/api/ufdbguard/config/rollback/status'):
            self.assertEqual((await self.client.post(path,json={},headers={'Origin':BASE})).status_code,401)
        await self.login(); self.assertEqual((await self.client.post('/api/squid/config/rollback',json={},headers={'Origin':BASE})).status_code,400)
    async def test_db_failure(self):
        self.state.chmod(0o755); self.assertEqual((await self.login()).status_code,503)

if __name__=='__main__': unittest.main(verbosity=2)
