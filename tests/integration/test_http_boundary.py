"""Additional ASGI security-boundary tests, importing the 202.1 fixtures."""
from test_auth_api import AuthFixture, BASE
import unittest
class Boundary(AuthFixture, unittest.IsolatedAsyncioTestCase):
    async def test_missing_and_null_origin(self):
        paths=['/login','/logout','/api/session/activity','/api/squid/config/rollback','/api/ufdbguard/config/rollback/status','/api/ufdbguard/blacklists/create']
        for path in paths:
            for headers in ({},{'Origin':'null'},{'Origin':'https://evil.test'},{'Referer':BASE+'/login'}):
                r=await self.client.post(path,headers=headers,json={}); self.assertEqual(r.status_code,403,(path,headers,r.text)); self.assertEqual(r.headers['cache-control'],'no-store')
    async def test_host_on_reads_and_cache(self):
        for path in ('/login','/','/api/health','/static/js/login.js'):
            self.assertEqual((await self.client.get(path,headers={'Host':'evil.test'})).status_code,403)
        for path in ('/api/health','/api/session/status','/','/login'):
            r=await self.client.get(path); self.assertEqual(r.headers['cache-control'],'no-store')
if __name__=='__main__': unittest.main(defaultTest=['Boundary.test_missing_and_null_origin','Boundary.test_host_on_reads_and_cache'],verbosity=2)
