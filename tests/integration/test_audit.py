from test_auth_api import AuthFixture, BASE, unittest, patch
from backend.services import audit

class AuditTests(AuthFixture, unittest.IsolatedAsyncioTestCase):
    async def test_audit_events(self):
        with patch.object(audit, 'emit') as emit:
            await self.login('wrong'); await self.login()
            await self.client.get('/api/session/status')
            await self.client.post('/api/session/activity',headers={'Origin':BASE})
            await self.client.post('/api/squid/config/rollback',headers={'Origin':BASE},json={'private':'BODY_SECRET'})
            await self.client.post('/api/ufdbguard/blacklists/Example_Blocklist/delete',headers={'Origin':'https://evil.test'},json={})
            await self.client.post('/logout',headers={'Origin':BASE})
            await self.client.post('/api/ufdbguard/config/save?secret=QUERY_SECRET',headers={'Origin':BASE,'Cookie':'proxy_session=COOKIE_SECRET'},json={})
            events=[c.args[0] for c in emit.call_args_list]
        self.assertEqual(len(events),12)
        finishes=events[1::2]
        self.assertEqual([e['result'] for e in finishes],['login_rejected','login_accepted','rejected','rejected','logout_response','rejected'])
        self.assertEqual([e['http_status'] for e in finishes],[303,303,400,403,303,401])
        for start,finish in zip(events[::2],finishes):
            self.assertEqual(start['phase'],'start'); self.assertEqual(finish['phase'],'finish'); self.assertEqual(start['request_id'],finish['request_id']); self.assertEqual(finish['source_ip'],'192.0.2.1')
        self.assertEqual(finishes[3]['category'],'Example_Blocklist')
        for forbidden in ('BODY_SECRET','QUERY_SECRET','COOKIE_SECRET','fixture-password','password_hash'):
            self.assertNotIn(forbidden,repr(events))

class Direct(unittest.IsolatedAsyncioTestCase):
    async def test_unconfirmed(self):
        async def fail(scope,receive,send): raise RuntimeError('PRIVATE_EXCEPTION')
        async def nop(*a): pass
        with patch.object(audit,'emit') as emit:
            with self.assertRaises(RuntimeError): await audit.AdministrativeAudit(fail)({'type':'http','method':'POST','path':'/api/squid/config/apply','client':('127.0.0.1',1)},nop,nop)
        self.assertEqual(emit.call_args_list[-1].args[0]['result'],'unconfirmed'); self.assertNotIn('PRIVATE_EXCEPTION',repr(emit.call_args_list))
    def test_status(self):
        self.assertEqual(audit.outcome('auth.login',429,None),'rate_limited'); self.assertEqual(audit.outcome('squid.apply',502,None),'unconfirmed'); self.assertEqual(audit.outcome('squid.save',200,None),'response_success')

if __name__=='__main__': unittest.main(defaultTest=['AuditTests.test_audit_events','Direct'],verbosity=2)
