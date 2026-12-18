"""ASGI contract tests with simulated administrative results, no service access."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx
from fastapi import FastAPI

PANEL = Path(__file__).resolve().parents[2] / 'proxy-manager'
sys.path.insert(0, str(PANEL))
os.environ.setdefault('PROXY_MANAGER_HOSTNAME', 'proxy.example.test')
from backend.services import (sessions, squid_admin_routes as sq, ufdb_admin_routes as uf,
                              ufdb_blacklists_routes as bl, rollback_routes as rb)
from backend.services.squid_admin import SquidAdminError
from backend.services.ufdb_admin import UfdbAdminError

spec = importlib.util.spec_from_file_location('busy_wire_fixture', PANEL / 'admin/proxy_admin_lock.py')
lock = importlib.util.module_from_spec(spec); spec.loader.exec_module(lock)
A, B, NAME = 'a'*64, 'b'*64, 'Example_Test'


class BusyApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p = Path(tmp.name); state = p/'state'; state.mkdir(mode=0o700)
        creds = p/'creds'; creds.write_text(json.dumps({'username':'test','password_hash':'fixture'}))
        self.enterContext(patch.multiple(sessions, STATE_DIR=state, CREDENTIALS_FILE=creds))
        token = sessions.create_session(sessions.current_version())
        self.headers = {'Origin':'https://proxy.example.test','Cookie':'proxy_session='+token}
        app = FastAPI()
        for routes in (sq, uf, bl, rb): app.include_router(routes.router)
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://proxy.example.test')
        self.addAsyncCleanup(self.http.aclose)
        self.enterContext(patch.object(bl, 'configured_categories', return_value={}))
        self.enterContext(patch.object(bl, 'known_categories', return_value={NAME}))
        self.busy = lock.lock_busy_result()

    async def call(self, module, operation, path, payload, *, result=None, exc=None, auth=True):
        headers = self.headers if auth else {'Origin':self.headers['Origin']}
        with patch.object(module, operation, return_value=self.busy if result is None else result, side_effect=exc) as peer:
            response = await self.http.post(path, json=payload, headers=headers)
            self.assertEqual(peer.call_count, 1 if auth else 0)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        return response

    def config_cases(self):
        for svc, mod, save, apply, client in (
            ('squid', sq, 'save_squid_config', 'apply_squid_config', 'request_admin'),
            ('ufdbguard', uf, 'save_ufdb_config', 'apply_ufdb_config', 'request_ufdb_admin'),
        ):
            base = f'/api/{svc}/config/'
            yield mod, save, base+'save', {'content':'# fixture\n','expected_sha256':A}
            yield mod, apply, base+'apply', {'expected_sha256':A}
            yield rb, client, base+'rollback', {'expected_sha256':A,'previous_sha256':B,'confirm':True}
            yield rb, client, base+'rollback/status', {}

    def blacklist_cases(self):
        base = '/api/ufdbguard/blacklists/'
        yield bl, 'create_ufdb_blacklist', base+'create', {'name':NAME,'content':''}
        yield bl, 'update_local_ufdb_blacklist', base+NAME+'/update', {'content':'example.com\n','expected_sha256':A}
        yield bl, 'delete_local_ufdb_blacklist', base+NAME+'/delete', {'expected_sha256':A,'expected_compiled_sha256':None,'confirm':True}

    async def test_config_busy_all_routes(self):
        for case in self.config_cases():
            with self.subTest(path=case[2]):
                r = await self.call(*case)
                self.assertEqual(r.status_code, 503); self.assertEqual(r.json(), self.busy)

    async def test_blacklist_busy_all_modes(self):
        for case in self.blacklist_cases():
            with self.subTest(path=case[2]):
                r = await self.call(*case)
                self.assertEqual(r.status_code, 503); self.assertEqual(r.json(), self.busy)
        with patch.object(bl, 'configured_categories', return_value={NAME: {}}):
            r = await self.call(bl, 'update_ufdb_blacklist', f'/api/ufdbguard/blacklists/{NAME}/update',
                                {'content':'example.com\n','expected_sha256':A})
            self.assertEqual(r.status_code, 503); self.assertEqual(r.json(), self.busy)

    async def test_contradictory_busy_is_not_success(self):
        for case in (*self.config_cases(), *self.blacklist_cases()):
            with self.subTest(path=case[2]):
                r = await self.call(*case, result={**self.busy, 'ok':True, 'saved':True})
                self.assertEqual(r.status_code, 502)
                self.assertIs(r.json()['status_uncertain'], True)
                self.assertNotIn('lock_busy', r.json())

    async def test_transport_errors_are_uncertain(self):
        for case in (*self.config_cases(), *self.blacklist_cases()):
            with self.subTest(path=case[2]):
                exc = SquidAdminError('fixture') if '/squid/' in case[2] else UfdbAdminError('fixture')
                r = await self.call(*case, exc=exc)
                self.assertEqual(r.status_code, 502)
                self.assertIs(r.json()['status_uncertain'], True)
                self.assertIs(r.json()['retry_allowed'], False)
                self.assertNotIn('lock_busy', r.json())

    async def test_no_auth_never_calls_peer(self):
        for case in (*self.config_cases(), *self.blacklist_cases()):
            with self.subTest(path=case[2]):
                self.assertEqual((await self.call(*case, auth=False)).status_code, 401)

    async def test_recovery_and_conflict_are_distinct(self):
        case = next(self.config_cases())
        r = await self.call(*case, result={'ok':False,'recovery_required':True})
        self.assertEqual(r.status_code, 503); self.assertNotIn('lock_busy', r.json())
        r = await self.call(*case, result={'ok':False,'conflict':True})
        self.assertEqual(r.status_code, 409)
        r = await self.call(*case, result={'ok':False,'conflict':True,'status_uncertain':True})
        self.assertEqual(r.status_code, 502)
