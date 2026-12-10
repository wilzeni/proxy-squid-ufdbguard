import concurrent.futures
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "proxy-manager"))
from backend.services import sessions as s

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        p = Path(self.tmp.name)
        self.state = p/'state'; self.state.mkdir(mode=0o700)
        self.creds = p/'admin.json'; self.creds.write_text(json.dumps({'username':'admin','password_hash':'fixture'}))
        self.enterContext(patch.multiple(s,STATE_DIR=self.state,CREDENTIALS_FILE=self.creds))
        self.clock = self.enterContext(patch.object(s.time,'time',return_value=10000.0))
    def login(self): return s.create_session(s.current_version())
    def test_digest_only_and_mode(self):
        token=self.login(); self.assertTrue(s.verify_session(token)); self.assertEqual(len(token),43)
        path=self.state/'sessions.sqlite3'; self.assertEqual(path.stat().st_mode&0o777,0o600)
        with sqlite3.connect(path) as db:
            self.assertEqual(db.execute('SELECT digest FROM sessions').fetchone()[0],s.token_hash(token))
        self.assertNotIn(token.encode(),path.read_bytes())
    def test_revoke(self):
        token=self.login(); s.revoke_session(token); self.assertFalse(s.verify_session(token))
    def test_rotation(self):
        token=self.login(); new=s.create_session(s.current_version(),token); self.assertFalse(s.verify_session(token)); self.assertTrue(s.verify_session(new)); self.assertNotEqual(token,new)
    def test_idle_poll_does_not_extend(self):
        token=self.login(); self.clock.return_value+=899; self.assertTrue(s.verify_session(token)); self.clock.return_value+=1; self.assertFalse(s.verify_session(token)); self.assertFalse(s.verify_session(token,activity=True))
    def test_activity_and_absolute(self):
        token=self.login()
        for step in range(1,8):
            self.clock.return_value=10000+step*450; self.assertTrue(s.verify_session(token,activity=True))
        self.clock.return_value=13600; self.assertFalse(s.verify_session(token,activity=True))
    def test_credentials_changed(self):
        token=self.login(); old=s.current_version(); self.creds.write_text(json.dumps({'username':'admin','password_hash':'changed'})); self.assertFalse(s.verify_session(token)); self.assertRaises(s.SessionStoreError,s.create_session,old)
    def test_malformed_and_old_token(self):
        for token in (None,'','legacy.signed.token','a'*42,'a'*44,'!'*43): self.assertFalse(s.verify_session(token))
    def test_rate_ip_and_window(self):
        self.assertEqual([s.reserve_login('192.0.2.1') for _ in range(6)],[True]*5+[False]); self.assertTrue(s.reserve_login('192.0.2.2')); self.assertFalse(s.reserve_login('::ffff:192.0.2.1')); self.clock.return_value+=60; self.assertTrue(s.reserve_login('192.0.2.1'))
    def test_concurrent_admission(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool: result=list(pool.map(s.reserve_login,['192.0.2.1']*20))
        self.assertEqual(sum(result),5)
    def test_global_limit(self):
        self.assertEqual(sum(s.reserve_login(f'192.0.2.{i}') for i in range(1,32)),30)
    def test_clock_backwards(self):
        token=self.login(); self.clock.return_value-=1; self.assertFalse(s.verify_session(token))
    def test_bad_dir(self):
        token=self.login(); self.state.chmod(0o755); self.assertFalse(s.verify_session(token)); self.assertRaises(s.SessionStoreError,s.reserve_login,'192.0.2.1')
    def test_symlink(self):
        token=self.login(); db=self.state/'sessions.sqlite3'; db.rename(self.state/'original'); db.symlink_to(self.state/'original'); self.assertFalse(s.verify_session(token))
    def test_corrupt_db(self):
        token=self.login(); (self.state/'sessions.sqlite3').write_bytes(b'not sqlite'); self.assertFalse(s.verify_session(token)); self.assertRaises(s.SessionStoreError,s.revoke_session,token)
    def test_persistent_across_connections(self):
        token=self.login(); self.assertTrue(s.verify_session(token)); self.assertTrue(s.reserve_login('192.0.2.1')); self.assertTrue(s.verify_session(token)); self.assertEqual(sum(s.reserve_login('192.0.2.1') for _ in range(5)),4)

if __name__=='__main__': unittest.main(verbosity=2)
