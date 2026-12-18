"""Offline root-owned temporary fixture only; no service operations."""
import importlib.util
import sys
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
ADMIN_DIR = Path(__file__).resolve().parents[2] / "proxy-manager" / "admin"
sys.path.insert(0, str(ADMIN_DIR))
from proxy_config_rollback import RollbackStore, digest
import proxy_ufdb_save as uf
import proxy_ufdb_blacklist_journal as journal
spec = importlib.util.spec_from_file_location('squid_candidate', ADMIN_DIR / 'proxy-squid-admin.py')
sq = importlib.util.module_from_spec(spec); spec.loader.exec_module(sq)

@unittest.skipUnless(os.geteuid() == 0, "Requires root-owned temporary fixtures")
class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name); self.store=RollbackStore(self.path)
    def save(self,a,b):
        x=self.store.prepare(a,b); self.store.finish(x,b)
    def test_no_backup(self): self.assertFalse(self.store.status(b'A')['available'])
    def test_one_level(self):
        self.save(b'A',b'B'); self.save(b'B',b'C')
        self.assertEqual(self.store.previous(b'C',digest(b'B')),b'B')
    def test_restore_consumes(self):
        self.save(b'A',b'B'); x=self.store.prepare(b'B',b'A',restoring=True); self.store.finish(x,b'A'); self.assertFalse(self.store.status(b'A')['available'])
    def test_interrupted_before_replace(self):
        self.save(b'A',b'B'); self.store.prepare(b'B',b'C'); self.assertEqual(self.store.previous(b'B',digest(b'A')),b'A')
    def test_interrupted_after_replace(self):
        self.save(b'A',b'B'); self.store.prepare(b'B',b'C'); self.assertEqual(self.store.previous(b'C',digest(b'B')),b'B')
    def test_restore_interrupted(self):
        self.save(b'A',b'B'); self.store.prepare(b'B',b'A',restoring=True); self.assertTrue(self.store.status(b'B')['available']); self.assertFalse(self.store.status(b'A')['available'])
    def test_ambiguous_intent(self):
        self.store.prepare(b'A',b'B'); self.assertRaises(ValueError,self.store.status,b'C')
    def test_external_change(self):
        self.save(b'A',b'B'); self.assertFalse(self.store.status(b'C')['available'])
    def test_corrupt(self):
        self.save(b'A',b'B'); self.store.path.write_text('{}'); self.assertRaises(ValueError,self.store.status,b'B')
    def test_symlink(self):
        self.store.path.symlink_to('/etc/passwd'); self.assertRaises(OSError,self.store.status,b'A')
    def test_wrong_mode(self):
        self.save(b'A',b'B'); self.store.path.chmod(0o644); self.assertRaises(ValueError,self.store.status,b'B')
    def test_wrong_backup_hash(self):
        self.save(b'A',b'B'); self.assertRaises(ValueError,self.store.previous,b'B',digest(b'X'))

@unittest.skipUnless(os.geteuid() == 0, "Requires root-owned temporary fixtures")
class IntegrationTests(unittest.TestCase):
    def exercise(self,service):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); conf=p/'config'; store=RollbackStore(p); lock=p/'lock'
            if service=='squid':
                a,b,c=[('http_port '+str(n)+'\n').encode() for n in [3128,3129,3130]]
                mod=sq; paths={'SQUID_CONF':conf,'LOCK_FILE':lock,'ROLLBACK':store}
            else:
                a=b'category Example {\n domainlist "Example/domains"\n}\nacl {\n default {\n pass !Example any\n }\n}\n'
                b=a.replace(b'!Example',b'Example'); c=a.replace(b'pass !Example any',b'pass any')
                mod=uf; paths={'CONFIG_PATH':conf,'LOCK_PATH':lock,'ROLLBACK':store}
            conf.write_bytes(a); conf.chmod(0o644)
            valid={'ok':True,'valid':True}
            def validator(content): return valid.copy()
            def save(content,expected,**kw):
                if service=='squid': return sq.save_config(content,expected,**kw)
                return uf.save_ufdb_config(content,expected,validator,**kw)
            with patch.multiple(mod,**paths),patch.object(sq,'validate_config',validator),patch.object(journal,'pending_transaction',return_value=False),patch('subprocess.run',side_effect=AssertionError('No real commands permitted')):
                self.assertTrue(save(b.decode(),digest(a))['saved'])
                self.assertEqual(store.previous(b,digest(a)),a)
                self.assertTrue(save(b.decode(),digest(b))['unchanged'])
                self.assertEqual(store.previous(b,digest(a)),a)
                self.assertTrue(save(c.decode(),digest(a))['conflict'])
                valid['valid']=False
                self.assertFalse(save(c.decode(),digest(b))['saved'])
                self.assertFalse(save(None,digest(b),rollback_sha256=digest(a))['saved'])
                valid['valid']=True
                self.assertEqual(conf.read_bytes(),b)
                self.assertTrue(save(c.decode(),digest(b))['saved'])
                self.assertEqual(store.previous(c,digest(b)),b)
                self.assertTrue(save(None,digest(c),rollback_sha256=digest(b))['restored'])
                self.assertEqual(conf.read_bytes(),b)
                self.assertFalse(store.status(b)['available'])
                self.assertFalse(save(None,digest(b),rollback_sha256=digest(a))['saved'])
                self.assertEqual(conf.stat().st_mode & 0o777,0o644)
    def test_squid_save_and_restore(self): self.exercise('squid')
    def test_ufdb_save_and_restore(self): self.exercise('ufdb')

if __name__=='__main__': unittest.main(verbosity=2)
