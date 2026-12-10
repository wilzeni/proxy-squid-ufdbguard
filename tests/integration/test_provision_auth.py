"""Fresh credential provisioning must not overwrite or generate a legacy key."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from pwdlib import PasswordHash

path = Path(__file__).resolve().parents[2] / 'proxy-manager/scripts/provision-auth.py'
spec = importlib.util.spec_from_file_location('provision_auth', path)
provision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provision)


class ProvisionTests(unittest.TestCase):
    def test_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / 'bundle'
            password = 'fixture-only-password'
            provision.create_bundle(bundle, 'admin', password)
            self.assertEqual({p.name for p in bundle.iterdir()}, {'admin.json'})
            self.assertEqual(bundle.stat().st_mode & 0o777, 0o700)
            credentials = bundle / 'admin.json'
            self.assertEqual(credentials.stat().st_mode & 0o777, 0o600)
            before = credentials.read_bytes()
            data = json.loads(before)
            self.assertEqual(data['username'], 'admin')
            self.assertTrue(data['password_hash'].startswith('$argon2id$'))
            self.assertTrue(PasswordHash.recommended().verify(password, data['password_hash']))
            self.assertNotIn(password.encode(), before)
            with self.assertRaises(FileExistsError):
                provision.create_bundle(bundle, 'admin', 'different-fixture-password')
            self.assertEqual(credentials.read_bytes(), before)

    def test_invalid_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / 'bundle'
            for username, password in [('bad/name', 'fixture-only-password'), ('admin', 'short')]:
                with self.assertRaises(ValueError):
                    provision.create_bundle(bundle, username, password)
                self.assertFalse(bundle.exists())
