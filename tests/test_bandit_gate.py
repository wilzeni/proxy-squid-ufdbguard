"""Synthetic reports verify that reviewed findings cannot mask new ones."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('bandit_gate_fixture', ROOT / 'scripts/check-bandit.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class BanditGateTests(unittest.TestCase):
    def setUp(self):
        self.path = 'proxy-manager/admin/example.py'
        self.blob = '1' * 40
        self.inventory = {self.path: self.blob}
        self.finding = dict(line_number=7, test_id='B603', issue_severity='LOW', issue_confidence='HIGH')
        self.report = dict(errors=[], metrics={'_totals': {}, './' + self.path: {}},
                           results=[dict(self.finding, filename='./' + self.path)])
        self.policy = dict(schema=1, files=[dict(path=self.path, blob=self.blob, findings=[dict(
            self.finding, disposition='controlled_risk', reason='Synthetic exact review for testing.')])])

    def check(self, rc=1):
        return gate.check(self.report, self.inventory, self.policy, rc)

    def test_exact_review_passes(self):
        self.assertEqual(self.check(), {'controlled_risk': 1})

    def test_clean_report_and_empty_policy_pass(self):
        self.report['results'] = []
        self.policy['files'] = []
        self.assertEqual(self.check(0), {})

    def test_changed_blob_rejected(self):
        self.inventory[self.path] = '2' * 40
        with self.assertRaisesRegex(ValueError, 'Reviewed file changed'):
            self.check()

    def test_new_occurrence_rejected(self):
        self.report['results'].append(dict(self.report['results'][0], line_number=8))
        with self.assertRaisesRegex(ValueError, 'review mismatch'):
            self.check()

    def test_stale_review_rejected(self):
        self.report['results'] = []
        with self.assertRaisesRegex(ValueError, 'review mismatch'):
            self.check(0)

    def test_changed_rating_rejected(self):
        self.report['results'][0]['issue_confidence'] = 'MEDIUM'
        with self.assertRaisesRegex(ValueError, 'review mismatch'):
            self.check()

    def test_high_severity_cannot_be_accepted(self):
        self.report['results'][0]['issue_severity'] = 'HIGH'
        self.policy['files'][0]['findings'][0]['issue_severity'] = 'HIGH'
        with self.assertRaisesRegex(ValueError, 'forbidden review'):
            self.check()

    def test_incomplete_scan_rejected(self):
        self.report['metrics'].pop('./' + self.path)
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            self.check()

    def test_scanner_errors_and_exit_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError, 'exit/report mismatch'):
            self.check(2)
        self.report['errors'] = [{'reason': 'fixture'}]
        with self.assertRaisesRegex(ValueError, 'Scanner errors'):
            self.check()

    def test_duplicate_review_and_duplicate_observed_rejected(self):
        items = self.policy['files'][0]['findings']
        items.append(copy.deepcopy(items[0]))
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.check()
        items.pop()
        self.report['results'].append(copy.deepcopy(self.report['results'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate observed'):
            self.check()

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            path.write_text('{"schema": 1, "schema": 2}')
            with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
                gate.load_json(path)

    def test_inventory_framing_and_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            names = [f'scripts/file{i}.py' for i in range(45)]
            (work / 'files').write_bytes(b'\0'.join(n.encode() for n in names) + b'\0')
            (work / 'blobs').write_bytes(b''.join(n.encode() + b'\0' + self.blob.encode() + b'\0' for n in names))
            self.assertEqual(gate.read_inventory(work), dict.fromkeys(names, self.blob))
            (work / 'blobs').write_bytes(b'invalid\0')
            with self.assertRaises(ValueError):
                gate.read_inventory(work)
