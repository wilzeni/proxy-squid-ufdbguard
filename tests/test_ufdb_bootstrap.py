"""Offline bootstrap safety checks; no real daemon, socket or service commands."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ADMIN = Path(__file__).resolve().parents[1] / 'proxy-manager/admin'
SPEC = importlib.util.spec_from_file_location('ufdb_bootstrap_fixture', ADMIN / 'proxy-ufdb-bootstrap.py')
BOOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOT)
BEGIN = datetime(2020, 1, 1, 12, 0, 0)
END = BEGIN + timedelta(seconds=10)
PID = 12345
IDENTITY = (PID, 'fixture-invocation', BEGIN + timedelta(seconds=1))
CONFIG = b'fixture config\n'
DIGEST = hashlib.sha256(CONFIG).hexdigest()
MARKERS = ['database status: up to date', 'configuration status: ok',
           'Changing daemon status to "started"', 'Initialisation finished']
PATTERN = re.compile(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[(\d+)\]\s+(.*)$')
HUP = '===== HUP signal received to reload the configuration and database ====='
LICENSE = 'ERROR: UFDBreadLicenseStatus: fixture'


def record(message, *, pid=PID, when=BEGIN):
    return f'{when:%Y-%m-%d %H:%M:%S} [{pid}] {message}\n'


def evidence(**changes):
    return dict(confirmed=True, config_sha256=DIGEST, pid=PID,
                invocation_id=IDENTITY[1], **changes)


class StartupTests(unittest.TestCase):
    def check(self, lines):
        BOOT.startup_check(lines, PID, BEGIN, END, PATTERN, HUP, {LICENSE})

    def test_timestamp_requires_date_and_time(self):
        self.assertEqual(BOOT.stamp('Wed 2020-01-01 12:00:00 UTC'), BEGIN)
        with self.assertRaisesRegex(RuntimeError, 'Timestamp'):
            BOOT.stamp('n/a')

    def test_ordered_startup_with_ignored_records(self):
        self.check(['unrelated\n', record('ERROR: other pid', pid=PID+1),
                    record(HUP, when=BEGIN-timedelta(seconds=1)),
                    record('PASS fixture'), record('BLOCK fixture'), record(LICENSE),
                    *map(record, MARKERS)])

    def test_incomplete_or_reordered_startup_rejected(self):
        for markers in (MARKERS[:-1], MARKERS[::-1], [MARKERS[0], *MARKERS]):
            with self.subTest(markers=markers), self.assertRaises(RuntimeError):
                self.check(map(record, markers))

    def test_late_startup_marker_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'Sequencia'):
            self.check([*map(record, MARKERS[:-1]), record(MARKERS[-1], when=END+timedelta(seconds=1))])

    def test_future_record_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'futuro'):
            self.check([*map(record, MARKERS), record('other', when=datetime.now()+timedelta(days=1))])

    def test_hup_state_change_and_unknown_errors_rejected(self):
        for message in (HUP, '===== HUP signal variant', 'Changing daemon status to "stopped"',
                        'ERROR: missing table', 'FATAL ERROR bad database'):
            with self.subTest(message=message), self.assertRaises(RuntimeError):
                self.check([*map(record, MARKERS), record(message)])

    def test_evidence_must_match_hash_and_daemon(self):
        BOOT.decision(evidence(), DIGEST, IDENTITY)
        for changed in ({'confirmed': 1}, {'confirmed': False}, {'config_sha256': '0'*64},
                        {'pid': PID+1}, {'invocation_id': 'other'}):
            with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                BOOT.decision({**evidence(), **changed}, DIGEST, IDENTITY)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.run = self.enterContext(patch.object(BOOT.subprocess, 'run'))
        self.account = self.enterContext(patch.object(BOOT.pwd, 'getpwnam',
                                            return_value=SimpleNamespace(pw_uid=1234, pw_gid=2345)))
        self.reply = dict(ok=True, applied=True, sha256=DIGEST, status_uncertain=False)

    def test_apply_once_uses_expected_hash_and_restricted_identity(self):
        self.run.return_value.stdout = json.dumps(self.reply)
        BOOT.apply_once(DIGEST)
        self.account.assert_called_once_with('web-admin')
        self.run.assert_called_once()
        args, kwargs = self.run.call_args
        self.assertEqual(args[0][:4], ['/usr/bin/python3', '-I', '-B', '-c'])
        self.assertEqual(json.loads(kwargs['input']), {'action': 'apply', 'expected_sha256': DIGEST})
        self.assertEqual((kwargs['user'], kwargs['group'], kwargs['extra_groups']), (1234, 2345, []))
        self.assertTrue(kwargs['check'])
        self.assertEqual(kwargs['timeout'], 80)

    def test_apply_rejects_unconfirmed_results_without_retry(self):
        for changed in ({'ok': False}, {'applied': False}, {'sha256': '0'*64}, {'status_uncertain': True}):
            with self.subTest(changed=changed):
                self.run.reset_mock()
                self.run.return_value.stdout = json.dumps({**self.reply, **changed})
                with self.assertRaisesRegex(RuntimeError, 'Apply nao confirmado'):
                    BOOT.apply_once(DIGEST)
                self.run.assert_called_once()

    def test_transport_failure_is_not_retried(self):
        self.run.side_effect = BOOT.subprocess.TimeoutExpired('fixture', 80)
        with self.assertRaises(BOOT.subprocess.TimeoutExpired):
            BOOT.apply_once(DIGEST)
        self.run.assert_called_once()


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = root / 'ufdbguard.log'
        self.log.write_text(''.join(map(record, MARKERS)), encoding='utf-8')
        self.log.chmod(0o600)
        self.version = SimpleNamespace(st_ctime_ns=0, st_mtime_ns=0)
        self.read = Mock(return_value=(CONFIG, self.version))
        self.pending = Mock(return_value=False)
        self.confirm = Mock(return_value=evidence())
        self.identity = Mock(return_value=IDENTITY)
        modules = {
            'proxy_ufdb_save': SimpleNamespace(read_snapshot=self.read, same_version=lambda a,b: a is b,
                                               check_config_directory=Mock()),
            'proxy_ufdb_blacklist_update': SimpleNamespace(require_configured_tables=Mock(),
                                    _expected_reload_categories=lambda conf: (), ROOT=root, UID=os.getuid()),
            'proxy_ufdb_blacklist_loaded': SimpleNamespace(confirm_loaded_categories=self.confirm,
                        daemon_identity=self.identity, LOG_PATH=self.log, MAX_SCAN=65536, MAX_LINE=4096),
            'proxy_ufdb_blacklist_reload': SimpleNamespace(LOG_PATTERN=PATTERN, HUP=HUP, KNOWN_WARNINGS={LICENSE}),
            'proxy_ufdb_blacklist_journal': SimpleNamespace(pending_transaction=self.pending),
            'proxy_ufdb_blacklist_delete': SimpleNamespace(JOURNAL_DIR=str(root / 'state')),
        }
        self.enterContext(patch.dict(sys.modules, modules))
        self.enterContext(patch.object(sys, 'path', list(sys.path)))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.run = self.enterContext(patch.object(BOOT.subprocess, 'run', side_effect=AssertionError('No real command')))
        self.show = self.enterContext(patch.object(BOOT.subprocess, 'check_output',
                                                   side_effect=AssertionError('Unexpected systemctl')))
        self.apply = self.enterContext(patch.object(BOOT, 'apply_once'))
        self.sleep = self.enterContext(patch.object(BOOT.time, 'sleep'))
        self.addCleanup(self.run.assert_not_called)

    def missing(self):
        self.confirm.side_effect = RuntimeError(BOOT.MISSING)
        self.show.side_effect = None
        self.show.return_value = (f'InactiveExitTimestamp={BEGIN:%Y-%m-%d %H:%M:%S}\n'
                                  f'ActiveEnterTimestamp={END:%Y-%m-%d %H:%M:%S}\n'
                                  f'InvocationID={IDENTITY[1]}\n')

    def test_existing_evidence_does_not_reload(self):
        BOOT.main()
        self.apply.assert_not_called()
        self.show.assert_not_called()
        self.assertEqual(self.read.call_count, 2)

    def test_pending_transaction_blocks_before_read(self):
        for values in ([True], [False, True]):
            with self.subTest(values=values):
                self.pending.side_effect = values
                with self.assertRaisesRegex(RuntimeError, 'Transacao administrativa pendente'):
                    BOOT.main()
        self.read.assert_not_called()
        self.apply.assert_not_called()
        self.show.assert_not_called()

    def test_unexpected_evidence_error_blocks_reload(self):
        self.confirm.side_effect = RuntimeError('unexpected error')
        with self.assertRaisesRegex(RuntimeError, 'unexpected error'):
            BOOT.main()
        self.apply.assert_not_called()
        self.show.assert_not_called()

    def test_changed_configuration_or_daemon_blocks_reload(self):
        self.read.side_effect = [(CONFIG, self.version), (b'changed', self.version)]
        with self.assertRaisesRegex(RuntimeError, 'Estado alterado'):
            BOOT.main()
        self.read.side_effect = None
        self.identity.side_effect = [IDENTITY, (PID+1, IDENTITY[1], IDENTITY[2])]
        with self.assertRaisesRegex(RuntimeError, 'Estado alterado'):
            BOOT.main()
        self.apply.assert_not_called()
        self.show.assert_not_called()

    def test_check_only_with_valid_startup_never_applies(self):
        self.missing()
        BOOT.main(check_only=True)
        self.apply.assert_not_called()
        self.show.assert_called_once()
        self.assertEqual(self.read.call_count, 2)

    def test_newer_config_and_insecure_or_incomplete_log_block_apply(self):
        self.missing()
        self.version.st_mtime_ns = int(BEGIN.timestamp()) * 10**9
        with self.assertRaisesRegex(RuntimeError, 'alteradas desde inicio'):
            BOOT.main()
        self.version.st_mtime_ns = 0
        self.log.chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, 'Log inseguro'):
            BOOT.main()
        self.log.chmod(0o600)
        self.log.write_text(record(MARKERS[0]).rstrip('\n'), encoding='utf-8')
        with self.assertRaisesRegex(RuntimeError, 'Log incompleto'):
            BOOT.main()
        self.apply.assert_not_called()

    def test_fresh_evidence_after_single_apply(self):
        self.missing()
        fresh = evidence(reload_started=(datetime.now()+timedelta(seconds=2)).isoformat())
        self.confirm.side_effect = [RuntimeError(BOOT.MISSING), RuntimeError(BOOT.LOG_RACE), fresh]
        BOOT.main()
        self.apply.assert_called_once_with(DIGEST)
        self.sleep.assert_called_once_with(0.5)
        self.assertEqual(self.confirm.call_count, 3)

    def test_stale_evidence_after_apply_is_rejected_without_second_apply(self):
        self.missing()
        self.confirm.side_effect = [RuntimeError(BOOT.MISSING), evidence(reload_started=BEGIN.isoformat())]
        with self.assertRaisesRegex(RuntimeError, 'Evidencia anterior'):
            BOOT.main()
        self.apply.assert_called_once_with(DIGEST)


if __name__ == '__main__':
    unittest.main()
