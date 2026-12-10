"""Offline regressions for Squid's reader and privileged parser policy.

No real Squid process, socket, system configuration or root privileges.
"""
import hashlib
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / 'proxy-manager'
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'admin'))
from backend.services import squid_config

spec = importlib.util.spec_from_file_location(
    'squid_regression_candidate', ROOT / 'admin' / 'proxy-squid-admin.py')
sq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sq)

STAMP = '2026/01/01 12:00:00| '
GOOD = (
    'Startup: Initializing Authentication Schemes ...',
    "Startup: Initialized Authentication Scheme 'negotiate'",
    'Startup: Initialized Authentication.',
    'Processing Configuration File: /tmp/test/squid.conf (depth 0)',
    'Processing: http_port 3128',
    'Initializing https:// proxy context',
)
IPV6 = 'aclIpParseIpData: IPv6 has not been enabled.'


def output(lines):
    return ''.join(STAMP + line + '\n' for line in lines)


def parsed(stderr=GOOD, stdout=(), code=0):
    return sq.classify_squid_parse(subprocess.CompletedProcess(
        args=['fixture-only'], returncode=code,
        stdout=output(stdout), stderr=output(stderr)))


class ParserPolicyTests(unittest.TestCase):
    def test_known_good_transcript(self):
        result = parsed()
        self.assertTrue(result['ok'])
        self.assertTrue(result['valid'])
        self.assertEqual(result['exit_code'], 0)

    def test_nonzero_exit_even_with_good_transcript(self):
        result = parsed(code=1)
        self.assertFalse(result['valid'])
        self.assertEqual(result['exit_code'], 1)

    def test_missing_required_markers(self):
        for marker in GOOD[3:]:
            with self.subTest(marker=marker):
                self.assertFalse(parsed(tuple(x for x in GOOD if x != marker))['valid'])

    def test_empty_transcript(self):
        self.assertFalse(parsed(())['valid'])

    def test_unknown_diagnostics_in_either_stream(self):
        for line in ('WARNING: unexpected diagnostic', 'FATAL: invalid config',
                     'Unknown parser diagnostic', 'aclParseAccessLine: rejected'):
            with self.subTest(line=line):
                self.assertFalse(parsed(GOOD + (line,))['valid'])
                self.assertFalse(parsed(GOOD, (line,))['valid'])

    def test_unstamped_diagnostic(self):
        result = sq.classify_squid_parse(subprocess.CompletedProcess(
            [], 0, '', output(GOOD) + 'unrecognized output\n'))
        self.assertFalse(result['valid'])

    def test_ipv6_exception_is_bounded_and_stderr_only(self):
        for count in (0, 1, 2):
            with self.subTest(count=count):
                self.assertTrue(parsed(GOOD + (IPV6,) * count)['valid'])
        self.assertFalse(parsed(GOOD + (IPV6,) * 3)['valid'])
        self.assertFalse(parsed(GOOD, (IPV6,))['valid'])
        self.assertFalse(parsed(GOOD + (IPV6 + ' extra',))['valid'])

    def test_raw_diagnostics_are_not_returned(self):
        secret = 'SYNTHETIC_PRIVATE_VALUE_123'
        for diagnostic in ('Processing: ' + secret, 'FATAL: ' + secret):
            result = parsed(GOOD + (diagnostic,))
            self.assertNotIn(secret, repr(result))

    def test_missing_stream_fails_closed(self):
        result = sq.classify_squid_parse(subprocess.CompletedProcess(
            [], 0, None, output(GOOD)))
        self.assertFalse(result['valid'])


class InputPolicyTests(unittest.TestCase):
    def test_reject_invalid_content(self):
        for content in (None, 123, b'http_port 3128', '', ' \n\t', 'a\x00b', '\ud800'):
            with self.subTest(content=repr(content)), self.assertRaises((ValueError, UnicodeError)):
                sq.validate_content_type(content)

    def test_utf8_byte_limit(self):
        limit = sq.MAX_CONFIG_SIZE
        for char in ('a', 'é'):
            width = len(char.encode('utf-8'))
            with self.subTest(char=char):
                content = char * (limit // width)
                self.assertEqual(len(sq.validate_content_type(content)), limit)
                with self.assertRaises(ValueError):
                    sq.validate_content_type(content + char)

    def test_invalid_content_never_reaches_identity_or_parser(self):
        with patch.object(sq, 'web_admin_identity', side_effect=AssertionError('identity accessed')), \
                patch.object(sq.subprocess, 'run', side_effect=AssertionError('parser executed')):
            for content in ('', 'a\x00b', 'a' * (sq.MAX_CONFIG_SIZE + 1)):
                with self.subTest(length=len(content)):
                    self.assertFalse(sq.validate_config(content)['valid'])


class ConfigReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'squid.conf'
        self.enterContext(patch.object(squid_config, 'SQUID_CONF', self.path))

    def test_hash_matches_original_bytes(self):
        raw = '# configuração\r\nhttp_port 3128\n'.encode('utf-8')
        self.path.write_bytes(raw)
        result = squid_config.read_squid_config()
        self.assertEqual(result['sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result['content'].encode('utf-8'), raw)
        self.assertEqual(result['size_bytes'], len(raw))
        self.assertEqual(result['lines'], 2)
        self.assertTrue(result['readonly'])
        self.assertEqual(result['path'], str(self.path))
        self.assertEqual(self.path.read_bytes(), raw)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            squid_config.read_squid_config()

    def test_size_boundary(self):
        limit = squid_config.MAX_CONFIG_SIZE
        self.path.write_bytes(b'a' * limit)
        self.assertEqual(squid_config.read_squid_config()['size_bytes'], limit)
        self.path.write_bytes(b'a' * (limit + 1))
        with self.assertRaises(ValueError):
            squid_config.read_squid_config()

    def test_invalid_utf8(self):
        self.path.write_bytes(b'\xff')
        with self.assertRaises(UnicodeDecodeError):
            squid_config.read_squid_config()


if __name__ == '__main__':
    unittest.main()
