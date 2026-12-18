"""Pure unit tests for the public blacklist validation and UFDB format checks."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'proxy-manager/admin'))
from proxy_ufdb_blacklist_entries import validate_content, validate_entry
from proxy_ufdb_blacklist_integrity import normalized


def table(name='Example_Blocklist', key='abcd-efgh-ijkl-mnop', date='20260101.1200', suffix=b'abc'):
    # Synthetic header and payload: not a native, loadable UFDB table.
    tag = name[:15].encode('ascii')
    payload = tag + b'\0' + suffix
    header = (f'UFDB 2.2 {tag.decode()} {len(payload)} key={key} '
              f'date={date} ----L--- 2 0\n\n').encode('ascii')
    return header.ljust(99, b'\0') + payload


class BlacklistTests(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(validate_entry('example.com'), 'host')

    def test_ipv4(self):
        self.assertEqual(validate_entry('192.0.2.1'), 'host')

    def test_host_port(self):
        self.assertEqual(validate_entry('example.com:443'), 'host_port')

    def test_url(self):
        self.assertEqual(validate_entry('https://example.com/path'), 'url')

    def test_mixed_content(self):
        self.assertEqual(validate_content('# comment\nexample.com\nexample.org:443\nexample.net/path\n'),
                         {'entries': 3, 'formats': {'host': 1, 'host_port': 1, 'url': 1}})

    def test_invalid_entries(self):
        for entry in ('ftp://example.com', 'https://u:p@example.com', 'example.com:65536',
                      'example.com?query=1', 'example.com#fragment', 'localhost', 'bad host.com',
                      'https://[2001:db8::1]', 'example.com/%zz'):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                validate_entry(entry)

    def test_invalid_content(self):
        for content in ('', '# only comment\n', 'example.com\r\n', ' example.com\n', 'example.com\x00', 'a'*262145):
            with self.subTest(length=len(content)), self.assertRaises(ValueError):
                validate_content(content)


class TableFormatTests(unittest.TestCase):
    def test_random_metadata_ignored(self):
        self.assertEqual(normalized(table(), 'Example_Blocklist'),
                         normalized(table(key='1234-5678-9012-3456', date='20260102.1200'), 'Example_Blocklist'))

    def test_changed_payload_detected(self):
        self.assertNotEqual(normalized(table(), 'Example_Blocklist'),
                            normalized(table(suffix=b'xyz'), 'Example_Blocklist'))

    def test_wrong_category_rejected(self):
        with self.assertRaises(ValueError):
            normalized(table(), 'Different')

    def test_truncated_payload_rejected(self):
        with self.assertRaises(ValueError):
            normalized(table()[:-1], 'Example_Blocklist')

    def test_invalid_date_rejected(self):
        with self.assertRaises(ValueError):
            normalized(table(date='20261301.1200'), 'Example_Blocklist')


if __name__ == '__main__':
    unittest.main()
