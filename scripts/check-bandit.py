"""Fail closed on incomplete Bandit reports or findings outside the reviewed inventory."""
import collections
import json
import os
from pathlib import Path
import re
import sys


FIELDS = ('line_number', 'test_id', 'issue_severity', 'issue_confidence')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def load_json(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_json)


def filename(value):
    require(isinstance(value, str), 'Invalid filename')
    name = value.removeprefix('./')
    require(name and not name.startswith('/') and all(p not in ('', '.', '..') for p in name.split('/')),
            'Unexpected filename')
    return name


def read_inventory(work):
    files = (work / 'files').read_bytes().split(b'\0')
    blobs = (work / 'blobs').read_bytes().split(b'\0')
    require(files[-1] == blobs[-1] == b'', 'Invalid inventory framing')
    names = [filename(os.fsdecode(p)) for p in files[:-1]]
    pairs = blobs[:-1]
    require(len(pairs) == 2 * len(names), 'Invalid blob inventory length')
    inventory = {}
    for i in range(0, len(pairs), 2):
        path, blob = filename(os.fsdecode(pairs[i])), pairs[i+1].decode('ascii')
        require(path not in inventory and re.fullmatch(r'[0-9a-f]{40}', blob), 'Invalid blob inventory')
        inventory[path] = blob
    require(len(names) == len(set(names)) and set(names) == set(inventory) and len(names) >= 45,
            'Source inventory mismatch')
    return inventory


def finding_key(path, item):
    line, rule, severity, confidence = (item[key] for key in FIELDS)
    require(type(line) is int and line > 0 and isinstance(rule, str) and re.fullmatch(r'B[0-9]{3}', rule),
            'Invalid finding location or rule')
    require(severity in ('LOW', 'MEDIUM', 'HIGH', 'UNDEFINED') and confidence in ('LOW', 'MEDIUM', 'HIGH', 'UNDEFINED'),
            'Invalid finding rating')
    return path, line, rule, severity, confidence


def check(report, inventory, policy, rc):
    require(isinstance(report['errors'], list) and not report['errors'], 'Scanner errors')
    require(isinstance(report['metrics'], dict) and '_totals' in report['metrics'], 'Missing scan metrics')
    scanned = [filename(p) for p in report['metrics'] if p != '_totals']
    require(len(scanned) == len(set(scanned)) and set(scanned) == set(inventory), 'Incomplete static analysis')
    require(isinstance(report['results'], list), 'Invalid findings report')
    require(rc == (1 if report['results'] else 0), 'Scanner exit/report mismatch')
    require(set(policy) == {'schema', 'files'} and type(policy['schema']) is int and policy['schema'] == 1,
            'Invalid review schema')
    require(isinstance(policy['files'], list), 'Invalid review inventory')
    reviewed = {}
    paths = set()
    for entry in policy['files']:
        require(set(entry) == {'path', 'blob', 'findings'}, 'Invalid reviewed file entry')
        path = filename(entry['path'])
        require(path not in paths and path in inventory, 'Duplicate or absent reviewed file: ' + path)
        paths.add(path)
        require(entry['blob'] == inventory[path], 'Reviewed file changed: ' + path)
        require(isinstance(entry['findings'], list) and entry['findings'], 'Empty reviewed file entry')
        for item in entry['findings']:
            require(set(item) == set(FIELDS) | {'disposition', 'reason'}, 'Invalid review record')
            key = finding_key(path, item)
            require(key not in reviewed and key[3] in ('LOW', 'MEDIUM'), 'Duplicate or forbidden review')
            require(item['disposition'] in ('false_positive', 'controlled_risk') and
                    isinstance(item['reason'], str) and len(item['reason'].strip()) >= 20, 'Missing review rationale')
            reviewed[key] = item
    observed = set()
    for item in report['results']:
        key = finding_key(filename(item['filename']), item)
        require(key[0] in inventory and key not in observed, 'Invalid or duplicate observed finding')
        observed.add(key)
        require(key[3] in ('LOW', 'MEDIUM'), 'High or undefined severity requires correction/review')
    new = observed - reviewed.keys()
    stale = reviewed.keys() - observed
    for key in sorted(new):
        print('UNREVIEWED:', *key)
    for key in sorted(stale):
        print('STALE REVIEW:', *key)
    require(not new and not stale, 'SAST review mismatch')
    return collections.Counter(reviewed[key]['disposition'] for key in observed)


def main():
    work, policy_path = Path(sys.argv[1]), Path(sys.argv[2])
    inventory = read_inventory(work)
    report = load_json(work / 'report.json')
    policy = load_json(policy_path)
    counts = check(report, inventory, policy, int(sys.argv[3]))
    print('Python files scanned:', len(inventory))
    print('Reviewed findings:', sum(counts.values()), dict(sorted(counts.items())))
    print('Unreviewed findings: 0; stale reviews: 0')
    print('PASS: static security analysis gate')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, IndexError) as exc:
        sys.exit('FAIL: SAST gate: ' + str(exc))
