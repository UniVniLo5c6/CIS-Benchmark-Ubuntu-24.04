#!/usr/bin/env python3
"""Validate a rule's raw audit output against its repository contract."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def validate(rule, output, audit_rc):
    contract = json.loads((ROOT / 'expected' / f'{rule}.json').read_text())
    if contract['id'] != rule or contract['type'] != 'Automated':
        raise ValueError('invalid expected contract')
    patterns = contract['pass_stdout_patterns']
    if not patterns or not all(isinstance(p, str) and p for p in patterns):
        raise ValueError('missing pass output patterns')
    if audit_rc != 0:
        return audit_rc if audit_rc in (1, 4) else 2
    actual = Path(output).read_text(errors='replace')
    missing = [pattern for pattern in patterns if not re.search(pattern, actual, re.MULTILINE)]
    if missing:
        print(f"Output differs from expected/{rule}.json; unmatched patterns: {missing}", file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rule', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--audit-rc', type=int, required=True)
    args = parser.parse_args()
    try:
        return validate(args.rule, args.output, args.audit_rc)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, re.error) as exc:
        print(f'Expected contract error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
