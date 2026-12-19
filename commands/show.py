#!/usr/bin/env python3
"""Show collected run results and the unchanged output for one CIS ID."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", type=Path, help="collected run directory containing results.csv")
    p.add_argument("--rule", help="show full stdout/stderr for this CIS ID")
    a = p.parse_args()
    run = a.run.resolve()
    with (run / "results.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows: raise ValueError("empty report")
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("duplicate CIS ID in report")
    for row in rows:
        if a.rule and row["id"] != a.rule: continue
        evidence = run / "evidence" / (row["id"] + ".txt")
        if row["evidence"] != "evidence/" + row["id"] + ".txt" or hashlib.sha256(evidence.read_bytes()).hexdigest() != row["evidence_sha256"]:
            raise ValueError("evidence changed or missing: " + row["id"])
        print(f"{row['id']:14} {row['status']:22} {row['reason'] or row['actual'][:100]}")
        if a.rule:
            contract = Path(__file__).resolve().parents[1] / "expected" / (a.rule + ".json")
            if contract.is_file():
                expected = json.loads(contract.read_text())
                print(f"\n--- EXPECTED (repo adaptation; CIS page {expected['benchmark_printed_page']}) ---")
                print(expected['criterion'])
                print('Output patterns:', *expected['pass_stdout_patterns'], sep='\n  ')
            for label, path in (("STDOUT", run / "evidence" / (a.rule + ".txt")),
                                ("STDERR", run / "stderr" / (a.rule + ".log"))):
                print(f"\n--- {label}: {path} ---")
                print(path.read_text(errors="replace"))
            for suffix in ("before.txt", "fix.txt"):
                path = run / "evidence" / (a.rule + "." + suffix)
                if path.is_file():
                    print(f"\n--- {path} ---")
                    print(path.read_text(errors="replace"))
            for suffix in ("before.log", "fix.log"):
                path = run / "stderr" / (a.rule + "." + suffix)
                if path.is_file():
                    print(f"\n--- {path} ---")
                    print(path.read_text(errors="replace"))
    if a.rule and not any(r["id"] == a.rule for r in rows):
        raise ValueError("ID not present in report")
    print(f"\nCSV: {run / 'results.csv'}")
    comparison = run / "comparison.csv"
    if comparison.is_file(): print(f"Comparison: {comparison}")


if __name__ == "__main__":
    try: main()
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
