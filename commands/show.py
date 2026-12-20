#!/usr/bin/env python3
"""Show collected run results and the unchanged output for one CIS ID."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from integrity import verify_steps


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", type=Path, help="collected run directory containing results.csv")
    p.add_argument("--rule", help="show full stdout/stderr for this CIS ID")
    a = p.parse_args()
    run = a.run.resolve()
    if (run / 'metadata.json').is_file():
        verify_steps(run, json.loads((run / 'metadata.json').read_text()))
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
            print(f"\n--- EXPECTED (recorded) ---\n{row['expected']}")
            for phase in ('before', 'fix', 'current'):
                directory = run / 'steps' / a.rule / phase
                if not (directory / 'result.json').exists():
                    continue
                trace = json.loads((directory / 'result.json').read_text())
                spec = trace.get('expected', {})
                if phase == 'fix':
                    plan = trace['plan']
                    print(f"--- fix | CIS pp. {plan['printed_pages']} | {plan['source']} | wrapper rc={trace.get('wrapper_rc')} ---")
                    if plan.get('adapter'):
                        print(plan['adapter'])
                else:
                    print(f"--- {phase} | CIS p.{spec.get('benchmark_printed_page', '?')} | {spec.get('matcher', '?')} ---")
                for step in trace['steps']:
                    name = step['file']
                    if 'skipped' in step:
                        print(f"{name} skipped: {step['skipped']}")
                        continue
                    if phase == 'fix':
                        print(f"{name} rc={step['rc']}")
                        continue
                    print(f"{name} rc={step['rc']} pipeline={step['pipeline']}")
                    if name == 'lab-check':
                        print((directory / 'lab-check.out').read_text(errors='replace').strip())
                if trace.get('error'):
                    print(trace['error'])
                print('Steps:', directory)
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
