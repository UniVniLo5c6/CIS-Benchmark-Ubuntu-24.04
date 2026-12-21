"""Compare two complete Goss scans of the same machine, selection and policy."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import re

RUN = re.compile(r"cis-goss-\d{8}T\d{6}Z-[a-zA-Z0-9_-]+")
IDENTITY = ("host", "machine", "uid", "source_commit", "config", "ids")


def read_rows(path, ids):
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    if not ids or len(set(ids)) != len(ids) or [r["id"] for r in rows] != ids:
        raise ValueError(f"Missing, duplicate or unexpected IDs in {path}")
    return {r["id"]: r for r in rows}


def load_scan(folder):
    meta = json.loads((folder / "metadata.json").read_text())
    path = folder / "results.csv"
    if meta["results_sha256"] != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError(f"Changed measurement in {folder}")
    rows = read_rows(path, meta["ids"])
    if Counter(r["status"] for r in rows.values()) != meta["counts"]:
        raise ValueError(f"Inconsistent counts in {folder}")
    return meta, rows


def lookup(root, name):
    if not RUN.fullmatch(name) or (root / name).is_symlink():
        raise ValueError(f"Invalid Goss run ID: {name}")
    return root / name


def select_pair(root, before, after):
    folders = sorted((p for p in root.iterdir() if RUN.fullmatch(p.name)
                      and p.is_dir() and not p.is_symlink()), reverse=True)
    if not after:
        latest = next((p for p in folders if (p / "comparison.csv").is_file()), None)
        if not latest:
            raise ValueError("Run cis-goss-reaudit first")
        after = latest.name
    current = lookup(root, after)
    new, rows = load_scan(current)
    if new["action"] == "remediate":
        raise ValueError("The remediation scan is a pre-check. Run cis-goss-reaudit")
    saved = current / "comparison.csv"
    if saved.exists() and not before:
        with saved.open(newline="") as stream:
            before = next(csv.DictReader(stream))["before_id"]
    for folder in ([lookup(root, before)] if before else folders):
        if not before and (folder.name >= after or not (folder / "metadata.json").exists()):
            continue
        old = json.loads((folder / "metadata.json").read_text())
        if not before and old.get("action") not in ("audit", "remediate"):
            continue
        if old["started_at"] >= new["started_at"] or any(old.get(k) != new[k] for k in IDENTITY):
            continue
        old, prior = load_scan(folder)
        fixes = {}
        if old["action"] == "remediate":
            automated = [i for i, r in prior.items() if r["type"] == "Automated"]
            if automated:
                fixes = read_rows(folder / "remediation.csv", automated)
            if any(r["before"] != prior[i]["status"] for i, r in fixes.items()):
                raise ValueError("Remediation does not match its Goss pre-check")
        return folder, current, prior, rows, fixes
    raise ValueError("No earlier compatible baseline. Check machine, scope, commit and config")


def compare(root, before="", after=""):
    folder, current, prior, rows, fixes = select_pair(root, before, after)
    print(f"Before {folder.name}  ->  After {current.name}")
    print(f"{'CIS':<13} {'BEFORE':<9} {'REMEDIATION':<21} AFTER")
    records = []
    counts = Counter()
    for key, row in rows.items():
        a, b = prior[key]["status"], row["status"]
        status = fixes.get(key, {}).get("status", "-")
        change = f"{a} -> {b}"
        counts[change] += 1
        print(f"{key:<13} {a:<9} {status:<21} {b}")
        records.append(dict(id=key, before=a, remediation=status, after=b, change=change,
                            reason=fixes.get(key, {}).get("reason", ""), title=row["title"],
                            before_output=prior[key]["output"], after_output=row["output"],
                            expected=row["expected"], before_id=folder.name, after_id=current.name))
    dest = current / "comparison.csv"
    if dest.exists():
        with dest.open(newline="") as stream:
            if list(csv.DictReader(stream)) != records:
                dest = current / f"comparison-{folder.name}.csv"
    if not dest.exists():
        with dest.open("x", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=records[0])
            writer.writeheader()
            writer.writerows(records)
    print(" | ".join(f"{k}: {v}" for k, v in counts.items()))
    print("Comparison:", dest)
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--before", default="")
    parser.add_argument("--after", default="")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        compare(args.root, args.before, args.after)
    except (OSError, ValueError, KeyError, StopIteration) as exc:
        parser.error(str(exc))
