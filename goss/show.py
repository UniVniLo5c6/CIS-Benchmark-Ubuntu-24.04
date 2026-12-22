#!/usr/bin/env python3
"""Pretty viewer for Goss CIS run reports (latest run, specific run, or single rule detail)."""

import csv
import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path

COLORS = {
    "PASS": "\033[32m",
    "FIXED": "\033[32m",
    "FAIL": "\033[31m",
    "FAILED": "\033[31m",
    "PENDING": "\033[33m",
    "SKIPPED": "\033[36m",
    "ERROR": "\033[35m",
    "PENDING_CONFIRMATION": "\033[33m",
}
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def paint(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if (code and use_color()) else text


def trunc(text: str, width: int) -> str:
    s = " ".join((text or "").split())
    if len(s) <= width:
        return s
    return s[: max(1, width - 3)] + "..."


def find_latest_run(base_dir: Path) -> Path:
    runs = [p for p in base_dir.glob("cis-goss-*") if p.is_dir() and (p / "results.csv").is_file()]
    if not runs:
        raise SystemExit(f"Khong tim thay bao cao Goss nao trong: {base_dir}")
    return max(runs, key=lambda p: (p.name, p.stat().st_mtime_ns))


def resolve_target(base_dir: Path, args: list[str]) -> tuple[Path, str | None]:
    run_dir = None
    rule_id = None
    for a in args:
        if re.fullmatch(r"\d+(?:\.\d+)+", a):
            rule_id = a
        elif Path(a).is_dir():
            run_dir = Path(a)
        elif (base_dir / a).is_dir():
            run_dir = base_dir / a
        else:
            raise SystemExit(f"Khong tim thay run hoac rule ID hop le: {a}")
    if run_dir is None:
        run_dir = find_latest_run(base_dir)
    return run_dir, rule_id


def load_meta(run_dir: Path) -> dict:
    p = run_dir / "metadata.json"
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def load_remediation_map(run_dir: Path) -> dict[str, str]:
    p = run_dir / "remediation.csv"
    if not p.is_file():
        return {}
    out = {}
    with p.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            cid = row.get("id") or row.get("rule_id")
            st = row.get("status") or row.get("remediation")
            if cid and st:
                out[cid] = st
    return out


def show_table(run_dir: Path) -> int:
    meta = load_meta(run_dir)
    rem_map = load_remediation_map(run_dir)
    rows = list(csv.DictReader((run_dir / "results.csv").open(encoding="utf-8", newline="")))

    term_w = min(max(shutil.get_terminal_size((118, 40)).columns, 96), 132)
    action = meta.get("action") or meta.get("goss_action") or ("remediate" if rem_map else "audit")
    host = meta.get("host") or meta.get("target") or run_dir.parent.name
    commit = str(meta.get("source_sha") or meta.get("commit") or "")[:10]
    ts = meta.get("timestamp") or meta.get("created_at") or meta.get("finished_at") or ""

    header_parts = [f"Run: {run_dir.name}", f"Host: {host}", f"Action: {action}"]
    if commit:
        header_parts.append(f"Commit: {commit}")
    if ts:
        header_parts.append(f"Time: {ts}")
    print(paint(" | ".join(header_parts), BOLD))
    print(paint("-" * term_w, DIM))

    has_rem = bool(rem_map)
    fixed_w = 9 + 1 + 7 + 1 + 9 + 1 + 8 + 1 + (10 if has_rem else 0)
    avail = max(40, term_w - fixed_w - 2)
    title_w = min(42, int(avail * 0.52))
    out_w = max(20, avail - title_w - 1)

    if has_rem:
        print(f"{'ID':<9} {'MEMBER':<7} {'TYPE':<9} {'STATUS':<8} {'REMED':<9} {'TITLE':<{title_w}} {'OUTPUT'}")
    else:
        print(f"{'ID':<9} {'MEMBER':<7} {'TYPE':<9} {'STATUS':<8} {'TITLE':<{title_w}} {'OUTPUT'}")
    print(paint("-" * term_w, DIM))

    counts: dict[str, int] = {}
    auto_pass = 0
    auto_total = 0

    for r in rows:
        cid = r.get("id", "")
        member = r.get("member", "")
        rtype = r.get("type", "")
        st = r.get("status", "")
        counts[st] = counts.get(st, 0) + 1
        if rtype == "Automated":
            auto_total += 1
            if st in ("PASS", "FIXED"):
                auto_pass += 1

        st_col = paint(f"{st:<8}", COLORS.get(st, ""))
        title = trunc(r.get("title", ""), title_w)
        out = trunc(r.get("output", ""), out_w)
        if has_rem:
            rem = rem_map.get(cid, "-")
            rem_col = paint(f"{rem:<9}", COLORS.get(rem, DIM))
            print(f"{cid:<9} {member:<7} {rtype:<9} {st_col} {rem_col} {title:<{title_w}} {out}")
        else:
            print(f"{cid:<9} {member:<7} {rtype:<9} {st_col} {title:<{title_w}} {out}")

    print(paint("-" * term_w, DIM))
    summary = " | ".join(
        paint(f"{k}: {v}", COLORS.get(k, ""))
        for k, v in sorted(counts.items())
    )
    pct = (auto_pass / auto_total * 100.0) if auto_total else 0.0
    print(f"Total: {len(rows)} | {summary} | Automated PASS: {auto_pass}/{auto_total} ({pct:.1f}%)")
    return 0


def show_rule(run_dir: Path, rule_id: str) -> int:
    rows = list(csv.DictReader((run_dir / "results.csv").open(encoding="utf-8", newline="")))
    row = next((r for r in rows if r.get("id") == rule_id), None)
    if not row:
        raise SystemExit(f"Khong tim thay rule {rule_id} trong {run_dir.name}")

    st = row.get("status", "")
    print(paint(f"=== CIS {rule_id} | {row.get('title', '')} ===", BOLD))
    print(f"Run      : {run_dir.name}")
    print(f"Member   : {row.get('member', '')} | Type: {row.get('type', '')}")
    print(f"Status   : {paint(st, COLORS.get(st, ''))}")
    print(f"Expected : {row.get('expected', '')}")
    if row.get("reason"):
        print(f"Reason   : {row.get('reason')}")
    print(f"Output   : {row.get('output', '')}")

    tar_path = run_dir / "evidence.tar.gz"
    ev_name = row.get("evidence") or f"evidence/{rule_id}.txt"
    if tar_path.is_file():
        with tarfile.open(tar_path, "r:gz") as tf:
            names = tf.getnames()
            match = next((n for n in names if n == ev_name or n.endswith(f"/{ev_name}")), None)
            if match:
                content = tf.extractfile(match).read().decode("utf-8", errors="replace").strip()
                print(paint(f"\n--- Evidence ({ev_name}) ---", DIM))
                print(content or "(empty)")
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: show.py <reports_host_dir> [run_name|run_path] [rule_id]", file=sys.stderr)
        return 2
    base_dir = Path(sys.argv[1])
    run_dir, rule_id = resolve_target(base_dir, sys.argv[2:])
    if rule_id:
        return show_rule(run_dir, rule_id)
    return show_table(run_dir)


if __name__ == "__main__":
    raise SystemExit(main())
