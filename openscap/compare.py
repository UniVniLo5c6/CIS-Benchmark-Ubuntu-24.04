#!/usr/bin/env python3
"""Compare two OpenSCAP results.xml runs (cis-SCAP-compare)."""

import os, sys, xml.etree.ElementTree as ET
from pathlib import Path

NS = {"x": "http://checklists.nist.gov/xccdf/1.2"}
COLORS = {"PASS": "\033[32m", "FIXED": "\033[32m", "FAIL": "\033[31m", "NOTCHECKED": "\033[33m", "ERROR": "\033[35m"}
BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"

def paint(t, c): return f"{c}{t}{RESET}" if (c and not os.environ.get("NO_COLOR") and sys.stdout.isatty()) else t

def load_run(run_dir: Path):
    root = ET.parse(run_dir / "results.xml").getroot()
    titles = {r.attrib["id"]: r.findtext("x:title", r.attrib["id"], NS) for r in root.findall(".//x:Rule", NS)}
    out = {}
    for rr in root.findall(".//x:TestResult/x:rule-result", NS):
        res = rr.findtext("x:result", "unknown", NS).upper()
        if res == "NOTSELECTED": continue
        idref = rr.attrib["idref"]
        cid = idref.replace("xccdf_org.cis.ubuntu2404_rule_", "").replace("_", ".")
        out[cid] = (res, titles.get(idref, cid))
    return out

def main() -> int:
    base = Path(sys.argv[1])
    runs = sorted([p for p in base.glob("cis-scap-*") if p.is_dir() and (p / "results.xml").is_file()], key=lambda p: (p.name, p.stat().st_mtime_ns))
    if len(sys.argv) >= 4:
        b_dir = Path(sys.argv[2]) if Path(sys.argv[2]).is_dir() else (base / sys.argv[2])
        a_dir = Path(sys.argv[3]) if Path(sys.argv[3]).is_dir() else (base / sys.argv[3])
    else:
        if len(runs) < 2: raise SystemExit(f"Can it nhat 2 luot OpenSCAP trong {base} de so sanh.")
        b_dir, a_dir = runs[-2], runs[-1]

    import json
    bmeta = json.loads((b_dir / "metadata.json").read_text())
    ameta = json.loads((a_dir / "metadata.json").read_text())
    for field in ("host", "source_sha", "member", "rule"):
        if bmeta.get(field) != ameta.get(field):
            raise SystemExit(f"Cannot compare runs with different {field}: {b_dir.name}, {a_dir.name}")
    before, after = load_run(b_dir), load_run(a_dir)
    if set(before) != set(after):
        raise SystemExit("Cannot compare runs with different CIS IDs")
    ids = sorted(set(before) | set(after), key=lambda s: [int(p) if p.isdigit() else p for p in s.split(".")])
    print(paint(f"Before {b_dir.name}  ->  After {a_dir.name}", BOLD))
    print(f"{'CIS':<11} {'BEFORE':<13} {'AFTER':<13} {'DELTA':<16} {'TITLE'}")
    print(paint("-" * 96, DIM))
    tr = {}
    for cid in ids:
        bs, bt = before.get(cid, ("-", cid))
        as_, at = after.get(cid, ("-", bt))
        d = f"{bs} -> {as_}"; tr[d] = tr.get(d, 0) + 1
        dc = "\033[32m" if (bs != "PASS" and as_ in ("PASS", "FIXED")) else (DIM if bs == as_ else "\033[33m")
        print(f"{cid:<11} {paint(f'{bs:<13}', COLORS.get(bs, ''))} {paint(f'{as_:<13}', COLORS.get(as_, ''))} {paint(f'{d:<16}', dc)} {at}")
    print(paint("-" * 96, DIM))
    print(" | ".join(f"{k}: {v}" for k, v in sorted(tr.items())))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
