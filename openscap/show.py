#!/usr/bin/env python3
"""Pretty color viewer for OpenSCAP CIS run reports (cis-SCAP-show)."""

import json, os, shutil, sys, xml.etree.ElementTree as ET
from pathlib import Path

NS = {"x": "http://checklists.nist.gov/xccdf/1.2"}
COLORS = {"PASS": "\033[32m", "FIXED": "\033[32m", "FAIL": "\033[31m", "NOTCHECKED": "\033[33m", "NOTAPPLICABLE": "\033[36m", "ERROR": "\033[35m"}
BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"

def paint(t, c): return f"{c}{t}{RESET}" if (c and not os.environ.get("NO_COLOR") and sys.stdout.isatty()) else t

def main() -> int:
    base = Path(sys.argv[1])
    if len(sys.argv) >= 3:
        arg = sys.argv[2]
        run_dir = Path(arg) if Path(arg).is_dir() else (base / arg)
    else:
        runs = [p for p in base.glob("cis-scap-*") if p.is_dir() and (p / "results.xml").is_file()]
        if not runs: raise SystemExit(f"Khong tim thay bao cao OpenSCAP nao trong: {base}")
        run_dir = max(runs, key=lambda p: (p.name, p.stat().st_mtime_ns))

    meta = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8")) if (run_dir / "metadata.json").is_file() else {}
    root = ET.parse(run_dir / "results.xml").getroot()
    titles = {r.attrib["id"]: r.findtext("x:title", r.attrib["id"], NS) for r in root.findall(".//x:Rule", NS)}
    rows = []
    for rr in root.findall(".//x:TestResult/x:rule-result", NS):
        res = rr.findtext("x:result", "unknown", NS).upper()
        if res == "NOTSELECTED": continue
        idref = rr.attrib["idref"]
        cid = idref.replace("xccdf_org.cis.ubuntu2404_rule_", "").replace("_", ".")
        rows.append((cid, res, titles.get(idref, cid)))
    rows.sort(key=lambda x: [int(p) if p.isdigit() else p for p in x[0].split(".")])

    w = min(max(shutil.get_terminal_size((100, 40)).columns, 86), 120)
    hdr = [f"Run: {run_dir.name}", f"Host: {meta.get('host', run_dir.parent.name)}", f"Action: {meta.get('action', 'audit')}"]
    if meta.get("action") == "remediate": hdr.append("Mode: APPLY" if meta.get("apply") else "Mode: DRY-RUN")
    print(paint(" | ".join(hdr), BOLD))
    print(paint("-" * w, DIM))
    print(f"{'RULE ID':<11} {'STATUS':<13} {'TITLE'}")
    print(paint("-" * w, DIM))
    cnt = {}
    for cid, res, title in rows:
        cnt[res] = cnt.get(res, 0) + 1
        print(f"{cid:<11} {paint(f'{res:<13}', COLORS.get(res, ''))} {title}")
    print(paint("-" * w, DIM))
    print("Total:", len(rows), "|", " | ".join(paint(f"{k}: {v}", COLORS.get(k, "")) for k, v in sorted(cnt.items())))
    print("HTML :", run_dir / "report.html")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
