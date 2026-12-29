#!/usr/bin/env python3
"""Join an audit results.json with the output of crosscheck_probe.py by CIS ID.

Exit codes: 0 every Automated control agrees, 1 something differs or could not be
compared, 2 the input is unusable.
"""
import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path

MATCH, DIFF, UNKNOWN = "KHỚP", "LỆCH", "KHÔNG SO ĐƯỢC"
FIELDS = ("id", "ket_luan", "nhom", "doi_chung", "nhom_do_duoc", "doi_chung_do_duoc", "nguon_doi_chung")
MAX_GAP_MINUTES = 30


def latest_audit(directory):
    """Newest audit or re-audit; run folders start with a sortable UTC timestamp."""
    runs = sorted(p for p in Path(directory).glob("*/results.json")
                  if p.parent.name.endswith(("-audit", "-reaudit")))
    if not runs:
        raise ValueError(f"Chưa có lần audit nào trong {directory}")
    return runs[-1]


def load_probe(path):
    """SSH banners may precede the JSON object, which is always the last non-empty line."""
    lines = [line for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    if not lines:
        raise ValueError("Script đối chứng không trả về dữ liệu")
    data = json.loads(lines[-1])
    if not isinstance(data, dict) or data.get("kind") != "cis-crosscheck-probe":
        raise ValueError("Dữ liệu không phải của crosscheck_probe.py")
    return data


def by_id(rows, label):
    indexed = {}
    for row in rows:
        if row["id"] in indexed:
            raise ValueError(f"{label}: trùng mã {row['id']}")
        indexed[row["id"]] = row
    return indexed


def compare(audit, probe):
    group = by_id(audit["results"], "Kết quả nhóm")
    second = by_id(probe["results"], "Đối chứng")
    manual = {i for i, row in group.items() if row.get("type") == "Manual"}
    rows = []
    for rule_id in sorted((set(group) | set(second)) - manual, key=lambda i: [int(n) for n in i.split(".")]):
        ours, theirs = group.get(rule_id, {}), second.get(rule_id, {})
        a, b = ours.get("status", "THIẾU"), theirs.get("status", "THIẾU")
        comparable = a in ("PASS", "FAIL") and b in ("PASS", "FAIL")
        rows.append(dict(zip(FIELDS, (
            rule_id, (MATCH if a == b else DIFF) if comparable else UNKNOWN, a, b,
            " ".join(str(ours.get("actual", "")).split()), theirs.get("actual", ""), theirs.get("source", "")))))
    return rows, len(manual)


def minutes_apart(first, second):
    pattern = "%Y%m%dT%H%M%S%fZ"
    return abs((datetime.strptime(first, pattern) - datetime.strptime(second, pattern)).total_seconds()) / 60


def summarize(rows, manual, audit, probe):
    count = {name: sum(r["ket_luan"] == name for r in rows) for name in (MATCH, DIFF, UNKNOWN)}
    lines = [f"Kết quả nhóm: {audit['action']} lúc {audit['timestamp_utc']}, máy {audit['host']}",
             f"Đối chứng: lúc {probe['timestamp_utc']}, máy {probe['hostname']}",
             f"So {len(rows)} mục Automated: {count[MATCH]} khớp, {count[DIFF]} lệch, "
             f"{count[UNKNOWN]} không so được. {manual} mục Manual không đưa vào."]
    gap = minutes_apart(audit["timestamp_utc"], probe["timestamp_utc"])
    if gap > MAX_GAP_MINUTES:
        lines.append(f"CẢNH BÁO: hai lần đo cách nhau {gap:.0f} phút, máy có thể đã thay đổi. Nên chạy lại cis-audit.")
    return lines


def write_reports(folder, rows, summary):
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "crosscheck.csv").open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    def cell(value):
        return str(value).replace("|", "\\|")

    ordered = sorted(rows, key=lambda r: r["ket_luan"] == MATCH)
    text = ["# Đối chứng kết quả audit", "", *(f"- {line}" for line in summary), "",
            "| Mã | Kết luận | Nhóm | Đối chứng | Đối chứng đo được | Nguồn đọc |", "|---|---|---|---|---|---|"]
    text += ["| " + " | ".join(cell(r[k]) for k in (
        "id", "ket_luan", "nhom", "doi_chung", "doi_chung_do_duoc", "nguon_doi_chung")) + " |" for r in ordered]
    (folder / "crosscheck.md").write_text("\n".join(text) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--results", type=Path, help="results.json của một lần audit")
    source.add_argument("--workflow-dir", type=Path, help="reports/workflow/<máy>, lấy lần audit mới nhất")
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        path = args.results or latest_audit(args.workflow_dir)
        audit, probe = json.loads(path.read_text(encoding="utf-8")), load_probe(args.probe)
        if audit.get("action") not in ("audit", "reaudit"):
            raise ValueError(f"{path} không phải kết quả audit")
        rows, manual = compare(audit, probe)
        summary = summarize(rows, manual, audit, probe)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2
    for row in rows:
        print(f"[{row['ket_luan']}] {row['id']:<10} nhóm={row['nhom']:<5} đối chứng={row['doi_chung']:<5} | "
              f"{row['doi_chung_do_duoc']}")
    print("\n" + "\n".join(summary))
    write_reports(args.out, rows, summary)
    print(f"Báo cáo: {args.out / 'crosscheck.md'}")
    return 0 if all(r["ket_luan"] == MATCH for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
