"""Generate Goss commands from the pinned CIS release and grade the collected evidence."""
import argparse
from collections import Counter
import csv
import datetime
import json
import hashlib
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile


def write_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def write_suite(path, rows, data):
    """Keep the generated Goss file readable while retaining exact commands."""
    lines = [
        "# Generated from the pinned CIS source. Edit the generator, not this report.",
        "# Expected describes the policy. The pinned Bash adapter checks it.",
        "command:",
    ]
    previous_member = None
    for row in rows:
        key = row["id"]
        item = data["command"][key]
        if row["member"] != previous_member:
            lines.extend(("", f"  # {row['member']}"))
            previous_member = row["member"]
        lines.extend((
            f"  # {key} | {row['type']} | {row['title']}",
            f"  # Expected: {row['expected']}",
            f"  {json.dumps(key)}:",
            "    exec: >-",
            f"      CIS_STEP_DIR=steps/{key} bash audit/{key}.sh",
            f"      > evidence/{key}.txt 2> stderr/{key}.log",
            f"    exit-status: {item['exit-status']}",
            f"    timeout: {item['timeout']}",
            "",
        ))
    Path(path).write_text("\n".join(lines).rstrip() + "\n")


def select(rule="", member=""):
    with open("defaults/controls.csv", newline="") as stream:
        rows = list(csv.DictReader(stream))
    ids = {r["id"] for r in rows}
    if len(rows) != 28 or len(ids) != 28 or any(not re.fullmatch(r"\d+(?:\.\d+)+", i) for i in ids):
        raise ValueError("Expected 28 distinct numeric CIS IDs")
    if Counter(r["type"] for r in rows) != {"Automated": 20, "Manual": 8}:
        raise ValueError("Expected 20 Automated and 8 Manual controls")
    if rule and member:
        raise ValueError("Choose rule or member, not both")
    chosen = [r for r in rows if (not rule or r["id"] == rule) and (not member or r["member"] == member)]
    if not chosen:
        raise ValueError(f"No matching CIS control: rule={rule}, member={member}")
    return chosen


def suite(rows):
    commands = {}
    for row in rows:
        key = row["id"]
        contract = json.loads(Path(f"expected/{key}.json").read_text())
        if (contract["id"], contract["type"]) != (key, row["type"]) or not Path(f"audit/{key}.sh").is_file():
            raise ValueError(f"Invalid audit mapping for {key}")
        # Only validated numeric IDs enter the shell command.
        commands[key] = {
            "exec": (f"CIS_STEP_DIR=steps/{key} bash audit/{key}.sh "
                     f"> evidence/{key}.txt 2> stderr/{key}.log"),
            "exit-status": 0,
            "timeout": 300000,
        }
    return {"command": commands}


def grade(row, item, trace):
    rc = (item.get("matcher-result") or {}).get("actual")
    if (item.get("err") or item.get("skipped") or item.get("property") != "exit-status"
            or type(rc) is not int or item.get("successful") is not (rc == 0)
            or trace.get("rule") != row["id"] or trace.get("adapter_rc") != rc):
        return "ERROR", str(item.get("err") or "Missing or inconsistent execution trace")
    if rc == 0:
        return ("PENDING" if row["type"] == "Manual" else "PASS"), ""
    if rc == 1 and row["type"] == "Automated":
        return "FAIL", ""
    return "ERROR", trace.get("error") or f"Audit returned {rc}"


def collect(rows, data):
    items = data["results"]
    if Counter(i["resource-id"] for i in items) != Counter(r["id"] for r in rows):
        raise ValueError("Goss returned missing, duplicate or unknown controls")
    by_id = {it["resource-id"]: it for it in items}
    result = []
    for row in rows:
        key = row["id"]
        try:
            trace = json.loads(Path(f"steps/{key}/result.json").read_text())
            status, reason = grade(row, by_id[key], trace)
        except (OSError, ValueError) as exc:
            status, reason = "ERROR", str(exc)
        out = Path(f"evidence/{key}.txt")
        err = Path(f"stderr/{key}.log")
        if not out.is_file() or not err.is_file():
            status, reason = "ERROR", "Missing stdout/stderr"
        if status == "ERROR" and err.is_file():
            reason = err.read_text(errors="replace").strip() or reason
        text = out.read_text(errors="replace") if out.exists() else ""
        # Keep the original streams in evidence.tar.gz, not in spreadsheet cells.
        preview = " ".join(text.split())[:180]
        if preview.startswith(("=", "+", "-", "@")):
            preview = "'" + preview
        result.append(dict(id=key, member=row["member"], type=row["type"], status=status,
                           title=row["title"], expected=row["expected"], output=preview,
                           reason=" ".join(reason.split())[:280], evidence=str(out), stderr=str(err)))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--action", choices=["audit", "remediate", "reaudit"], default="audit")
    parser.add_argument("--mode", choices=["scan", "dry-run", "apply"], default="scan")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--rule", default="")
    parser.add_argument("--member", default="")
    args = parser.parse_args()
    os.umask(0o077)
    rows = select(args.rule, args.member)
    if Path("goss.yaml").exists():
        write_suite("goss.expected.yaml", rows, suite(rows))
        try:
            if Path("goss.yaml").read_bytes() != Path("goss.expected.yaml").read_bytes():
                raise ValueError("Pre-generated Goss commands differ from the pinned CIS selection")
        finally:
            Path("goss.expected.yaml").unlink()
    else:
        write_suite("goss.yaml", rows, suite(rows))
    for folder in ("evidence", "stderr", "steps"):
        Path(folder).mkdir()
    start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    proc = subprocess.run(["./goss", "-g", "goss.yaml", "validate", "--format", "json",
                           "--max-concurrent", "3"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"Goss exited {proc.returncode}: {proc.stderr.decode(errors='replace')[:400]}")
    goss_result = json.loads(proc.stdout)
    write_json("goss.json", goss_result)
    results = collect(rows, goss_result)
    totals = Counter(r["status"] for r in results)
    with open("results.csv", "w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    config = Path(os.environ.get("CIS_CONFIG", "defaults/lab.env"))
    write_json("metadata.json", dict(source_commit=args.commit, host=platform.node(),
               action=args.action, mode=args.mode, rule=args.rule, member=args.member,
               machine=hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),
               config=hashlib.sha256(config.read_bytes() if config.is_file() else b"").hexdigest(),
               results_sha256=hashlib.sha256(Path("results.csv").read_bytes()).hexdigest(),
               os=platform.freedesktop_os_release().get("PRETTY_NAME"), uid=os.geteuid(),
               started_at=start, goss_rc=proc.returncode, counts=totals,
               ids=[r["id"] for r in results]))
    with tarfile.open("evidence.tar.gz", "w:gz") as archive:
        for folder in ("evidence", "stderr", "steps"):
            archive.add(folder)
    for row in results:
        print(f"[{row['status']:<7}] {row['id']:<11} {row['title']}")
        if len(results) == 1:
            print("  Output:", row["output"] or "(empty)")
            print("  Expected:", row["expected"])
        if row["reason"]:
            print("  Reason:", row["reason"])
    print(f"{len(results)}/{len(rows)} records | " +
          " ".join(f"{k}={totals[k]}" for k in ("PASS", "FAIL", "PENDING", "ERROR")))
    return 2 if totals["ERROR"] else 1 if totals["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
