"""Bridge fresh Goss failures to the pinned, serial CIS remediation engine."""
import argparse
from collections import Counter
import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


def candidates(rows):
    if any(r["status"] not in (("PASS", "FAIL") if r["type"] == "Automated"
                               else ("PENDING",)) for r in rows):
        raise ValueError("Unreliable measurement; remediation blocked")
    return [r["id"] for r in rows if r["type"] == "Automated" and r["status"] == "FAIL"]


def prepare(report, ids, args):
    # Preserve the original evidence and trace. Never accept a CSV uploaded by the caller.
    baseline = Path("baseline")
    report.init(argparse.Namespace(run=baseline, action="audit", ids=",".join(ids)))
    for key in ids:
        for name in (f"evidence/{key}.txt", f"stderr/{key}.log"):
            shutil.copyfile(name, baseline / name)
        shutil.copytree(Path("steps") / key, baseline / "steps" / key / "current")
        report.append(argparse.Namespace(run=baseline, rule=key, status="FAIL", reason="Goss pre-check"))
    if report.finish(argparse.Namespace(run=baseline, interrupted=False)) != 1:
        raise RuntimeError("Expected a complete baseline of failing controls")
    cmd = ["bash", "commands/remediate.sh", "--reports-dir", "fixes", "--baseline", str(baseline)]
    if args.apply:
        cmd.append("--apply")
    if args.approve_forwarding:
        cmd.append("--approve-forwarding")
    result = subprocess.run(cmd)
    run, = Path("fixes").iterdir()
    _, _, rows = report.read_run(run)
    states = {r["status"] for r in rows}
    if "PENDING_CONFIRMATION" in states and not states.intersection({"ERROR", "FAILED"}) and result.returncode == 3:
        print("CONFIRM_FORWARDING")
    elif result.returncode not in (0, 3) and not states.intersection({"ERROR", "FAILED"}):
        raise RuntimeError("Unexpected CIS exit status")


def finish(report, rows, ids):
    changes = {}
    if ids:
        run, = Path("fixes").iterdir()
        _, meta, native = report.read_run(run)
        changes = {r["id"]: r for r in native}
        if meta["action"] != "remediation" or set(changes) != set(ids):
            raise ValueError("Unexpected remediation scope")
        print("CIS run:", run.name)
    counts = Counter()
    with open("remediation.csv", "x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["id", "before", "status", "reason"])
        for row in rows:
            key = row["id"]
            if row["type"] == "Manual":
                continue
            change = changes.get(key, {"status": "SKIPPED", "reason": "Already compliant (Goss PASS)"})
            status = change["status"]
            writer.writerow([key, row["status"], status, change["reason"]])
            counts[status] += 1
            if key in changes:
                print(f"[{status}] {key} {change['reason']}")
    with tarfile.open("remediation.tar.gz", "w:gz") as archive:
        for folder in ("baseline", "fixes"):
            if Path(folder).exists():
                archive.add(folder)
    print("Remediation |", " ".join(f"{s}={n}" for s, n in counts.items()) or "Manual only")
    return 2 if set(counts) - {"FIXED", "SKIPPED"} else 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["prepare", "confirm", "finish"])
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approve-forwarding", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    os.chdir(Path(__file__).resolve().parent)
    if os.geteuid() or not os.environ.get("SSH_CONNECTION") or os.environ.get("CIS_TEST_ROOT"):
        parser.error("Requires a live privileged SSH session")
    if args.approve_forwarding and not args.apply:
        parser.error("Forwarding approval requires --apply")
    os.environ["CIS_CONFIG"] = str(Path("defaults/lab.env").resolve(strict=True))
    sys.path.insert(0, str(Path("lib").resolve()))
    import report
    with open("results.csv", newline="") as stream:
        rows = list(csv.DictReader(stream))
    ids = candidates(rows)
    if args.phase == "prepare" and ids:
        prepare(report, ids, args)
    elif args.phase == "confirm":
        run, = Path("fixes").iterdir()
        # The upstream WordPress probe is optional. Require all v3 containers here.
        for container in ("cis-nginx-v3", "cis-wordpress-v3", "cis-mariadb-v3"):
            state = subprocess.check_output(["docker", "inspect", "--format", "{{.State.Running}}",
                                             container], text=True, timeout=10)
            if state.strip() != "true":
                raise RuntimeError(f"{container} is down, keeping rollback armed")
        return subprocess.run(["bash", "commands/confirm.sh", "--run", str(run)]).returncode
    elif args.phase == "finish":
        return finish(report, rows, ids)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
