#!/usr/bin/env python3
"""Deploy a committed release via SSH, run a workflow on Victim, collect raw reports."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from integrity import verify_steps

ID = re.compile(r"\d+(?:\.\d+)+\Z")
SAFE_RUN = re.compile(r"[A-Za-z0-9T_-]+\Z")
COLORS = {"PASS": "32", "FIXED": "32", "ALREADY_COMPLIANT": "32",
          "FAIL": "31", "FAILED": "31", "ERROR": "31",
          "PENDING": "33", "SKIPPED": "33", "NOT_APPLICABLE": "33",
          "PENDING_CONFIRMATION": "33"}


def compact(value, limit=120):
    value = " ".join((value or "").split())
    return value if len(value) <= limit else value[:limit - 1] + "…"


def brief_report(rows, action, host, run_id, *, color=False, width=None):
    width = width or shutil.get_terminal_size(fallback=(100, 24)).columns
    with (ROOT / "defaults/controls.csv").open(newline="") as source:
        titles = {row["id"]: row["title"] for row in csv.DictReader(source)}
    print(f"{action.upper()} {host} | Run: {run_id}")
    counts = {}
    for row in rows:
        status = row["status"]
        counts[status] = counts.get(status, 0) + 1
        label = f"[{status}]"
        if color and status in COLORS:
            label = f"\033[{COLORS[status]}m{label}\033[0m"
        output_label = "Output:"
        expected_label = "Expected:"
        if color:
            output_label = f"\033[34m{output_label}\033[0m"
            expected_label = f"\033[34m{expected_label}\033[0m"
        actual = compact(row.get("actual"), max(12, width - 16))
        if not actual:
            actual = '(empty)'
        if status in {'ERROR', 'SKIPPED', 'FAILED', 'PENDING_CONFIRMATION'} or row['id'] == '1.2.2.1':
            actual = compact(row.get('reason') or actual, max(12, width - 16))
        expected = compact(row.get("expected"), max(12, width - 16))
        print(f"{label} {row['id']}  {titles.get(row['id'], '')}")
        if len(actual) + len(expected) + len("  Output:   |  Expected: ") <= width:
            print(f"  {output_label} {actual}  |  {expected_label} {expected}")
        else:
            print(f"  {output_label} {actual}")
            print(f"  {expected_label} {expected}")
    print(f"{len(rows)} records | " + " ".join(f"{key}={counts[key]}" for key in sorted(counts)))


def call(argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=600, **kwargs)


def ssh_args(config):
    return ["-F", str(config), "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]


def remote(ssh_config, host, script, *, capture=False):
    return call(["ssh", *ssh_args(ssh_config), host, "bash -s"],
                input=script.encode(),
                stdout=subprocess.PIPE if capture else None)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["audit", "reaudit", "remediate"])
    p.add_argument("--ssh-config", type=Path, required=True)
    p.add_argument("--config", type=Path, required=True, help="trusted lab.env for Victim")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--host", default="cis-victim-v3")
    p.add_argument("--controller", default="cis-controller-v3")
    p.add_argument("--commit", default="HEAD")
    p.add_argument("--rule")
    p.add_argument("--member", choices=["member1", "member2", "member3", "member4"])
    p.add_argument("--baseline", help="run ID on the same Victim")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--verbose", action="store_true", help="show the complete remote console output")
    for flag in ("firewall", "ssh", "tls", "forwarding", "shm"):
        p.add_argument("--approve-" + flag, action="store_true")
    a = p.parse_args()
    if a.rule and not ID.fullmatch(a.rule): p.error("invalid CIS rule ID")
    if a.rule and a.member: p.error("choose --rule or --member")
    if a.action == "reaudit" and (not a.baseline or a.rule or a.member):
        p.error("reaudit requires --baseline and inherits its selection")
    if a.action == "remediate" and not a.baseline:
        p.error("remediate requires --baseline")
    if a.action == "audit" and a.baseline: p.error("audit has no baseline")
    if a.apply and a.action != "remediate": p.error("--apply is for remediate")
    if a.baseline and not SAFE_RUN.fullmatch(a.baseline): p.error("baseline must be a run ID")
    for name in ("ssh_config", "config"):
        file = getattr(a, name).resolve()
        if not file.is_file() or file.stat().st_mode & 0o022:
            p.error(f"{name} must be an existing file without group/world write")
        setattr(a, name, file)
    commit = call(["git", "-C", str(ROOT), "rev-parse", "--verify",
                   "--end-of-options", a.commit + "^{commit}"],
                  stdout=subprocess.PIPE, text=True).stdout.strip()
    print(f"Running {a.action} on {a.host}...", flush=True)
    with tempfile.TemporaryDirectory(prefix="cis-deploy-") as temp:
        work = Path(temp)
        call(["bash", str(ROOT / "deployment/package-release.sh"), str(work), commit],
             stdout=subprocess.DEVNULL)
        archive = work / f"cis-assessment-{commit}.tar.gz"
        remote_base = f"/home/ubuntu/cis-assessment-releases/{commit}"
        q = shlex.quote
        if a.verbose: print(f"Deploy {commit} to {a.host}", flush=True)
        call(["ssh", *ssh_args(a.ssh_config), a.host,
              f"umask 077; mkdir -p {q(remote_base)} && tar -xzf - -C {q(remote_base)}"],
             input=archive.read_bytes())
        remote(a.ssh_config, a.host,
               f"test \"$(git -C {q(remote_base + '/source')} rev-parse HEAD)\" = {q(commit)}\n")
        call(["scp", "-q", *ssh_args(a.ssh_config), str(a.config),
              f"{a.host}:{remote_base}/lab.env"])
        args = ["bash", f"{remote_base}/source/commands/{a.action}.sh",
                "--reports-dir", f"{remote_base}/reports"]
        if a.rule: args += ["--rule", a.rule]
        if a.member: args += ["--member", a.member]
        if a.baseline: args += ["--baseline", f"{remote_base}/reports/{a.baseline}"]
        if a.apply: args += ["--apply"]
        for flag in ("firewall", "ssh", "tls", "forwarding", "shm"):
            if getattr(a, "approve_" + flag): args += ["--approve-" + flag]
        command = " ".join(q(v) for v in args)
        script = ("set -u\n"
                  f"cd {q(remote_base + '/source')} || exit 2\n"
                  f"sudo -n env CIS_CONFIG={q(remote_base + '/lab.env')} {command}\n"
                  "rc=$?\n"
                  f"printf 'REMOTE_EXIT=%s\\n' \"$rc\"\n"
                  "exit 0\n")
        result = remote(a.ssh_config, a.host, script, capture=True)
        output = result.stdout.decode(errors="replace")
        if a.verbose: print(output, end="", flush=True)
        matches = re.findall(r"Run directory: ([^\s]+)", output)
        codes = re.findall(r"REMOTE_EXIT=(\d+)", output)
        if len(matches) != 1 or len(codes) != 1 or not SAFE_RUN.fullmatch(Path(matches[0]).name):
            if not a.verbose: print(output, end="", file=sys.stderr)
            raise RuntimeError("remote run did not return one valid run directory and exit code")
        run = Path(matches[0]); run_id = run.name
        if run.parent != Path(remote_base) / "reports":
            raise RuntimeError("unexpected remote report path")
        # Only the explicitly approved forwarding transaction can confirm here.
        # SSH and UFW changes still require the operator's own fresh session.
        if (a.action == 'remediate' and a.apply and a.approve_forwarding
                and not a.approve_firewall and not a.approve_ssh and codes[0] == '3'
                and re.search(r'^\[PENDING_CONFIRMATION\] 3\.3\.1\.', output, re.M)):
            print("Reconnecting to verify SSH, services and forwarding before cancelling rollback...", flush=True)
            confirm = (f"cd {q(remote_base + '/source')} || exit 2\n"
                       f"sudo -n env CIS_CONFIG={q(remote_base + '/lab.env')} "
                       f"bash commands/confirm.sh --run {q(str(run))}\n"
                       "printf 'CONFIRM_EXIT=%s\\n' \"$?\"\n")
            checked = remote(a.ssh_config, a.host, confirm, capture=True).stdout.decode(errors='replace')
            if a.verbose:
                print(checked, end='')
            match = re.search(r'^CONFIRM_EXIT=(\d+)$', checked, re.M)
            codes = [match[1] if match else '2']
            if codes[0] not in ('0', '3'):
                print('Confirmation failed. Check rollback timer and re-audit.', file=sys.stderr)
        target = a.output.resolve() / a.host / run_id
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.mkdir(parents=True, exist_ok=False, mode=0o700)
        with (target / "report.tar.gz").open("wb") as f:
            call(["ssh", *ssh_args(a.ssh_config), a.host,
                  "sudo -n tar -czf - -C " + q(str(run.parent)) + " " + q(run_id)],
                 stdout=f)
        import tarfile
        with tarfile.open(target / "report.tar.gz") as tf:
            for member in tf.getmembers():
                parts = Path(member.name).parts
                if (not parts or parts[0] != run_id or ".." in parts or
                        not (member.isfile() or member.isdir())):
                    raise RuntimeError("unsafe report archive")
            tf.extractall(target, filter="data")
        report = target / run_id
        verify_steps(report, json.loads((report / "metadata.json").read_text()))
        with (report / "results.csv").open(newline="") as source:
            rows = list(csv.DictReader(source))
        for row in rows:
            evidence = report / row["evidence"]
            if not evidence.is_file() or hashlib.sha256(evidence.read_bytes()).hexdigest() != row["evidence_sha256"]:
                raise RuntimeError(f"evidence checksum mismatch: {row['id']}")
        (target / "remote-exit.json").write_text(json.dumps({"exit_code": int(codes[0]), "commit": commit,
                                                      "host": a.host, "run_id": run_id}, indent=2))
        os.chmod(target / "remote-exit.json", 0o600)
        controller_dir = f"/home/ubuntu/cis-reports/{a.host}/{run_id}"
        remote(a.ssh_config, a.controller,
               f"set -e; umask 077; mkdir -p {q(controller_dir)}\n")
        call(["scp", "-q", *ssh_args(a.ssh_config), str(target / "report.tar.gz"),
              f"{a.controller}:{controller_dir}/report.tar.gz"])
        if not a.verbose:
            brief_report(rows, a.action, a.host, run_id,
                         color=sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb")
        else:
            print("Controller archive:", controller_dir + "/report.tar.gz", flush=True)
        print("Collected:", report, flush=True)
        return int(codes[0])


if __name__ == "__main__":
    try: sys.exit(main())
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
