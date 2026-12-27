#!/usr/bin/env python3
"""Persist CIS results and enforce audit -> remediation -> re-audit states."""

import argparse
import csv
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

AUDIT_STATUSES = {"PASS", "FAIL", "ERROR", "PENDING"}
REMEDIATION_STATUSES = {"FIXED", "SKIP", "FAILED", "ERROR"}


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def host_dir(root, host):
    if not isinstance(host, str) or not host or "/" in host or ".." in host:
        raise ValueError("Invalid host name")
    return root / host


def read_state(root, host):
    path = host_dir(root, host) / "state.json"
    if not path.exists():
        return {"host": host, "failSystem": False, "remediate": False, "baseline": None,
                "failRemediate": False, "failed_remediation_ids": []}
    state = json.loads(path.read_text(encoding="utf-8"))
    state.setdefault("failRemediate", False)
    state.setdefault("failed_remediation_ids", [])
    return state


def preflight(root, host, action):
    state = read_state(root, host)
    if action == "audit" and state["failSystem"]:
        raise ValueError(
            "Workflow chua hoan tat (failSystem=True tu luot truoc). "
            "Hay chay 'cis-remediate <member|all>' roi 'cis-reaudit all' truoc khi chay 'cis-audit' moi."
        )
    if action == "remediate" and not state["failSystem"]:
        raise ValueError(
            "Chua co loi can sua (failSystem=False). Hay chay 'cis-audit all' truoc khi chay 'cis-remediate'."
        )
    if action == "reaudit" and (not state["failSystem"] or not state["remediate"]):
        raise ValueError(
            f"Chua hoan tat remediation (failSystem={state['failSystem']}, remediate={state['remediate']}). "
            "Hay chay 'cis-remediate <member|all>' thanh cong truoc khi chay 'cis-reaudit'."
        )
    if action == "reaudit" and not state.get("baseline"):
        raise ValueError("Khong tim thay baseline audit de so sanh.")
    return state


def index_results(results, allowed):
    if not isinstance(results, list):
        raise ValueError("Results must be a list")
    indexed = {}
    for row in results:
        rule_id = str(row.get("id", ""))
        status = row.get("status")
        if not rule_id or rule_id in indexed or status not in allowed:
            raise ValueError(f"Invalid or duplicate result: {rule_id!r} ({status!r})")
        indexed[rule_id] = row
    return indexed


def load_baseline(path):
    run = Path(path)
    if not run.is_absolute():
        raise ValueError("Baseline path must be absolute")
    return json.loads((run / "results.json").read_text(encoding="utf-8"))


def sync_flags(directory, state):
    for key, name in (("failSystem", "failSystem.flag"), ("remediate", "remediate.flag"),
                      ("failRemediate", "failRemediate.flag")):
        path = directory / name
        if state[key]:
            path.write_text("ON\n", encoding="utf-8")
        else:
            path.unlink(missing_ok=True)


def record(root, action, payload):
    host = payload.get("host")
    directory = host_dir(root, host)
    members = payload.get("members")
    results = payload.get("results")
    if not isinstance(members, list) or not members or len(set(members)) != len(members):
        raise ValueError("Invalid member selection")
    if not isinstance(results, list):
        raise ValueError("Results must be a list")
    state = preflight(root, host, action)
    allowed = REMEDIATION_STATUSES if action == "remediate" else AUDIT_STATUSES
    data_error = None
    try:
        current = index_results(results, allowed)
    except (ValueError, AttributeError) as error:
        data_error = str(error)
        current = {str(row.get("id")): row for row in results
                   if isinstance(row, dict) and row.get("id")}
    counts = Counter(row.get("status", "INVALID") if isinstance(row, dict) else "INVALID"
                     for row in results)
    expected_override = payload.get("expected_total")
    if action == "remediate":
        expected = None
    elif expected_override is not None:
        if type(expected_override) is not int or expected_override <= 0:
            raise ValueError("expected_total must be a positive integer")
        expected = expected_override
    else:
        expected = len(members) * 7
    complete = (len(current) == expected if expected is not None else bool(current)) and not data_error
    comparison_error = data_error
    changes = []
    if action == "reaudit":
        previous = load_baseline(state["baseline"])
        before = index_results(previous["results"], AUDIT_STATUSES)
        if previous.get("action") != "audit" or previous.get("host") != host:
            comparison_error = "Baseline action or host differs"
        elif previous.get("members") != members:
            comparison_error = "Baseline member selection differs"
        if set(before) != set(current):
            comparison_error = "Rule IDs differ from baseline"
        for rule_id in sorted(set(before) | set(current)):
            changes.append({
                "id": rule_id,
                "before": before.get(rule_id, {}).get("status", "MISSING"),
                "after": current.get(rule_id, {}).get("status", "MISSING"),
            })
    if action == "remediate":
        outcome = "COMPLETED" if complete and not (counts["FAILED"] or counts["ERROR"]) else "FAILED"
    elif not complete or counts["ERROR"] or comparison_error:
        outcome = "ERROR"
    elif counts["FAIL"]:
        outcome = "FAIL"
    elif counts["PENDING"]:
        outcome = "REVIEW"
    else:
        outcome = "PASS"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    destination = directory / f"{timestamp}-{action}"
    directory.mkdir(parents=True, exist_ok=True)
    destination.mkdir()
    report = {"action": action, "host": host, "members": members,
              "timestamp_utc": timestamp, "results": results}
    write_json(destination / "results.json", report)
    if changes:
        with (destination / "comparison.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=("id", "before", "after"))
            writer.writeheader()
            writer.writerows(changes)
    if action == "audit":
        state["baseline"] = str(destination) if outcome in {"FAIL", "ERROR"} else None
        state["failSystem"] = outcome in {"FAIL", "ERROR"}
        state["remediate"] = False
    elif action == "remediate":
        failed_ids = set(state["failed_remediation_ids"])
        failed_ids.update(str(row['id']) for row in results if isinstance(row, dict)
                          and row.get('id') and row.get('status') in {'FAILED', 'ERROR'})
        state["failed_remediation_ids"] = sorted(failed_ids)
        state["failRemediate"] = bool(failed_ids) or bool(data_error) or not complete
        state["last_remediation"] = str(destination)
        state["pre_remediation_run"] = state.get("last_audit_run", state.get("baseline"))
        state["remediate"] = outcome == "COMPLETED"
    else:
        failed_ids = set(state["failed_remediation_ids"])
        remediation_path = state.get("last_remediation")
        reference_path = state.get("pre_remediation_run")
        remediation = load_baseline(remediation_path) if remediation_path else {"results": []}
        previous_check = load_baseline(reference_path) if reference_path else previous
        previous_results = index_results(previous_check["results"], AUDIT_STATUSES)
        attempted = {str(row['id']) for row in remediation['results']
                     if row.get('status') in {'FIXED', 'FAILED', 'ERROR'}}
        for rule_id in attempted:
            old = previous_results.get(rule_id, {}).get("status", "MISSING")
            new = current.get(rule_id, {}).get("status", "MISSING")
            if old == "FAIL" and new == "FAIL":
                failed_ids.add(rule_id)
            elif new == "PASS":
                failed_ids.discard(rule_id)
        state["failed_remediation_ids"] = sorted(failed_ids)
        state["failRemediate"] = bool(failed_ids)
        state["failSystem"] = outcome in {"FAIL", "ERROR"}
        state["remediate"] = False
        if outcome in {"PASS", "REVIEW"}:
            state["baseline"] = None
            state["failRemediate"] = False
            state["failed_remediation_ids"] = []
    if action in {"audit", "reaudit"}:
        state["last_audit_run"] = str(destination)
    state["last_run"] = str(destination)
    state["last_outcome"] = outcome
    state["updated_utc"] = timestamp
    summary = {
        "action": action, "host": host, "outcome": outcome, "expected": expected,
        "total": len(current), "complete": complete,
        "counts": dict(sorted(counts.items())), "data_error": data_error,
        "comparison_error": comparison_error,
        "failSystem": state["failSystem"], "remediate": state["remediate"],
        "failRemediate": state["failRemediate"],
        "failed_remediation_ids": state["failed_remediation_ids"],
        "baseline": state["baseline"],
        "manual_review": [row["id"] for row in results if isinstance(row, dict)
                          and row.get("type") == "Manual" and row.get("status") == "PENDING"],
    }
    if changes:
        summary["transitions"] = dict(sorted(Counter(
            f"{row['before']}->{row['after']}" for row in changes
        ).items()))
    write_json(destination / "summary.json", summary)
    if outcome == "PASS":
        write_json(destination / "pass-report.json", summary)
    write_json(directory / "state.json", state)
    sync_flags(directory, state)
    print(f"{action.upper()} {host} | {outcome} | {len(current)} records")
    print(f"Flags: failSystem={state['failSystem']} remediate={state['remediate']} failRemediate={state['failRemediate']}")
    if comparison_error:
        print(f"Comparison error: {comparison_error}")
    if summary["manual_review"]:
        print("Manual review: " + ", ".join(summary["manual_review"]))
    if changes:
        print("Transitions: " + ", ".join(
            f"{key}={value}" for key, value in summary["transitions"].items()))
        for row in changes:
            print(f"{row['id']}  {row['before']} -> {row['after']}")
    if state["failed_remediation_ids"]:
        print("failRemediate: " + ", ".join(state["failed_remediation_ids"]))
    print(f"Report: {destination}")
    print(f"Results: {destination / 'results.json'}")
    if outcome == "PASS":
        print(f"Pass report: {destination / 'pass-report.json'}")
    print(f"State: {directory / 'state.json'}")
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("audit", "remediate", "reaudit"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--host")
    args = parser.parse_args()
    root = args.root.expanduser().resolve()
    try:
        if args.check:
            if not args.host:
                raise ValueError("--host is required for --check")
            state = preflight(root, args.host, args.action)
            print(f"READY {args.action} {args.host} | failSystem={state['failSystem']} remediate={state['remediate']}")
        else:
            record(root, args.action, json.load(sys.stdin))
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        parser.exit(2, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()
