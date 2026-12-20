#!/usr/bin/env bash
# Confirm ONLY this run's network changes after a fresh Controller SSH session.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$root/lib/run.sh" || exit 2
. "$root/lib/network.sh" || exit 2
[[ $# == 2 && $1 == --run && $EUID == 0 && -z ${CIS_TEST_ROOT:-} ]] || {
    echo 'Usage: sudo bash commands/confirm.sh --run REMEDIATION_RUN_DIR' >&2; exit 2;
}
run=$2
metadata=$(python3 "$REPORT_TOOL" metadata --run "$run") || exit 2
old=$(python3 -c 'import json,sys;m=json.loads(sys.argv[1]);assert m["action"]=="remediation";print(m["ssh_connection"])' "$metadata") || exit 2
current=$(cis_ssh_connection)
[[ -n $old && -n $current && $old != "$current" ]] || { echo 'ERROR: open a NEW SSH connection from Controller before confirming' >&2; exit 2; }
export CIS_ORIGINAL_SSH_CONNECTION=$current
cis_network_preflight || exit 2
load_rules || exit 2
pending=$(python3 - "$run/results.csv" <<'PY'
import csv,sys
for row in csv.DictReader(open(sys.argv[1])):
    if row['status']=='PENDING_CONFIRMATION':print(row['id'])
PY
) || exit 2
if grep -q '^3\.3\.1\.' <<< "$pending"; then
    python3 - "$run/results.csv" <<'PY' || exit 2
import csv,sys
with open(sys.argv[1]) as f:
    for row in csv.DictReader(f):
        if row['id'].startswith('3.3.1.') and row['status'] in ('ERROR','FAILED'):
            raise SystemExit('Forwarding checks incomplete, keep rollback armed')
PY
fi
[[ -n $pending ]] || { echo 'ERROR: no pending network rules in this run' >&2; exit 2; }
declare -A units=()
for id in $pending; do
    case $id in
        3.3.1.[123]) unit="cis-ipv4-$(basename "$run")" ;;
        4.1.4) unit="cis-layout-ufw-$(basename "$run")" ;;
        5.1.24) unit=cis-5-1-24-rollback ;;
        *) echo 'ERROR: unexpected pending control' >&2; exit 2 ;;
    esac
    systemctl is-active --quiet "$unit.timer" || { echo "ERROR: timer inactive/already fired: $unit" >&2; exit 2; }
    systemctl is-active --quiet "$unit.service" && { echo "ERROR: rollback already running: $unit" >&2; exit 2; }
    bash "$root/audit/$id.sh" || exit 2
    units["$unit.timer"]=1
done
for unit in "${!units[@]}"; do
    systemctl stop "$unit" || exit 2
    systemctl is-active --quiet "$unit" && exit 2
done
python3 - "$run" "$metadata" "$current" <<'PY' || exit 2
import json,os,sys
from pathlib import Path
run=Path(sys.argv[1]);meta=json.loads(sys.argv[2]);os.umask(0o077)
proof={k:meta[k] for k in ['run_id','host_id']}
proof.update(current_ssh=sys.argv[3],checks=['fresh-ssh','dns','http','mtls','audit','timers-cancelled'])
with (run/'confirmation.json').open('x') as f:json.dump(proof,f)
PY
python3 "$REPORT_TOOL" confirmed --run "$run"
