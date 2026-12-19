#!/usr/bin/env bash
# Source in an interactive Bash shell on local or Controller; functions accept arguments.
CIS_ALIAS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_ALIAS_HOST="${CIS_ALIAS_HOST:-cis-victim-v3}"
CIS_ALIAS_CONTROLLER="${CIS_ALIAS_CONTROLLER:-cis-controller-v3}"
CIS_ALIAS_LOGGER="${CIS_ALIAS_LOGGER:-cis-logger-v3}"
CIS_ALIAS_SSH_CONFIG="${CIS_ALIAS_SSH_CONFIG:-$CIS_ALIAS_ROOT/deployment/ssh_config.v3.local}"
CIS_ALIAS_LAB_CONFIG="${CIS_ALIAS_LAB_CONFIG:-$CIS_ALIAS_ROOT/deployment/lab.env.v3.local}"
CIS_ALIAS_REPORTS="${CIS_ALIAS_REPORTS:-$CIS_ALIAS_ROOT/reports}"

cis-audit() {
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" audit \
        --host "$CIS_ALIAS_HOST" --controller "$CIS_ALIAS_CONTROLLER" \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-reaudit() {
    if [[ ${1:-} != --baseline && ${1:-} != --help && ${1:-} != -h ]]; then
        printf 'Usage: cis-reaudit --baseline RUN_ID\n' >&2
        return 2
    fi
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" reaudit \
        --host "$CIS_ALIAS_HOST" --controller "$CIS_ALIAS_CONTROLLER" \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-remediate() {
    if [[ ${1:-} != --baseline && ${1:-} != --help && ${1:-} != -h ]]; then
        printf 'Usage: cis-remediate --baseline RUN_ID --rule CIS_ID [--apply]\n' >&2
        return 2
    fi
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" remediate \
        --host "$CIS_ALIAS_HOST" --controller "$CIS_ALIAS_CONTROLLER" \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-show() {
    local run=${1:-} rule=''
    if [[ -z $run || $run =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
        [[ -z $run ]] || rule=$run
        run=$(python3 - "$CIS_ALIAS_REPORTS" "$CIS_ALIAS_HOST" "$rule" <<'PY'
from pathlib import Path
import json
import sys
paths=list((Path(sys.argv[1])/sys.argv[2]).glob('*/*/results.csv'))
matches=[]
for path in paths:
    meta=json.loads((path.parent/'metadata.json').read_text())
    if meta.get('action') not in ('audit','reaudit'):continue
    if sys.argv[3] and sys.argv[3] not in meta.get('expected_ids',[]):continue
    matches.append((path,meta))
if not matches:raise SystemExit('No matching audit report; run cis-audit first')
if sys.argv[3]:chosen=max(matches,key=lambda pair:pair[0].stat().st_mtime_ns)
else:chosen=max(matches,key=lambda pair:(len(pair[1]['expected_ids']),pair[0].stat().st_mtime_ns))
print(chosen[0].parent)
PY
) || return 2
    else
        shift
    fi
    if [[ -n $rule ]]; then
        python3 "$CIS_ALIAS_ROOT/commands/show.py" "$run" --rule "$rule"
    else
        python3 "$CIS_ALIAS_ROOT/commands/show.py" "$run" "$@"
    fi
}

cis-connect() { ssh -F "$CIS_ALIAS_SSH_CONFIG" "$CIS_ALIAS_CONTROLLER" "$@"; }
cis-ssh() { ssh -F "$CIS_ALIAS_SSH_CONFIG" "$CIS_ALIAS_HOST" "$@"; }
cis-logger() { ssh -F "$CIS_ALIAS_SSH_CONFIG" "$CIS_ALIAS_LOGGER" "$@"; }
cis-refresh() { bash "$CIS_ALIAS_ROOT/commands/refresh-ssh-ip.sh" "$@"; }

cis-ip() {
    if command -v aws >/dev/null; then
        aws ec2 describe-instances --region us-east-1 \
            --filters "Name=tag:Name,Values=$CIS_ALIAS_CONTROLLER,$CIS_ALIAS_HOST,$CIS_ALIAS_LOGGER" \
            --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,State:State.Name,Public:PublicIpAddress,Private:PrivateIpAddress}' \
            --output table
    else
        printf 'AWS CLI is unavailable here; SSH inventory only.\n'
    fi
    printf 'SSH inventory: %s\n' "$CIS_ALIAS_SSH_CONFIG"
}
