#!/usr/bin/env bash
# Source this file in a local interactive Bash shell; functions accept arguments.
CIS_ALIAS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_ALIAS_SSH_CONFIG="${CIS_ALIAS_SSH_CONFIG:-$CIS_ALIAS_ROOT/deployment/ssh_config.local}"
CIS_ALIAS_LAB_CONFIG="${CIS_ALIAS_LAB_CONFIG:-$CIS_ALIAS_ROOT/defaults/lab.env}"
CIS_ALIAS_REPORTS="${CIS_ALIAS_REPORTS:-$CIS_ALIAS_ROOT/reports}"

cis-audit() {
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" audit \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-reaudit() {
    if [[ ${1:-} != --baseline && ${1:-} != --help && ${1:-} != -h ]]; then
        printf 'Usage: cis-reaudit --baseline RUN_ID\n' >&2
        return 2
    fi
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" reaudit \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-remediate() {
    if [[ ${1:-} != --baseline && ${1:-} != --help && ${1:-} != -h ]]; then
        printf 'Usage: cis-remediate --baseline RUN_ID --rule CIS_ID [--apply]\n' >&2
        return 2
    fi
    python3 "$CIS_ALIAS_ROOT/commands/remote.py" remediate \
        --ssh-config "$CIS_ALIAS_SSH_CONFIG" --config "$CIS_ALIAS_LAB_CONFIG" \
        --output "$CIS_ALIAS_REPORTS" "$@"
}

cis-show() {
    local run=${1:-} rule=''
    if [[ -z $run || $run =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
        [[ -z $run ]] || rule=$run
        run=$(python3 - "$CIS_ALIAS_REPORTS" <<'PY'
from pathlib import Path
import sys
paths=list((Path(sys.argv[1])/'cis-victim-02').glob('*/*/results.csv'))
if not paths:raise SystemExit('No collected report; run cis-audit first')
print(max(paths,key=lambda p:p.stat().st_mtime_ns).parent)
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

cis-connect() { ssh -F "$CIS_ALIAS_SSH_CONFIG" cis-controller-02; }
cis-ssh() { ssh -F "$CIS_ALIAS_SSH_CONFIG" cis-victim-02; }

cis-ip() {
    aws ec2 describe-instances --region us-east-1 \
        --filters Name=tag:Name,Values=cis-controller-02,cis-victim-02 \
        --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,State:State.Name,Public:PublicIpAddress,Private:PrivateIpAddress}' \
        --output table
    printf 'SSH inventory: %s\n' "$CIS_ALIAS_SSH_CONFIG"
}
