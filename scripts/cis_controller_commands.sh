#!/usr/bin/env bash

CIS_CONTROLLER_PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_CONTROLLER_VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

_cis_resolve_inventory() {
    if [[ -n "${CIS_INVENTORY:-}" ]]; then
        printf '%s\n' "$CIS_INVENTORY"
    elif [[ -f "$CIS_CONTROLLER_PROJECT_DIR/inventory/v3.yml" ]]; then
        printf '%s\n' "inventory/v3.yml"
    else
        printf '%s\n' "inventory/hosts.ini"
    fi
}

_cis_load_v3_defaults() {
    if [[ -r "$HOME/cis-v3-lab.env" ]]; then
        # shellcheck disable=SC1090
        source "$HOME/cis-v3-lab.env"
    fi
    if [[ -z "${CIS_TARGET:-}" && -n "${CIS_VICTIM_IP:-}" ]]; then
        CIS_TARGET="cis-victim-v3"
    fi
    if [[ -z "${CIS_TARGET_IP:-}" && -n "${CIS_VICTIM_IP:-}" ]]; then
        CIS_TARGET_IP="$CIS_VICTIM_IP"
    fi
}

cis_controller_run() (
    set -euo pipefail

    local action="${1:-}"
    local member="${2:-all}"
    local members
    local manual_file
    local inventory

    cd "$CIS_CONTROLLER_PROJECT_DIR"
    _cis_load_v3_defaults

    if [[ -f "$CIS_CONTROLLER_VENV/bin/activate" ]]; then
        # shellcheck disable=SC1090
        source "$CIS_CONTROLLER_VENV/bin/activate"
    elif ! command -v ansible-playbook >/dev/null 2>&1; then
        echo "[CIS | Controller] [ERROR] ansible-playbook not found (checked $CIS_CONTROLLER_VENV and PATH)."
        echo "[CIS | Controller] [INFO] Install Ansible venv: python3 -m venv ~/.venvs/ansible && ~/.venvs/ansible/bin/pip install ansible-core==2.17.14"
        exit 1
    fi

    inventory="$(_cis_resolve_inventory)"

    case "$action" in
        audit|remediation|re_audit|verify_application) ;;
        *)
            echo "[CIS | Controller] [ERROR] Invalid action: $action"
            exit 1
            ;;
    esac

    if [[ ! -f "$inventory" ]]; then
        echo "[CIS | Controller] [ERROR] Inventory not found: $inventory"
        exit 1
    fi

    if [[ "$action" == "verify_application" && "$member" == "v3" ]]; then
        echo "[CIS | Controller] [ACTION] verify_v3 (inventory: $inventory)"
        ansible-playbook \
            -i "$inventory" \
            playbooks/verify_v3.yml
        exit 0
    fi

    if [[ -z "${CIS_TARGET:-}" || -z "${CIS_TARGET_IP:-}" ]]; then
        echo "[CIS | Controller] [ERROR] CIS_TARGET and CIS_TARGET_IP are required."
        echo "[CIS | Controller] [INFO] Example: export CIS_TARGET=cis-victim-v3 CIS_TARGET_IP=172.31.97.46"
        exit 1
    fi

    if [[ ! "$CIS_TARGET" =~ ^[a-zA-Z0-9-]+$ ]]; then
        echo "[CIS | Controller] [ERROR] Invalid target name: $CIS_TARGET"
        exit 1
    fi

    ansible-inventory -i "$inventory" --list |
        python3 -c '
import json
import sys
import ipaddress
import subprocess

data = json.load(sys.stdin)
target, expected_ip = sys.argv[1:]

ipaddress.IPv4Address(expected_ip)

hosts = data.get("victim", {}).get("hosts", [])
meta = data.get("_meta", {}).get("hostvars", {})
logger_hosts = data.get("logger", {}).get("hosts", [])

assert hosts == [target], f"Unexpected victim group: {hosts}"

host = meta[target]
resolved_ip = host.get("ansible_host") or host.get("private_ip")
assert resolved_ip == expected_ip, f"Target IP mismatch: {resolved_ip} != {expected_ip}"
assert host.get("private_ip") == expected_ip, "Private IP mismatch"

addresses = json.loads(
    subprocess.check_output(["ip", "-j", "-4", "addr", "show"])
)

local_ips = {
    addr["local"]
    for interface in addresses
    for addr in interface.get("addr_info", [])
}

# On v2, Controller is also member4_tls_target. On v3, Logger is a separate host group.
if not logger_hosts:
    assert host.get("member4_tls_target") in local_ips, \
        "Command must run on the EC2 Controller"
else:
    assert expected_ip not in local_ips, "Do not run CIS controller commands directly on Victim"

print("[CIS | Controller] [PASS] Controller and Victim validated")
' "$CIS_TARGET" "$CIS_TARGET_IP"

    echo "[CIS | Controller] [TARGET] $CIS_TARGET ($CIS_TARGET_IP)"
    echo "[CIS | Controller] [ACTION] $action"

    if [[ "$action" == "verify_application" ]]; then
        case "$member" in
            initial)
                ansible-playbook \
                    -i "$inventory" \
                    playbooks/verify_application.yml \
                    --limit "$CIS_TARGET" \
                    -e '{"cis_verify_remote_log":false}'
                ;;
            final)
                ansible-playbook \
                    -i "$inventory" \
                    playbooks/verify_application.yml \
                    --limit "$CIS_TARGET"
                ;;
            *)
                echo "[CIS | Controller] [ERROR] Usage: cis-verify [v3|initial|final]"
                exit 1
                ;;
        esac

        exit 0
    fi

    case "$member" in
        member1|member2|member3|member4)
            members="[\"$member\"]"
            ;;
        all)
            members='["member1","member2","member3","member4"]'
            ;;
        *)
            echo "[CIS | Controller] [ERROR] Usage: cis-${action} [member1|member2|member3|member4|all]"
            exit 1
            ;;
    esac

    echo "[CIS | Controller] [MEMBER] $member"

    python3 scripts/init_manual_results.py \
        --target "$CIS_TARGET" \
        --ip "$CIS_TARGET_IP"

    manual_file="manual_results.${CIS_TARGET}.${CIS_TARGET_IP}.yml"

    ANSIBLE_STDOUT_CALLBACK=cis_report \
        ansible-playbook \
        -i "$inventory" \
        "playbooks/${action}.yml" \
        --limit "$CIS_TARGET" \
        -e "{\"cis_members\":$members}" \
        -e "cis_manual_results_file=$manual_file" \
        -e "member2_ufw_outgoing_approved=${CIS_APPROVE_UFW:-false}" \
        -e "member2_sshd_listen_approved=${CIS_APPROVE_SSH:-false}" \
        -e "member4_tls_approved=${CIS_APPROVE_TLS:-false}" \
        -e "cis_approve_custom_high_risk=${CIS_APPROVE_CUSTOM_HIGH_RISK:-false}"
)

cis-audit() {
    cis_controller_run audit "${1:-all}"
}

cis-remediate() {
    if [[ "$#" -ne 1 ]]; then
        echo "[CIS | Controller] Usage: cis-remediate <member1|member2|member3|member4|all>"
        return 1
    fi

    cis_controller_run remediation "$1"
}

cis-reaudit() {
    cis_controller_run re_audit "${1:-all}"
}

cis-verify() {
    local mode="${1:-v3}"
    cis_controller_run verify_application "$mode"
}

cis-status() {
    local target="${1:-}"
    if [[ -z "$target" ]]; then
        _cis_load_v3_defaults
        target="${CIS_TARGET:-}"
    fi
    if [[ -z "$target" ]]; then
        echo "[CIS | Controller] Usage: cis-status [target]  (or export CIS_TARGET=...)"
        return 1
    fi
    local state_file="$CIS_CONTROLLER_PROJECT_DIR/reports/workflow/$target/state.json"
    if [[ ! -f "$state_file" ]]; then
        echo "[CIS | Controller] No workflow state yet for $target (ready for cis-audit)."
        return 0
    fi
    echo "[CIS | Controller] Workflow state ($target):"
    cat "$state_file"
}

cis-resetWKFL() {
    local target="${1:-}"
    if [[ -z "$target" ]]; then
        _cis_load_v3_defaults
        target="${CIS_TARGET:-}"
    fi
    if [[ -z "$target" ]]; then
        echo "[CIS | Controller] Usage: cis-resetWKFL [target]  (or export CIS_TARGET=...)"
        return 1
    fi
    if [[ ! "$target" =~ ^[a-zA-Z0-9-]+$ ]]; then
        echo "[CIS | Controller] [ERROR] Invalid target name: $target"
        return 1
    fi
    local dir="$CIS_CONTROLLER_PROJECT_DIR/reports/workflow/$target"
    mkdir -p "$dir"
    rm -f "$dir/failSystem.flag" "$dir/remediate.flag" "$dir/failRemediate.flag"
    python3 -c '
import json, sys
from datetime import datetime, timezone
from pathlib import Path

target = sys.argv[1]
path = Path(sys.argv[2]) / "state.json"
state = {
    "host": target,
    "failSystem": False,
    "remediate": False,
    "baseline": None,
    "failRemediate": False,
    "failed_remediation_ids": [],
    "last_outcome": "RESET",
    "updated_utc": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"),
}
path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
' "$target" "$dir"
    echo "[CIS | Controller] Workflow reset for $target (flags cleared, past reports preserved). Ready for cis-audit."
}

cis-ssh() {
    local ssh_v3="$HOME/.ssh/cis-v3.conf"
    local target_ip="${CIS_TARGET_IP:-}"
    local ssh_user="${CIS_VICTIM_USER:-ubuntu}"
    local ssh_key="${CIS_CONTROLLER_SSH_KEY:-$HOME/.ssh/cis-controller}"
    local ssh_cfg="$CIS_CONTROLLER_PROJECT_DIR/deployment/ssh_config.v3.local"

    if [[ -r "$ssh_v3" ]]; then
        echo "[CIS | Controller] SSH to cis-victim-v3 via $ssh_v3..."
        ssh -F "$ssh_v3" cis-victim-v3 "$@"
        return $?
    fi
    if [[ -n "$target_ip" && -f "$ssh_key" ]]; then
        echo "[CIS | Controller] SSH to Victim ($ssh_user@$target_ip)..."
        ssh -i "$ssh_key" -o IdentitiesOnly=yes "$ssh_user@$target_ip" "$@"
        return $?
    fi
    if [[ -f "$ssh_cfg" ]]; then
        echo "[CIS | Controller] SSH to cis-victim-v3 via $ssh_cfg..."
        ssh -F "$ssh_cfg" cis-victim-v3 "$@"
        return $?
    fi
    echo "[CIS | Controller] [ERROR] Cannot SSH to Victim: missing ~/.ssh/cis-v3.conf and $ssh_key."
    return 1
}

# Measure the 26 Automated controls a second time with a separate read-only probe
# and join the outcome with the latest audit (or the given results.json) by CIS ID.
cis-crosscheck() (
    set -uo pipefail
    cd "$CIS_CONTROLLER_PROJECT_DIR" || exit 2
    _cis_load_v3_defaults

    local target="${CIS_TARGET:-cis-victim-v3}"
    local out="reports/crosscheck/$target/$(date -u +%Y%m%dT%H%M%SZ)"
    local source=(--workflow-dir "reports/workflow/$target")
    [[ -n "${1:-}" ]] && source=(--results "$1")

    if [[ ! "$target" =~ ^[a-zA-Z0-9-]+$ ]]; then
        echo "[CIS | Controller] [ERROR] Invalid target name: $target"
        exit 2
    fi
    mkdir -p "$out" || exit 2
    if ! cis-ssh 'sudo -n python3 -I -' < scripts/crosscheck_probe.py > "$out/probe.json"; then
        echo "[CIS | Controller] [ERROR] Probe failed on $target; see $out/probe.json"
        exit 2
    fi
    python3 scripts/crosscheck_report.py "${source[@]}" --probe "$out/probe.json" --out "$out"
)
