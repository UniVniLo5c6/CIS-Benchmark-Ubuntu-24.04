#!/usr/bin/env bash

CIS_CONTROLLER_PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_CONTROLLER_VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

cis_controller_run() (
    set -euo pipefail

    local action="${1:-}"
    local member="${2:-all}"
    local members
    local manual_file
    local inventory="inventory/hosts.ini"

    cd "$CIS_CONTROLLER_PROJECT_DIR"
    source "$CIS_CONTROLLER_VENV/bin/activate"

    case "$action" in
        audit|remediation|re_audit|verify_application) ;;
        *)
            echo "[ERROR] Invalid action"
            exit 1
            ;;
    esac

    if [[ -z "${CIS_TARGET:-}" || -z "${CIS_TARGET_IP:-}" ]]; then
        echo "[ERROR] CIS_TARGET and CIS_TARGET_IP are required"
        exit 1
    fi

    if [[ ! "$CIS_TARGET" =~ ^[a-zA-Z0-9-]+$ ]]; then
        echo "[ERROR] Invalid target name"
        exit 1
    fi

    if [[ ! -f "$inventory" ]]; then
        echo "[ERROR] Inventory not found"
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

assert hosts == [target], "Unexpected victim group"

host = meta[target]

assert host.get("ansible_host") == expected_ip, "Target IP mismatch"
assert host.get("private_ip") == expected_ip, "Private IP mismatch"

addresses = json.loads(
    subprocess.check_output(["ip", "-j", "-4", "addr", "show"])
)

local_ips = {
    addr["local"]
    for interface in addresses
    for addr in interface.get("addr_info", [])
}

assert host.get("member4_tls_target") in local_ips, \
    "Command must run on the EC2 Controller"

print("[PASS] Controller and Victim validated")
' "$CIS_TARGET" "$CIS_TARGET_IP"

    echo "[TARGET] $CIS_TARGET ($CIS_TARGET_IP)"
    echo "[ACTION] $action"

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
                echo "[ERROR] Select initial or final"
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
            echo "[ERROR] Select member1-4 or all"
            exit 1
            ;;
    esac

    echo "[MEMBER] $member"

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
        -e "member4_tls_approved=${CIS_APPROVE_TLS:-false}"
)

cis-audit() {
    cis_controller_run audit "${1:-all}"
}

cis-remediate() {
    if [[ "$#" -ne 1 ]]; then
        echo "Usage: cis-remediate member1|member2|member3|member4|all"
        return 1
    fi

    cis_controller_run remediation "$1"
}

cis-reaudit() {
    cis_controller_run re_audit "${1:-all}"
}

cis-verify() {
    cis_controller_run verify_application "${1:-final}"
}
