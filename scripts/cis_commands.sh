#!/usr/bin/env bash
CIS_PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIS_VENV="${CIS_VENV:-$HOME/.venvs/ansible}"

# CIS operations must run on Controller.
cis_run() {
    echo "[CIS | Local] [ERROR] CIS operations must run on Controller."
    echo "[CIS | Local] [INFO] Run 'cis-connect' first."
    return 1
}

cis-audit() { cis_run; }
cis-remediate() { cis_run; }
cis-reaudit() { cis_run; }
cis-verify() { cis_run; }
cis-status() { cis_run; }
cis-resetWKFL() { cis_run; }

cis-ssh() {
    echo "[CIS | Local] [ERROR] 'cis-ssh' (Controller -> Victim) must run on Controller."
    echo "[CIS | Local] [INFO] Run 'cis-connect' first, then run 'cis-ssh' on Controller."
    return 1
}

cis-refresh() {
    echo "[CIS | Local] Refreshing Controller-v3 SSH ingress..."
    bash "$CIS_PROJECT_DIR/scripts/cis_refresh_v3.sh" "$@"
}

cis-connect() {
    local config="$CIS_PROJECT_DIR/deployment/ssh_config.v3.local"
    if [[ ! -f "$config" ]]; then
        echo "[CIS | Local] [ERROR] V3 SSH config not found: $config"
        return 1
    fi
    echo "[CIS | Local] Connecting to cis-controller-v3..."
    ssh -F "$config" cis-controller-v3 "$@"
}

cis-web() {
    echo "[CIS | Local] Starting local CIS control web UI..."
    python3 "$CIS_PROJECT_DIR/scripts/control_web.py" "$@"
}
