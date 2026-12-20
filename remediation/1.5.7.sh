#!/usr/bin/env bash
# Site adapter for CIS configuration instructions and lab safety checks.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail
export LC_ALL=C

config="/etc/default/apport"

if dpkg-query -W -f='${Status}' apport 2>/dev/null \
    | grep -qx 'install ok installed'; then

    if [[ ! -f "$config" ]]; then
        echo "Missing $config"
        exit 2
    fi

    # Backup original configuration
    if [[ ! -e "${config}.cis.bak" ]]; then
        cp -a "$config" "${config}.cis.bak"
    fi

    # Disable automatic error reporting
    if grep -Eq '^[[:space:]]*enabled[[:space:]]*=' "$config"; then
        sed -i -E \
            's/^[[:space:]]*enabled[[:space:]]*=.*/enabled=0/' \
            "$config"
    else
        printf '\nenabled=0\n' >> "$config"
    fi
fi

load_state=$(systemctl show apport.service \
    --property=LoadState --value)

if [[ "$load_state" != "not-found" ]]; then
    cis_step 01-cmd.sh
    cis_step 02-cmd.sh
else
    cis_step 01-cmd.sh "Unit not found"
    cis_step 02-cmd.sh "Unit not found"
fi

echo "Automatic Error Reporting disabled"
