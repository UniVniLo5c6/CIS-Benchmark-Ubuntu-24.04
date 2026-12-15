#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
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
    systemctl stop apport.service
    systemctl mask apport.service
fi

echo "Automatic Error Reporting disabled"
