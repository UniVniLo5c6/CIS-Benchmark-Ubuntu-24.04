#!/usr/bin/env bash

set -euo pipefail
export LC_ALL=C

config="/etc/apt/apt.conf.d/60-no-weak-dependencies"

# Backup existing configuration
if [[ -f "$config" && ! -e "${config}.cis.bak" ]]; then
    cp -a "$config" "${config}.cis.bak"
fi

# Apply CIS configuration
printf '%s\n' \
    'APT::Install-Recommends "0";' \
    'APT::Install-Suggests "0";' \
    > "$config"

chown root:root "$config"
chmod 644 "$config"

# Display effective configuration
/usr/bin/apt-config dump |
    grep -E '^APT::Install-(Recommends|Suggests)[[:space:]]'
