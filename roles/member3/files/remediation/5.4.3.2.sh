#!/usr/bin/env bash

set -euo pipefail
shopt -s nullglob

target="/etc/profile.d/50-tmout.sh"
files=(/etc/*bashrc /etc/profile /etc/profile.d/*.sh)

# Refuse to overwrite conflicting shell configurations
for file in "${files[@]}"; do
    [[ "$file" == "$target" ]] && continue

    if grep -Pq '^[^#\n\r]*\bTMOUT\b' "$file"; then
        echo "Conflicting TMOUT configuration: $file"
        echo "Manual review required"
        exit 2
    fi
done

if [[ -f "$target" && ! -e "${target}.cis.bak" ]]; then
    cp -a "$target" "${target}.cis.bak"
fi

printf '%s\n' \
    '# Set TMOUT to 900 seconds' \
    'typeset -xr TMOUT=900' \
    > "$target"

chown root:root "$target"
chmod 644 "$target"

bash -n "$target"
