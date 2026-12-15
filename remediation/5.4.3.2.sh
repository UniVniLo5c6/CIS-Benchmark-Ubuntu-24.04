#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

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
    '# Interactive Bash timeout; this is not a timeout for every shell or application' \
    "TMOUT=$CIS_EXPECT_TMOUT_MAX" \
    'readonly TMOUT' \
    'export TMOUT' \
    > "$target"

chown root:root "$target"
chmod 644 "$target"

bash -n "$target"
