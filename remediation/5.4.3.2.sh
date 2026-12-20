#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
shopt -s nullglob
target=/etc/profile.d/50-tmout.sh
cis_regular_target "$target"
for file in /etc/*bashrc /etc/profile /etc/profile.d/*.sh; do
    [[ "$file" == "$target" ]] && continue
    if grep -Pq '^[^#\n\r]*\bTMOUT\b' "$file"; then
        cis_error "Review conflicting assignment in $file"
    fi
done
cis_step 01-cmd.sh
# On Ubuntu /etc/profile also runs in dash, which lacks Bash typeset.
sed -i '1i [ -n "${BASH_VERSION:-}" ] || return 0' "$target"
bash -n "$target"
chown root:root "$target"
chmod 0644 "$target"
