#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
target=/etc/apt/trusted.gpg.d
[[ -d $target && ! -L $target ]] || exit 2
mode=$(stat -Lc %a "$target")
cis_step 01-cmd.sh
if (( (8#$mode & ~0755) == 0 )); then
    cis_step 02-cmd.sh 'Existing directory permissions already meet CIS'
else
    cis_step 02-cmd.sh
    # Do not add read/execute rights that were absent before.
    chmod "$(printf '%04o' "$((8#$mode & 0755))")" "$target"
fi
