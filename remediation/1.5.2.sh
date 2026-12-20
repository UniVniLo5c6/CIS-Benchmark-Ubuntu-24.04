#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
target=/etc/sysctl.d/60-fs_sysctl.conf
cis_regular_target "$target"
cis_step 01-bash.sh || {
    [[ $? == 1 && ! -s $CIS_FIX_DIR/01-bash.sh.err ]] || exit 2
}
if [[ -d /etc/sysctl.d ]]; then
    cis_step 02-cmd.sh 'Directory already exists'
else
    cis_step 02-cmd.sh
fi
if [[ -f $target ]] && grep -Fxq 'fs.protected_symlinks = 1' "$target"; then
    cis_step 03-cmd.sh 'Assignment already present'
else
    cis_step 03-cmd.sh
fi
cis_step 04-cmd.sh
chmod 0644 "$target"
