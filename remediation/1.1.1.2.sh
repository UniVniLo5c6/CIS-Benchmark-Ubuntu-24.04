#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
config=/etc/modprobe.d/60-freevxfs.conf
cis_regular_target "$config"
refs=$(awk '$1=="freevxfs" {print $3}' /proc/modules)
if [[ -n $refs && ( $refs != 0 || -n $(findmnt -rn -t freevxfs) ) ]]; then
    cis_error 'freevxfs is in use'
fi
if [[ -n $refs ]]; then
    cis_step 01-cmd.sh || [[ $? == 1 ]] || exit 2
else
    cis_step 01-cmd.sh 'Module is unloaded'
fi
if grep -q '^freevxfs ' /proc/modules; then
    cis_step 02-cmd.sh
else
    cis_step 02-cmd.sh 'Module is unloaded'
fi
if [[ -f $config ]] && grep -Fxq 'install freevxfs /bin/false' "$config"; then
    cis_step 03-cmd.sh 'Install directive already present'
else
    cis_step 03-cmd.sh
fi
if grep -Fxq 'blacklist freevxfs' "$config"; then
    cis_step 04-cmd.sh 'Blacklist already present'
else
    cis_step 04-cmd.sh
fi
chmod 0644 "$config"
