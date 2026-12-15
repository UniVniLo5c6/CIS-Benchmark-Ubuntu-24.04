#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"
set -euo pipefail
refs=$(awk '$1=="cramfs" {print $3}' /proc/modules)
if [[ -n $refs && ( $refs != 0 || -n $(findmnt -rn -t cramfs) ) ]]; then
    echo 'ERROR: cramfs is in use; manual intervention required' >&2; exit 2
fi
if [[ -n $refs ]]; then modprobe -r cramfs; fi
config=/etc/modprobe.d/60-cramfs.conf
printf 'install cramfs /bin/false\nblacklist cramfs\n' > "$config"
chmod 644 "$config"
