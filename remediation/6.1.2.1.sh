#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
# Preserve apt install verbatim and avoid enabling package removals.
export APT_CONFIG="$CIS_FIX_DIR/apt.conf"
printf '%s\n' 'APT::Get::Assume-Yes "true";' 'APT::Get::Remove "false";' > "$APT_CONFIG"
cis_step 01-cmd.sh
