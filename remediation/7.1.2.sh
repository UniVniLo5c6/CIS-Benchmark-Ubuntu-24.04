#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
cis_regular_target /etc/passwd-
[[ -f /etc/passwd- ]] || exit 2
cis_step 01-cmd.sh
cis_step 02-cmd.sh
