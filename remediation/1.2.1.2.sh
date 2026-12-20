#!/usr/bin/env bash
# Site adapter. The pinned CIS commands live separately under cis-original/remediation/.
. "$(cd "$(dirname "$0")/../lib" && pwd)/remediation_guard.sh" || exit 2
set -euo pipefail
config=/etc/apt/apt.conf.d/60-no-weak-dependencies
cis_regular_target "$config"
cis_step 01-cmd.sh
chmod 0644 "$config"
