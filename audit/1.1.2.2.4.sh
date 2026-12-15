#!/usr/bin/env bash
# 1.1.2.2.4: Ensure noexec option set on /dev/shm partition
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_shm
