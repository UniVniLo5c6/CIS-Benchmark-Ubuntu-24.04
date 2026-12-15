#!/usr/bin/env bash
# 7.1.3: Ensure access to /etc/group is configured
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_perm /etc/group "$CIS_EXPECT_ACCOUNT_MODE"
