#!/usr/bin/env bash
# 7.1.2: Ensure access to /etc/passwd- is configured
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_perm /etc/passwd- "$CIS_EXPECT_ACCOUNT_MODE"
