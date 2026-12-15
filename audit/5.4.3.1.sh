#!/usr/bin/env bash
# 5.4.3.1: Ensure nologin is not listed in /etc/shells
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_shells
