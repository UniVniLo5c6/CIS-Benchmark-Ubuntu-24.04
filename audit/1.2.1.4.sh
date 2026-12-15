#!/usr/bin/env bash
# 1.2.1.4: Ensure access to /etc/apt/trusted.gpg.d directory is configured
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_directory /etc/apt/trusted.gpg.d
