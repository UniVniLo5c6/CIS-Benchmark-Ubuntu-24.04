#!/usr/bin/env bash
# 6.1.2.8: Ensure rsyslog-gnutls is installed
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_package rsyslog-gnutls
