#!/usr/bin/env bash
# 3.3.1.2: Ensure net.ipv4.conf.all.forwarding is configured
# Read-only check: rc 0 PASS, 1 FAIL, 2 ERROR, 4 applicability needs review.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/checks.sh" || exit 2
check_sysctl net.ipv4.conf.all.forwarding "$CIS_EXPECT_FORWARDING"
