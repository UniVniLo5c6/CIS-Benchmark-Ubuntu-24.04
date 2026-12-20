#!/usr/bin/env bash
# Shared adapter. Python exit 1 also means an uncaught exception, never a finding.
set -uo pipefail
. "$(cd "$(dirname "$0")" && pwd)/env.sh" || exit 2
export CIS_VICTIM_IP CIS_EXPECT_SSH_PORT
python3 -B "$CIS_PROJECT_ROOT/lib/audit.py" "$1"
case $? in
    0) exit 0 ;;
    10) exit 1 ;;
    4) exit 4 ;;
    *) exit 2 ;;
esac
