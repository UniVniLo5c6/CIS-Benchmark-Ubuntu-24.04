#!/usr/bin/env bash
# 6.2.3.30: Running and on-disk audit configuration reviewed
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 6.2.3.30
