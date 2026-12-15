#!/usr/bin/env bash
# 3.1.1: IPv6 status identified
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 3.1.1
