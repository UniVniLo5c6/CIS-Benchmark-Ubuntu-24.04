#!/usr/bin/env bash
# 6.1.1.1.5: Journald rotation reviewed
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 6.1.1.1.5
