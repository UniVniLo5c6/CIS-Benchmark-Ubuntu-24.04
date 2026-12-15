#!/usr/bin/env bash
# 7.1.13: SUID and SGID files reviewed
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 7.1.13
