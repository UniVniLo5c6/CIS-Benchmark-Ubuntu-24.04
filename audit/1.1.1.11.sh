#!/usr/bin/env bash
# 1.1.1.11: Unused filesystem modules reviewed
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 1.1.1.11
