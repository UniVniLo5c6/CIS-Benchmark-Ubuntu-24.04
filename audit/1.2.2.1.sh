#!/usr/bin/env bash
# 1.2.2.1: Updates, patches and security software reviewed
# Collect evidence only; human review determines PASS/FAIL.
set -uo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/collect.sh" || exit 2
collect_manual 1.2.2.1
