#!/usr/bin/env bash
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$root/lib/env.sh" || exit 2
python3 "$root/lib/report.py" summary "$@"
