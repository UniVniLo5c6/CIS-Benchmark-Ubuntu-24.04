#!/usr/bin/env bash
# Site adapter for CIS configuration instructions and lab safety checks.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

if [[ ! -e /etc/shells.cis.bak ]]; then
    cp -a /etc/shells /etc/shells.cis.bak
fi

sed -i -E \
    '/^[[:blank:]]*[^#]*\/nologin\b/d' \
    /etc/shells
