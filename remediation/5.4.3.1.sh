#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

if [[ ! -e /etc/shells.cis.bak ]]; then
    cp -a /etc/shells /etc/shells.cis.bak
fi

sed -i -E \
    '/^[[:blank:]]*[^#]*\/nologin\b/d' \
    /etc/shells
