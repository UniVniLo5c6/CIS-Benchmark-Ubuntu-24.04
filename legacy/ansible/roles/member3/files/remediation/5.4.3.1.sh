#!/usr/bin/env bash

set -euo pipefail

if [[ ! -e /etc/shells.cis.bak ]]; then
    cp -a /etc/shells /etc/shells.cis.bak
fi

sed -i -E \
    '/^[[:blank:]]*[^#]*\/nologin\b/d' \
    /etc/shells
