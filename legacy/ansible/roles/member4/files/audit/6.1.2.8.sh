#!/usr/bin/env bash

export LC_ALL=C

package="rsyslog-gnutls"

if ! command -v dpkg-query >/dev/null; then
    echo "dpkg-query unavailable"
    exit 2
fi

status=$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null)
rc=$?

if [[ "$rc" -eq 0 && "$status" == "install ok installed" ]]; then
    echo "Package=$package, Installed=True"
    exit 0
elif [[ "$rc" -le 1 ]]; then
    echo "Package=$package, Installed=False"
    exit 1
fi

echo "Unable to check package=$package"
exit 2
