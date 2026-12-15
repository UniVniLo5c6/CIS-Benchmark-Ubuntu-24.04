#!/usr/bin/env bash

export LC_ALL=C

state=$(systemctl show systemd-journald.service \
    --property=ActiveState --value)

if [[ "$?" -ne 0 || -z "$state" ]]; then
    echo "Unable to determine journald state"
    exit 2
fi

echo "Service=$state"

[[ "$state" == "active" ]] && exit 0

exit 1
