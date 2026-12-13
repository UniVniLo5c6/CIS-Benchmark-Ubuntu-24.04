#!/usr/bin/env bash

export LC_ALL=C

enabled=$(systemctl is-enabled rsyslog.service 2>/dev/null)

active=$(systemctl show rsyslog.service \
    --property=ActiveState --value 2>/dev/null)
rc=$?

if [[ "$rc" -ne 0 || -z "$active" ]]; then
    echo "Unable to determine rsyslog state"
    exit 2
fi

echo "Enabled=${enabled:-unknown}, Active=$active"

if [[ "$enabled" == "enabled" && "$active" == "active" ]]; then
    exit 0
fi

exit 1
