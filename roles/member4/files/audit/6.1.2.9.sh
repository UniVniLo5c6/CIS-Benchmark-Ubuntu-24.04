#!/usr/bin/env bash

export LC_ALL=C
shopt -s nullglob

files=(/etc/rsyslog.conf /etc/rsyslog.d/*.conf)

if [[ ! -r /etc/rsyslog.conf ]]; then
    echo "rsyslog configuration unavailable"
    exit 2
fi

output=$(grep -PHsi \
    '^\h*StreamDriver="gtls"' \
    "${files[@]}")

rc=$?

case "$rc" in
    0)
        echo "StreamDriver=gtls, Configuration=$output"
        exit 0
        ;;
    1)
        echo "StreamDriver=gtls not configured"
        exit 1
        ;;
    *)
        echo "Unable to check rsyslog configuration"
        exit 2
        ;;
esac
