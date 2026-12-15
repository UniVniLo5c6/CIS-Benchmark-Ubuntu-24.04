#!/usr/bin/env bash

export LC_ALL=C

if [[ ! -r /etc/shells ]]; then
    echo "Unable to read /etc/shells"
    exit 2
fi

output=$(grep -Ps '^\h*([^#\n\r]+)?/nologin\b' /etc/shells)
rc=$?

case "$rc" in
    0)
        echo "nologin=present, Entries=$output"
        exit 1
        ;;
    1)
        echo "nologin=absent"
        exit 0
        ;;
    *)
        echo "Unable to check /etc/shells"
        exit 2
        ;;
esac
