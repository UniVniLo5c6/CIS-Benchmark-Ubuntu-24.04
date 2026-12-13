#!/usr/bin/env bash

export LC_ALL=C

if ! command -v findmnt >/dev/null 2>&1; then
    echo "findmnt is unavailable"
    exit 2
fi

options=$(findmnt -n -M /dev/shm -o OPTIONS)
rc=$?

if [[ "$rc" -eq 1 ]]; then
    echo "No separate /dev/shm mount; not applicable"
    exit 0
elif [[ "$rc" -ne 0 || -z "$options" ]]; then
    echo "Cannot determine /dev/shm mount options"
    exit 2
fi

if [[ ",$options," == *,noexec,* ]]; then
    echo "noexec=present, Options=$options"
    exit 0
fi

echo "noexec=absent, Options=$options"
exit 1
