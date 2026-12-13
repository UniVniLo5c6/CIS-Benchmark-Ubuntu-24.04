#!/usr/bin/env bash

export LC_ALL=C

target="/etc/passwd-"

if [[ ! -f "$target" ]]; then
    echo "File not found: $target"
    exit 2
fi

result=$(stat -Lc '%a %u %g' "$target") || exit 2

read -r mode uid gid <<< "$result"

echo "Mode=$mode, UID=$uid, GID=$gid"

if (( (8#$mode & 8#7133) == 0 )) &&
    [[ "$uid" == "0" && "$gid" == "0" ]]; then
    exit 0
fi

exit 1
