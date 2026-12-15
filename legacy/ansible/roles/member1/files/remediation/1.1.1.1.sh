#!/usr/bin/env bash

set -e

# Unload kernel module
modprobe -r cramfs 2>/dev/null || true
rmmod cramfs 2>/dev/null || true

# Disable kernel module
CONFIG_FILE="/etc/modprobe.d/60-cramfs.conf"

touch "$CONFIG_FILE"

if ! grep -Eq '^install[[:space:]]+cramfs[[:space:]]+/bin/false[[:space:]]*$' "$CONFIG_FILE"; then
    printf '%s\n' "install cramfs /bin/false" >> "$CONFIG_FILE"
fi

if ! grep -Eq '^blacklist[[:space:]]+cramfs[[:space:]]*$' "$CONFIG_FILE"; then
    printf '%s\n' "blacklist cramfs" >> "$CONFIG_FILE"
fi
