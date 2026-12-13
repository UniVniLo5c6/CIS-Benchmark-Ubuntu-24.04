#!/usr/bin/env bash

set -euo pipefail

export LC_ALL=C

# Read expected address and port
l_address="${CIS_SSHD_LISTEN_ADDRESS:-}"
l_port="${CIS_SSHD_LISTEN_PORT:-22}"

# Validate required parameters
if [[ -z "$l_address" ]]; then
    echo "ERROR: Expected ListenAddress is not configured" >&2
    exit 2
fi

l_expected="${l_address}:${l_port}"

# Check root privileges
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

# Check whether sshd is installed
if ! command -v sshd >/dev/null 2>&1; then
    echo "ERROR: sshd is not installed" >&2
    exit 2
fi

# Check whether the expected IP exists locally
if ! l_local_addresses="$(ip -o -4 addr show)"; then
    echo "ERROR: Cannot read local addresses" >&2
    exit 2
fi

if ! awk '{print $4}' <<< "$l_local_addresses" |
    cut -d/ -f1 |
    grep -Fxq "$l_address"; then

    echo "ERROR: Expected IP is not assigned locally" >&2
    exit 2
fi

# Validate sshd configuration
if ! sshd -t; then
    echo "ERROR: Invalid sshd configuration" >&2
    exit 2
fi

# Read effective sshd configuration
if ! l_config="$(sshd -T)"; then
    echo "ERROR: Cannot read sshd configuration" >&2
    exit 2
fi

# Extract configured listening addresses
l_configured="$(
    awk '$1 == "listenaddress" {print $2}' \
        <<< "$l_config" |
    sort -u
)"

if [[ -z "$l_configured" ]]; then
    echo "ERROR: No ListenAddress found" >&2
    exit 2
fi

# Read actual listening sockets
if ! l_sockets="$(ss -H -lnt "sport = :$l_port")"; then
    echo "ERROR: Cannot read listening sockets" >&2
    exit 2
fi

l_runtime="$(
    awk '{print $4}' <<< "$l_sockets" |
    sort -u
)"

# Format audit output
l_configured_display="$(
    paste -sd ',' <<< "$l_configured"
)"

l_runtime_display="$(
    paste -sd ',' <<< "$l_runtime"
)"

printf 'Configured=%s, Runtime=%s\n' \
    "${l_configured_display:-N/A}" \
    "${l_runtime_display:-N/A}"

# Evaluate CIS compliance
if [[ "$l_configured" == "$l_expected" &&
      "$l_runtime" == "$l_expected" ]]; then

    exit 0
fi

exit 1
