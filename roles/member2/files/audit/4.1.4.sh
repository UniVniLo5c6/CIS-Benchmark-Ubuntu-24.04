#!/usr/bin/env bash

set -euo pipefail

export LC_ALL=C

# Check whether UFW is installed
if ! command -v ufw >/dev/null 2>&1; then
    echo "ERROR: UFW is not installed" >&2
    exit 2
fi

# Read UFW status
if ! l_status="$(ufw status verbose)"; then
    echo "ERROR: Cannot read UFW status" >&2
    exit 2
fi

# Check whether UFW is inactive
if grep -Eq '^Status:[[:space:]]+inactive' <<< "$l_status"; then
    echo "inactive"
    exit 1
fi

# Validate UFW status
if ! grep -Eq '^Status:[[:space:]]+active' <<< "$l_status"; then
    echo "ERROR: Unknown UFW status" >&2
    exit 2
fi

# Extract outgoing default policy
l_policy="$(
    awk -F',' '
        /^Default:/ {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
            print $2
        }
    ' <<< "$l_status"
)"

# Evaluate outgoing policy
case "$l_policy" in
    "deny (outgoing)"|"reject (outgoing)")
        echo "$l_policy"
        exit 0
        ;;
    "allow (outgoing)")
        echo "$l_policy"
        exit 1
        ;;
    *)
        echo "ERROR: Unknown outgoing policy: $l_policy" >&2
        exit 2
        ;;
esac
