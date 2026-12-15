#!/usr/bin/env bash

set -euo pipefail

export LC_ALL=C

# Check root privileges
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

# Check whether UFW is installed
if ! command -v ufw >/dev/null 2>&1; then
    echo "ERROR: UFW is not installed" >&2
    exit 2
fi

# Read current UFW status
if ! l_status="$(ufw status verbose)"; then
    echo "ERROR: Cannot read UFW status" >&2
    exit 2
fi

# Do not enable UFW automatically
if ! grep -Eq '^Status:[[:space:]]+active[[:space:]]*$' \
    <<< "$l_status"; then

    echo "ERROR: UFW is not active" >&2
    echo "Configure and enable UFW before remediation" >&2
    exit 2
fi

# Extract current outgoing policy
l_policy="$(
    awk -F',' '
        /^Default:/ {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
            print $2
        }
    ' <<< "$l_status"
)"

# Validate current policy
case "$l_policy" in
    "deny (outgoing)"|"reject (outgoing)")
        echo "Outgoing policy is already compliant"
        exit 0
        ;;
    "allow (outgoing)")
        ;;
    *)
        echo "ERROR: Unknown outgoing policy: $l_policy" >&2
        exit 2
        ;;
esac

# Require explicit approval before changing firewall policy
if [[ "${CIS_UFW_OUTGOING_APPROVED:-false}" != "true" ]]; then
    echo "ERROR: Outgoing firewall change is not approved" >&2
    exit 2
fi

# Backup UFW configuration
BACKUP_DIR="$(mktemp -d /var/backups/cis-4.1.4.XXXXXXXX)"

cp -a /etc/default/ufw "$BACKUP_DIR/default-ufw"
cp -a /etc/ufw "$BACKUP_DIR/ufw"

printf '%s\n' "$l_status" > "$BACKUP_DIR/status-before.txt"

echo "Backup saved to $BACKUP_DIR"

# Apply CIS remediation
ufw default deny outgoing

# Verify outgoing policy
l_status="$(ufw status verbose)"

if ! grep -Eq '^Status:[[:space:]]+active[[:space:]]*$' \
    <<< "$l_status"; then
    echo "ERROR: UFW is no longer active" >&2
    exit 2
fi

l_policy="$(
    awk -F',' '
        /^Default:/ {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
            print $2
        }
    ' <<< "$l_status"
)"

if [[ "$l_policy" != "deny (outgoing)" ]]; then
    echo "ERROR: Outgoing policy verification failed" >&2
    exit 2
fi

echo "Configured UFW default outgoing policy: deny"
