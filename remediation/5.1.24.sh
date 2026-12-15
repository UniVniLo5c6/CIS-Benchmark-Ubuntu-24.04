#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

export LC_ALL=C

l_address="${CIS_SSHD_LISTEN_ADDRESS:-}"
l_port="${CIS_SSHD_LISTEN_PORT:-22}"

CONFIG_FILE="/etc/ssh/sshd_config.d/00-cis-5.1.24.conf"
ROLLBACK_UNIT="cis-5-1-24-rollback"

die() {
    echo "ERROR: $*" >&2
    exit 2
}

# Check root privileges
[[ "$EUID" -eq 0 ]] ||
    die "Root privileges required"

# Validate expected address and port
[[ -n "$l_address" ]] ||
    die "Expected ListenAddress is missing"

[[ "$l_port" =~ ^[0-9]{1,5}$ ]] ||
    die "Invalid SSH port"

(( 10#$l_port >= 1 && 10#$l_port <= 65535 )) ||
    die "SSH port is out of range"

l_expected="${l_address}:${l_port}"

# Check required commands
for cmd in sshd ip ss systemctl systemd-run; do
    command -v "$cmd" >/dev/null 2>&1 ||
        die "Required command not found: $cmd"
done

# Verify that the expected IP exists locally
l_local_addresses="$(ip -o -4 addr show)" ||
    die "Cannot read local addresses"

if ! awk '{print $4}' <<< "$l_local_addresses" |
    cut -d/ -f1 |
    grep -Fx "$l_address" >/dev/null; then

    die "Expected IP is not assigned locally"
fi

# Validate current SSH configuration
sshd -t ||
    die "Current SSH configuration is invalid"

l_config="$(sshd -T)" ||
    die "Cannot read effective SSH configuration"

l_configured="$(
    awk '$1 == "listenaddress" {print $2}' \
        <<< "$l_config" |
    sort -u
)"

l_sockets="$(ss -H -lnt "sport = :$l_port")" ||
    die "Cannot read listening sockets"

l_runtime="$(
    awk '{print $4}' <<< "$l_sockets" |
    sort -u
)"

# Skip when already compliant
if [[ "$l_configured" == "$l_expected" &&
      "$l_runtime" == "$l_expected" ]]; then

    echo "ListenAddress is already compliant"
    exit 0
fi

# Require explicit approval
[[ "${CIS_SSHD_LISTEN_APPROVED:-false}" == "true" ]] ||
    die "SSH ListenAddress change is not approved"

# Require the expected socket activation environment
systemctl is-active --quiet ssh.socket ||
    die "ssh.socket is not active"

systemctl is-active --quiet ssh.service ||
    die "ssh.service is not active"

[[ -x /usr/lib/systemd/system-generators/sshd-socket-generator ]] ||
    die "SSH socket generator is unavailable"

# Do not overwrite an existing rollback operation
if systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" ||
   systemctl is-active --quiet "${ROLLBACK_UNIT}.service"; then

    die "An existing rollback operation is active"
fi

# Refuse to overwrite symbolic links
[[ ! -L "$CONFIG_FILE" ]] ||
    die "Configuration file is a symbolic link"

# Create backup directory
BACKUP_DIR="$(mktemp -d /var/backups/cis-5.1.24.XXXXXXXX)"

chmod 700 "$BACKUP_DIR"

cp -a /etc/ssh/sshd_config "$BACKUP_DIR/"
cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/"

printf '%s\n' "$l_config" \
    > "$BACKUP_DIR/sshd-effective-before.txt"

systemctl cat ssh.socket \
    > "$BACKUP_DIR/ssh.socket-before.txt"

systemctl cat ssh.service \
    > "$BACKUP_DIR/ssh.service-before.txt"

printf '%s\n' "$l_sockets" \
    > "$BACKUP_DIR/listening-before.txt"

echo "Backup saved to $BACKUP_DIR"

# Create rollback script
ROLLBACK_SCRIPT="$BACKUP_DIR/rollback.sh"

cat > "$ROLLBACK_SCRIPT" <<'EOF'
#!/usr/bin/env bash

set -euo pipefail

BACKUP_DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIG_FILE="/etc/ssh/sshd_config.d/00-cis-5.1.24.conf"

ORIGINAL_FILE="$BACKUP_DIR/sshd_config.d/00-cis-5.1.24.conf"

if [[ -f "$ORIGINAL_FILE" ]]; then
    cp -a "$ORIGINAL_FILE" "$CONFIG_FILE"
else
    rm -f "$CONFIG_FILE"
fi

/usr/sbin/sshd -t

systemctl daemon-reload

systemctl restart ssh.socket ssh.service

echo "CIS 5.1.24 rollback completed"
EOF

chmod 700 "$ROLLBACK_SCRIPT"

# Schedule rollback before changing SSH
systemd-run \
    --unit="$ROLLBACK_UNIT" \
    --on-active=5min \
    /bin/bash "$ROLLBACK_SCRIPT"

systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" ||
    die "Rollback timer is not active"

echo "Rollback timer scheduled for 5 minutes"

# Apply configuration
l_tmp="$(mktemp /etc/ssh/sshd_config.d/.cis-5.1.24.XXXXXXXX)"

printf '# Managed by CIS rule 5.1.24\nListenAddress %s\n' \
    "$l_expected" > "$l_tmp"

chown root:root "$l_tmp"
chmod 600 "$l_tmp"

mv -f "$l_tmp" "$CONFIG_FILE"

# Validate new SSH configuration
if ! sshd -t; then
    die "New SSH configuration is invalid; rollback scheduled"
fi

l_config="$(sshd -T)" ||
    die "Cannot read new SSH configuration; rollback scheduled"

l_configured="$(
    awk '$1 == "listenaddress" {print $2}' \
        <<< "$l_config" |
    sort -u
)"

[[ "$l_configured" == "$l_expected" ]] ||
    die "Unexpected effective ListenAddress; rollback scheduled"

# Reload systemd configuration and run generators
systemctl daemon-reload ||
    die "systemd daemon-reload failed; rollback scheduled"

# Verify generated socket configuration
l_socket_config="$(
    systemctl show ssh.socket -p Listen --value
)" ||
    die "Cannot read socket configuration; rollback scheduled"

[[ "$l_socket_config" == "$l_expected (Stream)" ]] ||
    die "Unexpected socket configuration: $l_socket_config"

# Apply new listening socket
systemctl restart ssh.socket ssh.service ||
    die "SSH restart failed; rollback scheduled"

# Verify service status
systemctl is-active --quiet ssh.socket ||
    die "ssh.socket is not active; rollback scheduled"

systemctl is-active --quiet ssh.service ||
    die "ssh.service is not active; rollback scheduled"

# Verify actual listening socket
l_sockets="$(ss -H -lnt "sport = :$l_port")" ||
    die "Cannot read listening sockets; rollback scheduled"

l_runtime="$(
    awk '{print $4}' <<< "$l_sockets" |
    sort -u
)"

[[ "$l_runtime" == "$l_expected" ]] ||
    die "Unexpected runtime ListenAddress; rollback scheduled"

echo "Configured ListenAddress: $l_expected"
echo "Runtime ListenAddress: $l_runtime"
echo "Rollback timer remains active"
echo "Verify a new SSH connection before cancelling rollback"

exit 0
