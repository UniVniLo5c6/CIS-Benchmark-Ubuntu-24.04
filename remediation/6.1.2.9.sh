#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail
export LC_ALL=C

CONFIG="/etc/rsyslog.d/60-cis-tls-forward.conf"
TLS_DIR="/etc/rsyslog-tls"

TARGET="${CIS_TLS_TARGET:-}"
PORT="${CIS_TLS_PORT:-6514}"
PEER="${CIS_TLS_PEER:-}"
APPROVED="${CIS_TLS_APPROVED:-false}"

fail() {
    echo "ERROR: $*" >&2
    exit 2
}

# Check privileges
[[ "$EUID" -eq 0 ]] ||
    fail "Root privileges required"

# Require explicit approval
[[ "$APPROVED" == "true" ]] ||
    fail "TLS forwarding is not approved"

# Validate parameters
[[ "$TARGET" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] ||
    fail "Invalid remote log server"

[[ "$PEER" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] ||
    fail "Invalid permitted peer"

[[ "$PORT" =~ ^[0-9]{1,5}$ ]] ||
    fail "Invalid port"

(( 10#$PORT >= 1 && 10#$PORT <= 65535 )) ||
    fail "Port out of range"

# Check required package
PACKAGE_STATUS="$(dpkg-query -W -f='${Status}' \
    rsyslog-gnutls 2>/dev/null || true)"

[[ "$PACKAGE_STATUS" == "install ok installed" ]] ||
    fail "rsyslog-gnutls is not installed"

command -v openssl >/dev/null ||
    fail "OpenSSL is not installed"

# Check required certificates
for file in ca.crt victim.crt victim.key; do
    [[ -f "$TLS_DIR/$file" && -r "$TLS_DIR/$file" ]] ||
        fail "Missing or unreadable TLS file: $file"
done

openssl verify \
    -purpose sslclient \
    -CAfile "$TLS_DIR/ca.crt" \
    "$TLS_DIR/victim.crt" ||
    fail "Client certificate verification failed"

systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active"

# Reject unsafe configuration paths
[[ ! -L "$CONFIG" ]] ||
    fail "Configuration is a symbolic link"

if [[ -e "$CONFIG" && ! -f "$CONFIG" ]]; then
    fail "Invalid configuration file"
fi

# Back up existing configuration
BACKUP_DIR="$(mktemp -d /root/cis-rsyslog-backup.XXXXXX)"
HAD_CONFIG=0
RESTART_ATTEMPTED=0

if [[ -f "$CONFIG" ]]; then
    cp -a "$CONFIG" "$BACKUP_DIR/original.conf"
    HAD_CONFIG=1
fi

restore_config() {
    if [[ "$HAD_CONFIG" -eq 1 ]]; then
        cp -a "$BACKUP_DIR/original.conf" "$CONFIG"
    else
        rm -f "$CONFIG"
    fi
}

rollback() {
    local rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "Restoring previous configuration" >&2

        if ! restore_config; then
            echo "ERROR: Rollback failed" >&2
            return
        fi

        if [[ "$RESTART_ATTEMPTED" -eq 1 ]]; then
            rsyslogd -N1 &&
                systemctl restart rsyslog ||
                echo "ERROR: Service recovery failed" >&2
        fi
    fi
}

# Generate approved TLS configuration
cat > "$BACKUP_DIR/new.conf" <<EOF
global(
    DefaultNetstreamDriverCAFile="$TLS_DIR/ca.crt"
    DefaultNetstreamDriverCertFile="$TLS_DIR/victim.crt"
    DefaultNetstreamDriverKeyFile="$TLS_DIR/victim.key"
)

if (\$programname == "cis-nginx") then {
    action(
        type="omfwd"
        target="$TARGET"
        port="$PORT"
        protocol="tcp"
        StreamDriver="gtls"
        StreamDriverMode="1"
        StreamDriverAuthMode="x509/name"
        StreamDriverPermittedPeers="$PEER"
        queue.type="LinkedList"
        action.resumeRetryCount="-1"
    )
}
EOF

# Install and validate configuration
trap rollback EXIT

install -o root -g root -m 0644 \
    "$BACKUP_DIR/new.conf" "$CONFIG"

rsyslogd -N1 ||
    fail "Invalid rsyslog configuration"

# Apply configuration
RESTART_ATTEMPTED=1

systemctl restart rsyslog ||
    fail "Cannot restart rsyslog"

systemctl is-active --quiet rsyslog ||
    fail "rsyslog is not active after restart"

trap - EXIT

echo "TLS forwarding configured successfully"
echo "Target=$TARGET:$PORT"
echo "StreamDriver=gtls"
echo "Authentication=x509/name"
echo "PermittedPeer=$PEER"
echo "Backup=$BACKUP_DIR"
