#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"
#!/usr/bin/env bash

set -euo pipefail

l_option="net.ipv4.conf.all.forwarding"
l_value="0"
l_grep="${l_option//./[./]}"

CONFIG_FILE="/etc/sysctl.d/60-ipv4_sysctl.conf"

# Check root privileges
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

# Ensure configuration directory exists
mkdir -p /etc/sysctl.d/

# Reject symbolic links
if [[ -L "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file is a symbolic link" >&2
    exit 2
fi

# Create configuration file if missing
if [[ ! -e "$CONFIG_FILE" ]]; then
    install -m 0644 /dev/null "$CONFIG_FILE"
fi

# Ensure destination is a regular file
if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Invalid configuration file" >&2
    exit 2
fi

# Collect sysctl configuration files as specified by CIS
a_files=()

l_systemdsysctl="$(readlink -e /lib/systemd/systemd-sysctl \
    || readlink -e /usr/lib/systemd/systemd-sysctl)"

l_config="$("$l_systemdsysctl" --cat-config)"

add_file() {
    local file resolved existing

    file="$1"
    [[ -f "$file" ]] || return 0

    resolved="$(readlink -e "$file")" || return 2

    for existing in "${a_files[@]}"; do
        [[ "$existing" == "$resolved" ]] && return 0
    done

    a_files+=("$resolved")
}

# Include UFW configuration
if [[ -f /etc/default/ufw ]]; then
    l_ufw_file="$(awk -F= \
        '/^[[:space:]]*IPT_SYSCTL=/ {print $2}' \
        /etc/default/ufw | tr -d "\"'")"

    if [[ -n "$l_ufw_file" ]]; then
        add_file "$l_ufw_file"
    fi
fi

# Include traditional sysctl configuration
add_file "/etc/sysctl.conf"

# Include systemd-sysctl configuration files
while IFS= read -r l_fname; do
    add_file "$l_fname"
done < <(
    printf '%s\n' "$l_config" |
    tac |
    sed -nE 's/^#[[:space:]]+(\/.*\.conf)$/\1/p'
)

add_file "$CONFIG_FILE"

# Back up and comment out conflicting definitions
BACKUP_DIR="$(mktemp -d /var/backups/cis-3.3.1.2.XXXXXXXX)"

tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT

for l_file in "${a_files[@]}"; do

    sed -E \
        "\@^[[:space:]]*-?${l_grep}[[:space:]]*=@{
          \@^[[:space:]]*-?${l_grep}[[:space:]]*=[[:space:]]*0([[:space:]]*([#;].*)?)\$@!s/^/# CIS: /
        }" "$l_file" > "$tmp_file"

    if ! cmp -s "$l_file" "$tmp_file"; then

        cp -a --parents "$l_file" "$BACKUP_DIR"

        cat "$tmp_file" > "$l_file"

        echo "Removed conflicting settings in $l_file"
    fi
done

echo "Backup directory: $BACKUP_DIR"

# Check current persistent definitions
l_current="$(grep -E \
    "^[[:space:]]*-?${l_grep}[[:space:]]*=" \
    "$CONFIG_FILE" || true)"

# Update persistent configuration only if needed
if [[ "$l_current" != "$l_option = $l_value" ]]; then

    cp -a "$CONFIG_FILE" \
        "${CONFIG_FILE}.member2.$(date +%s).bak"

    sed -Ei \
        "\@^[[:space:]]*-?${l_grep}[[:space:]]*=@d" \
        "$CONFIG_FILE"

    printf '%s\n' "$l_option = $l_value" \
        >> "$CONFIG_FILE"
fi

# Prevent Docker from re-enabling net.ipv4.ip_forward on daemon restart/reboot
if command -v dockerd >/dev/null 2>&1; then
    DOCKER_DAEMON_JSON="/etc/docker/daemon.json"
    if [[ -e "$DOCKER_DAEMON_JSON" && ! -L "$DOCKER_DAEMON_JSON" ]]; then
        cp -a --parents "$DOCKER_DAEMON_JSON" "$BACKUP_DIR"
    fi
    docker_rc=0
    python3 - "$DOCKER_DAEMON_JSON" <<'PY' || docker_rc=$?
import json, os, sys
p = sys.argv[1]
if os.path.islink(p):
    raise SystemExit("Refusing symlink daemon.json")
raw = open(p).read().strip() if os.path.exists(p) else ""
data = json.loads(raw) if raw else {}
if data.get("ip-forward") is False:
    raise SystemExit(0)
data["ip-forward"] = False
os.makedirs(os.path.dirname(p), exist_ok=True)
with open(p, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
raise SystemExit(3)
PY
    if [[ $docker_rc -eq 3 ]]; then
        systemctl is-active --quiet docker && systemctl restart docker
        echo "Configured Docker daemon ip-forward=false"
    elif [[ $docker_rc -ne 0 ]]; then
        echo "ERROR: Failed to configure $DOCKER_DAEMON_JSON" >&2
        exit 2
    fi
fi

# Reload sysctl configuration as specified by CIS
sysctl --system


# Verify runtime configuration
if [[ "$(sysctl -n "$l_option")" != "$l_value" ]]; then
    echo "ERROR: Runtime verification failed" >&2
    exit 2
fi

echo "Configured $l_option = $l_value"
