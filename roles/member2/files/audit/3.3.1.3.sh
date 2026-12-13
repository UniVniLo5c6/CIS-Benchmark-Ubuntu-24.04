
#!/usr/bin/env bash

set -u
set -o pipefail

l_parameter_name="net.ipv4.conf.default.forwarding"
l_grep="${l_parameter_name//./[./]}"

a_files=()
a_output=()

# Locate systemd-sysctl
l_systemdsysctl="$(readlink -e /lib/systemd/systemd-sysctl \
    || readlink -e /usr/lib/systemd/systemd-sysctl)"

if [[ -z "$l_systemdsysctl" ]]; then
    echo "ERROR: systemd-sysctl not found" >&2
    exit 2
fi

# Collect configuration files
if ! l_config="$("$l_systemdsysctl" --cat-config)"; then
    echo "ERROR: Cannot read sysctl configuration" >&2
    exit 2
fi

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

# Check UFW sysctl configuration
if [[ -f /etc/default/ufw ]]; then
    l_ufw_file="$(awk -F= \
        '/^[[:space:]]*IPT_SYSCTL=/ {print $2}' \
        /etc/default/ufw | tr -d "\"'")"

    if [[ -n "$l_ufw_file" ]]; then
        add_file "$l_ufw_file" || exit 2
    fi
fi

# Check traditional sysctl configuration
add_file "/etc/sysctl.conf" || exit 2

# Check files loaded by systemd-sysctl
while IFS= read -r l_fname; do
    add_file "$l_fname" || exit 2
done < <(
    printf '%s\n' "$l_config" |
    tac |
    sed -nE 's/^#[[:space:]]+(\/.*\.conf)$/\1/p'
)

# Extract configured values
for l_file in "${a_files[@]}"; do

    if [[ ! -r "$l_file" ]]; then
        echo "ERROR: Cannot read $l_file" >&2
        exit 2
    fi

    l_opt="$(grep -Pso \
        '^\h*-?'"$l_grep"'\h*=\h*[^#;\s]+' \
        "$l_file")"

    l_rc=$?

    if [[ "$l_rc" -gt 1 ]]; then
        echo "ERROR: Cannot inspect $l_file" >&2
        exit 2
    fi

# Use the last definition in each file
    l_opt="$(printf '%s\n' "$l_opt" | tail -n 1)"

    while IFS= read -r l_line; do
        [[ -n "$l_line" ]] || continue

        l_option_value="$(cut -d= -f2- \
            <<< "$l_line" | xargs)"

        a_output+=(
            " - \"$l_parameter_name = $l_option_value\" is set in:"
            "    \"$l_file\""
        )

    done <<< "$l_opt"
done

# Print results for Ansible
if [[ "${#a_output[@]}" -gt 0 ]]; then
    printf '%s\n' "" "${a_output[@]}" ""
    exit 0
fi

exit 1
