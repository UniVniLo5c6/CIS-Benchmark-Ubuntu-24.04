#!/usr/bin/env bash

export LC_ALL=C

package="not-installed"
config="N/A"
status="unknown"
failed=0

# Check package
if dpkg-query -W -f='${Status}' apport 2>/dev/null \
    | grep -qx 'install ok installed'; then

    package="installed"

    if [[ ! -r /etc/default/apport ]]; then
        echo "Cannot read /etc/default/apport"
        exit 2
    fi

    config=$(awk -F= '
        /^[[:space:]]*enabled[[:space:]]*=/ {
            gsub(/[[:space:]]/, "", $2)
            print $2
        }
    ' /etc/default/apport)

    if [[ "$config" != "0" ]]; then
        failed=1
    fi
fi

# Check service
status=$(systemctl show apport.service \
    --property=ActiveState --value 2>/dev/null)

if [[ $? -ne 0 || -z "$status" ]]; then
    echo "Cannot determine apport service state"
    exit 2
fi

if [[ "$status" == "active" ]]; then
    failed=1
fi

echo "Package=$package, Enabled=$config, Service=$status"

exit "$failed"
