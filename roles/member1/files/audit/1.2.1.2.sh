#!/usr/bin/env bash

export LC_ALL=C

# Read effective APT configuration
output=$(/usr/bin/apt-config dump 2>&1)
rc=$?

if [[ "$rc" -ne 0 ]]; then
    echo "Unable to read APT configuration"
    exit 2
fi

# Extract effective values
recommends=$(awk -F'"' '
    /^APT::Install-Recommends[[:space:]]/ {
        print $2
    }
' <<< "$output")

suggests=$(awk -F'"' '
    /^APT::Install-Suggests[[:space:]]/ {
        print $2
    }
' <<< "$output")

echo "Recommends=${recommends:-N/A}, Suggests=${suggests:-N/A}"

# Evaluate CIS compliance
if [[ "$recommends" == "0" && "$suggests" == "0" ]]; then
    exit 0
fi

exit 1
