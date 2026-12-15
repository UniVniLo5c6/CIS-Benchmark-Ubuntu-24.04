#!/usr/bin/env bash

export LC_ALL=C
shopt -s nullglob

files=(/etc/*bashrc /etc/profile /etc/profile.d/*.sh)

found=0
failed=0

for file in "${files[@]}"; do
    if [[ ! -r "$file" ]]; then
        echo "Unable to read $file"
        exit 2
    fi

    lines=$(grep -P '^[^#\n\r]*\bTMOUT\b' "$file")
    rc=$?

    if [[ "$rc" -gt 1 ]]; then
        echo "Unable to check $file"
        exit 2
    fi

    [[ "$rc" -eq 1 ]] && continue

    found=1

    mapfile -t values < <(
        grep -Po '\bTMOUT=\K[0-9]+\b' <<< "$lines"
    )

    readonly_set=false
    export_set=false

    if grep -Pq '\b(readonly\s+TMOUT\b|typeset\s+-xr\s+TMOUT=)' <<< "$lines"; then
        readonly_set=true
    fi

    if grep -Pq '\b(export\b[^#]*\bTMOUT\b|typeset\s+-xr\s+TMOUT=)' <<< "$lines"; then
        export_set=true
    fi

    if [[ "${#values[@]}" -eq 0 ]]; then
        failed=1
    fi

    for value in "${values[@]}"; do
        if (( 10#$value < 1 || 10#$value > 900 )); then
            failed=1
        fi
    done

    if [[ "$readonly_set" != true || "$export_set" != true ]]; then
        failed=1
    fi

    echo "File=$file, TMOUT=${values[*]:-N/A}, Readonly=$readonly_set, Export=$export_set"
done

if [[ "$found" -eq 0 ]]; then
    echo "TMOUT=not configured"
    exit 1
fi

exit "$failed"
