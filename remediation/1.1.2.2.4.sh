#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail
export LC_ALL=C

fstab="/etc/fstab"

# Obtain current mount information
source_dev=$(findmnt -n -M /dev/shm -o SOURCE)
fstype=$(findmnt -n -M /dev/shm -o FSTYPE)
options=$(findmnt -n -M /dev/shm -o OPTIONS)

# Safety check for the current lab environment
if [[ "$fstype" != "tmpfs" ]]; then
    echo "Unexpected filesystem: $fstype"
    exit 2
fi

# Save original configuration
backup=$(mktemp /etc/fstab.cis.XXXXXX)
cp -a "$fstab" "$backup"

# Update persistent mount configuration
python3 - "$source_dev" "$fstype" "$options" <<'PY'
import sys
from pathlib import Path

path = Path("/etc/fstab")
source, fstype, runtime_options = sys.argv[1:]
lines = path.read_text().splitlines()

matches = []

for i, line in enumerate(lines):
    if not line.strip() or line.lstrip().startswith("#"):
        continue

    fields = line.split()

    if len(fields) >= 4 and fields[1] == "/dev/shm":
        matches.append(i)

if len(matches) > 1:
    raise SystemExit("Duplicate /dev/shm fstab entries")

def secure_options(value):
    options = [
        x for x in value.split(",")
        if x not in ("exec", "noexec")
    ]
    return ",".join(options + ["noexec"])

if matches:
    i = matches[0]
    fields = lines[i].split()
    fields[3] = secure_options(fields[3])
    lines[i] = "\t".join(fields)
else:
    options = secure_options(runtime_options)
    lines.append(
        f"{source}\t/dev/shm\t{fstype}\t{options}\t0\t0"
    )

path.write_text("\n".join(lines) + "\n")
PY

# Validate the new configuration before remounting
if ! findmnt --verify --tab-file "$fstab"; then
    cp -a "$backup" "$fstab"
    echo "Invalid fstab configuration; restored backup"
    exit 2
fi

systemctl daemon-reload

# Apply configuration
if ! mount -o remount /dev/shm; then
    cp -a "$backup" "$fstab"
    systemctl daemon-reload
    echo "Remount failed; restored fstab backup"
    exit 2
fi

findmnt -n -M /dev/shm
