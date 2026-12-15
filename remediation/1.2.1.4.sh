#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"
set -euo pipefail
target=/etc/apt/trusted.gpg.d
[[ -d $target ]] || exit 2
mode=$(stat -Lc '%a' "$target")
chown "$CIS_EXPECT_UID:$CIS_EXPECT_GID" "$target"
chmod "$(printf '%04o' "$((8#$mode & 8#$CIS_EXPECT_APT_DIRECTORY_MODE))")" "$target"
