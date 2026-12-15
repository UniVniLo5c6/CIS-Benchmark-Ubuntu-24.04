#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"
set -euo pipefail
target=/etc/passwd-
[[ -f $target ]] || { echo 'ERROR: account file missing' >&2; exit 2; }
mode=$(stat -Lc '%a' "$target")
new_mode=$(printf '%04o' "$((8#$mode & 8#$CIS_EXPECT_ACCOUNT_MODE))")
chown "$CIS_EXPECT_UID:$CIS_EXPECT_GID" "$target"
chmod "$new_mode" "$target"
stat -Lc 'Mode=%a, UID=%u, GID=%g' "$target"
