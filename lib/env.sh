# shellcheck shell=bash
CIS_PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"
. "$CIS_PROJECT_ROOT/defaults/expected.env"
readonly CIS_EXPECT_UID CIS_EXPECT_GID CIS_EXPECT_ACCOUNT_MODE CIS_EXPECT_APT_DIRECTORY_MODE CIS_EXPECT_RECOMMENDS CIS_EXPECT_SUGGESTS CIS_EXPECT_FORWARDING CIS_EXPECT_TMOUT_MAX CIS_EXPECT_SSH_PORT
cis_config=${CIS_CONFIG:-"$CIS_PROJECT_ROOT/defaults/lab.env"}
if [[ -f $cis_config ]]; then
    cis_mode=$(stat -Lc '%a' "$cis_config") || return 2
    cis_owner=$(stat -Lc '%u' "$cis_config") || return 2
    cis_operator=${SUDO_UID:-$EUID}
    if (( (8#$cis_mode & 8#022) != 0 )) || [[ $cis_owner != "$EUID" && $cis_owner != 0 && ! ( $EUID == 0 && $cis_owner == "$cis_operator" ) ]]; then
        printf 'ERROR: configuration must be owned by you/root and not group/world writable\n' >&2
        return 2
    fi
    . "$cis_config" || return 2
fi
if [[ -n ${CIS_TEST_ROOT:-} && ( $CIS_TEST_ROOT != /* || ! -d $CIS_TEST_ROOT ) ]]; then
    printf 'ERROR: CIS_TEST_ROOT must be an existing absolute fixture directory\n' >&2
    return 2
fi
cis_path() { printf '%s%s\n' "${CIS_TEST_ROOT:-}" "$1"; }
cis_error() { printf 'ERROR: %s\n' "$*" >&2; return 2; }
cis_require() { local c; for c in "$@"; do command -v "$c" >/dev/null || { cis_error "missing command: $c"; return 2; }; done; }
