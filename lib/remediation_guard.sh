# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || exit 2
[[ ${CIS_APPLY:-0} == 1 && $EUID == 0 && -z ${CIS_TEST_ROOT:-} ]] || {
    echo 'ERROR: use wrappers/remediate.sh --apply on an approved lab host; fixture mode cannot write system state' >&2
    exit 2
}
