# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || exit 2
[[ ${CIS_APPLY:-0} == 1 && $EUID == 0 && -z ${CIS_TEST_ROOT:-} ]] || {
    echo 'ERROR: use commands/remediate.sh --apply on an approved lab host; fixture mode cannot write system state' >&2
    exit 2
}
[[ ${CIS_FIX_RULE:-} == "$(basename "$0" .sh)" && -f ${CIS_FIX_DIR:-}/result.json ]] || exit 2
cis_step() {
    python3 -B "$CIS_PROJECT_ROOT/lib/fix.py" step "$CIS_FIX_RULE" "$CIS_FIX_DIR" "$@"
}
cis_regular_target() {
    if [[ -L $1 || ( -e $1 && ! -f $1 ) ]]; then
        cis_error "unsafe target: $1"
        return 2
    fi
}
