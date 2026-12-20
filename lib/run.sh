# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || return 2
declare -A RULE_TYPE=() RULE_MEMBER=()
REPORT_TOOL="$CIS_PROJECT_ROOT/lib/report.py"

load_rules() {
    local data rid member kind
    data=$(python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);import report
for r in report.catalog().values():print(r["id"],r["member"],r["type"],sep="\t")' "$CIS_PROJECT_ROOT/lib") || return 2
    while IFS=$'\t' read -r rid member kind; do
        [[ -n $rid ]] || continue
        RULE_TYPE[$rid]=$kind; RULE_MEMBER[$rid]=$member
    done <<< "$data"
}

cis_ssh_connection() {
    if [[ -n ${SSH_CONNECTION:-} ]]; then printf '%s\n' "$SSH_CONNECTION"; return; fi
    python3 - <<'PY'
import os
from pathlib import Path
pid=os.getppid()
for _ in range(12):
    try:
        for entry in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0'):
            if entry.startswith(b'SSH_CONNECTION='):
                print(entry.split(b'=',1)[1].decode());raise SystemExit(0)
        pid=int(next(s.split()[1] for s in Path(f'/proc/{pid}/status').read_text().splitlines() if s.startswith('PPid:')))
        if pid<=1:break
    except (OSError,ValueError,StopIteration):break
PY
}

capture_audit() {
    local id=$1 phase=${2:-current} out err
    out="$RUN_DIR/evidence/$id.txt"; err="$RUN_DIR/stderr/$id.log"
    if [[ $phase == before ]]; then out="$RUN_DIR/evidence/$id.before.txt"; err="$RUN_DIR/stderr/$id.before.log"; fi
    CIS_STEP_DIR="$RUN_DIR/steps/$id/$phase" bash "$CIS_PROJECT_ROOT/audit/$id.sh" > "$out" 2> "$err"
    AUDIT_RC=$?
    [[ $phase == before ]] && cp "$out" "$RUN_DIR/evidence/$id.txt"
    return 0
}

append_result() {
    python3 "$REPORT_TOOL" append --run "$RUN_DIR" --rule "$1" --status "$2" --reason "${3:-}"
}

audit_one() {
    local id=$1 status reason=''
    capture_audit "$id"
    if [[ ${RULE_TYPE[$id]} == Manual ]]; then
        if (( AUDIT_RC == 0 )); then
            status=PENDING
            reason='Evidence collected; human reviewer must decide PASS/FAIL'
            if [[ $id == 1.2.2.1 ]]; then
                reason='apt update skipped (writes cache). Review metadata freshness and simulated upgrades'
            fi
        else
            status=ERROR
            reason="Collector failed (rc=$AUDIT_RC); see stderr/$id.log"
        fi
    else
        case $AUDIT_RC in
            0) status=PASS ;;
            1) status=FAIL ;;
            4) status=NOT_APPLICABLE; reason='Applicability requires review; not counted as PASS' ;;
            *) status=ERROR; reason="Audit execution failed (rc=$AUDIT_RC); see stderr/$id.log" ;;
        esac
    fi
    append_result "$id" "$status" "$reason"
}

backup_rule() {
    local id=$1 p target
    local -a files=()
    case $id in
        1.1.1.1) files=(/etc/modprobe.d/60-cramfs.conf) ;;
        1.1.2.2.4) files=(/etc/fstab) ;;
        1.2.1.2) files=(/etc/apt/apt.conf.d/60-no-weak-dependencies) ;;
        1.2.1.4) files=(/etc/apt/trusted.gpg.d) ;;
        1.5.7) files=(/etc/default/apport) ;;
        3.3.1.*) files=(/etc/sysctl.conf /etc/sysctl.d /etc/ufw/sysctl.conf) ;;
        4.1.4) files=(/etc/ufw /etc/default/ufw) ;;
        5.1.24) files=(/etc/ssh/sshd_config /etc/ssh/sshd_config.d) ;;
        5.4.3.1) files=(/etc/shells) ;;
        5.4.3.2) files=(/etc/profile /etc/bash.bashrc /etc/profile.d) ;;
        7.1.1) files=(/etc/passwd) ;;
        7.1.2) files=(/etc/passwd-) ;;
        7.1.3) files=(/etc/group) ;;
        6.1.2.9) files=(/etc/rsyslog.d/60-cis-tls-forward.conf) ;;
    esac
    target="$CIS_BACKUP_DIR/$id"; install -d -m 700 "$target" || return 2
    for p in "${files[@]}"; do
        if [[ -e $p || -L $p ]]; then cp -a --parents -- "$p" "$target/" || return 2
        else mkdir -p "$target$(dirname "$p")" && : > "$target$p.absent" || return 2; fi
    done
    printf 'File snapshots only; package/service/runtime rollback may require separate recovery.\n' > "$target/README.txt"
}

execute_fix() {
    local id=$1
    backup_rule "$id" || return 2
    CIS_APPLY=1 python3 -B "$CIS_PROJECT_ROOT/lib/fix.py" apply "$id" "$RUN_DIR/steps/$id/fix" > "$RUN_DIR/evidence/$id.fix.txt" 2> "$RUN_DIR/stderr/$id.fix.log"
}

remediate_one() {
    local id=$1 approval='' rc
    capture_audit "$id" before
    case $AUDIT_RC in
        0) append_result "$id" SKIPPED 'Already compliant (pre-check PASS), no changes made'; return ;;
        4) append_result "$id" SKIPPED 'Review applicability before changing the host'; return ;;
        1) ;; # Only a conclusive FAIL permits remediation.
        *) append_result "$id" ERROR "Pre-check rc=$AUDIT_RC: no remediation attempted"; return ;;
    esac
    if [[ $APPLY != true ]]; then append_result "$id" SKIPPED 'Dry run: --apply is required to change the host'; return; fi
    case $id in
        3.3.1.*) approval=$APPROVE_FORWARDING ;;
        1.1.2.2.4) approval=$APPROVE_SHM ;;
        4.1.4) approval=$APPROVE_FIREWALL ;;
        5.1.24) approval=$APPROVE_SSH ;;
        6.1.2.9) approval=$APPROVE_TLS ;;
    esac
    if [[ -n $approval && $approval != true ]]; then append_result "$id" SKIPPED 'Specific risk approval not provided'; return; fi
    if [[ $id == 4.1.4 || $id == 5.1.24 || $id == 3.3.1.* ]]; then
        if ! network_preflight; then append_result "$id" ERROR 'Network preflight failed; no change attempted'; return; fi
    fi
    execute_fix "$id"; rc=$?
    capture_audit "$id"
    if (( rc != 0 )); then append_result "$id" ERROR "Remediation rc=$rc; inspect fix log and backup; rollback may still be pending"; return; fi
    case $AUDIT_RC in
        0)
            if [[ $id == 4.1.4 || $id == 5.1.24 || $id == 3.3.1.* ]]; then
                append_result "$id" PENDING_CONFIRMATION 'Post-check passed; open a NEW SSH connection and use commands/confirm.sh'
            else append_result "$id" FIXED 'Remediation completed and post-check passed'; fi ;;
        1) append_result "$id" FAILED 'Post-check remains FAIL; inspect backup and recover explicitly' ;;
        *) append_result "$id" ERROR "Post-check rc=$AUDIT_RC; not classified as compliance FAIL" ;;
    esac
}

run_usage() {
    echo 'Usage: commands/{audit,reaudit,remediate}.sh [--rule ID | --member memberN] [--reports-dir DIR]'
    echo 'Reaudit: --baseline RUN_DIR required; repeats measurements and creates a comparison.'
    echo 'Remediate: dry-run by default; --apply requires --baseline RUN_DIR and root.'
    echo 'Separate approvals: --approve-firewall, --approve-ssh, --approve-tls, --approve-shm, --approve-forwarding.'
}

cis_run() {
    local action=$1; shift
    umask 077
    local rule='' member='' baseline='' reports=${CIS_REPORTS_DIR:-"$CIS_PROJECT_ROOT/reports"} selected id rc=0 baseline_ids
    local -a select_args=() ids=() ordered=()
    APPLY=false; APPROVE_FIREWALL=false; APPROVE_SSH=false; APPROVE_TLS=false; APPROVE_SHM=false; APPROVE_FORWARDING=false
    while (( $# )); do
        case $1 in
            --rule|--member|--baseline|--reports-dir)
                (( $# >= 2 )) || { cis_error "missing value for $1"; return 2; }
                case $1 in --rule) rule=$2;; --member) member=$2;; --baseline) baseline=$2;; --reports-dir) reports=$2;; esac
                shift 2 ;;
            --apply) APPLY=true; shift ;;
            --approve-firewall) APPROVE_FIREWALL=true; shift ;;
            --approve-ssh) APPROVE_SSH=true; shift ;;
            --approve-forwarding) APPROVE_FORWARDING=true; shift ;;
            --approve-shm) APPROVE_SHM=true; shift ;;
            --approve-tls) APPROVE_TLS=true; shift ;;
            --help|-h) run_usage; return 0 ;;
            *) cis_error "unknown argument: $1"; return 2 ;;
        esac
    done
    [[ -z $rule || -z $member ]] || { cis_error '--rule and --member are exclusive'; return 2; }
    cis_require bash python3 || return 2
    load_rules || return 2
    [[ -z $rule ]] || select_args+=(--rule "$rule")
    [[ -z $member ]] || select_args+=(--member "$member")
    [[ $action != remediation ]] || select_args+=(--kind Automated)
    if [[ $action == reaudit && -z $baseline ]]; then cis_error 'reaudit requires --baseline'; return 2; fi
    if [[ -n $baseline ]]; then
        python3 "$REPORT_TOOL" validate --run "$baseline" || return 2
        baseline_ids=$(python3 "$REPORT_TOOL" metadata --run "$baseline") || return 2
        python3 -c 'import json,sys;sys.exit(0 if json.loads(sys.argv[1])["action"] in ["audit","reaudit"] else 2)' "$baseline_ids" || {
            cis_error 'baseline must be an audit or reaudit measurement, not a remediation report'; return 2;
        }
    fi
    selected=$(python3 "$REPORT_TOOL" select "${select_args[@]}") || return 2
    mapfile -t ids <<< "$selected"
    if [[ $action == reaudit ]]; then
        [[ -z $rule && -z $member ]] || { cis_error 'reaudit inherits exactly the baseline selection'; return 2; }
        mapfile -t ids < <(python3 -c 'import json,sys;print("\n".join(json.loads(sys.argv[1])["expected_ids"]))' "$baseline_ids")
    elif [[ $action == remediation && -n $baseline ]]; then
        local filtered=()
        for id in "${ids[@]}"; do
            python3 -c 'import json,sys;sys.exit(0 if sys.argv[2] in json.loads(sys.argv[1])["expected_ids"] else 1)' "$baseline_ids" "$id" && filtered+=("$id")
        done
        ids=("${filtered[@]}")
        (( ${#ids[@]} )) || { cis_error 'no selected Automated controls in baseline'; return 2; }
    fi
    if [[ $APPLY == true ]]; then
        [[ $action == remediation && $EUID == 0 && -z ${CIS_TEST_ROOT:-} && -n $baseline ]] || {
            cis_error '--apply requires remediation, root, host-bound baseline, and no fixture mode'; return 2;
        }
    fi
    if [[ $APPLY == true ]]; then
        exec 9>/run/lock/cis-remediation.lock || return 2
        flock -n 9 || { cis_error 'another remediation is running'; return 2; }
    fi
    install -d -m 700 "$reports" || return 2
    reports=$(cd "$reports" && pwd)
    RUN_DIR="$reports/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"
    export CIS_ORIGINAL_SSH_CONNECTION
    CIS_ORIGINAL_SSH_CONNECTION=$(cis_ssh_connection)
    python3 "$REPORT_TOOL" init --run "$RUN_DIR" --action "$action" --ids "$(IFS=,; echo "${ids[*]}")" || return 2
    printf 'Action: %s | Run directory: %s\n' "$action" "$RUN_DIR"
    trap 'python3 "$REPORT_TOOL" finish --run "$RUN_DIR" --interrupted >/dev/null 2>&1; exit 130' INT
    trap 'python3 "$REPORT_TOOL" finish --run "$RUN_DIR" --interrupted >/dev/null 2>&1; exit 143' TERM
    if [[ $action == remediation ]]; then
        export CIS_FORWARDING_APPROVED=$APPROVE_FORWARDING
        export CIS_BACKUP_DIR="/var/backups/cis-layout/$(basename "$RUN_DIR")"
        export CIS_SSHD_LISTEN_ADDRESS=${CIS_VICTIM_IP:-} CIS_SSHD_LISTEN_PORT=$CIS_EXPECT_SSH_PORT
        export CIS_SSHD_LISTEN_APPROVED=$APPROVE_SSH CIS_UFW_OUTGOING_APPROVED=$APPROVE_FIREWALL
        export CIS_TLS_TARGET=${CIS_TLS_TARGET:-${CIS_CONTROLLER_IP:-}} CIS_TLS_PORT=${CIS_TLS_PORT:-6514} CIS_TLS_PEER=${CIS_TLS_PEER:-} CIS_TLS_APPROVED=$APPROVE_TLS
        for id in "${ids[@]}"; do [[ $id == 4.1.4 || $id == 5.1.24 ]] || ordered+=("$id"); done
        for id in "${ids[@]}"; do [[ $id != 4.1.4 && $id != 5.1.24 ]] || ordered+=("$id"); done
        for id in "${ordered[@]}"; do remediate_one "$id" || { rc=2; break; }; done
    else
        for id in "${ids[@]}"; do audit_one "$id" || { rc=2; break; }; done
    fi
    python3 "$REPORT_TOOL" finish --run "$RUN_DIR"; local finish_rc=$?
    trap - INT TERM
    (( rc == 0 )) || return "$rc"
    if [[ $action == reaudit ]]; then python3 "$REPORT_TOOL" compare --baseline "$baseline" --run "$RUN_DIR" || return 2; fi
    return "$finish_rc"
}

# Defined separately so that privileged network checks never run during sourcing or tests.
network_preflight() {
    . "$CIS_PROJECT_ROOT/lib/network.sh" || return 2
    cis_network_preflight
}
