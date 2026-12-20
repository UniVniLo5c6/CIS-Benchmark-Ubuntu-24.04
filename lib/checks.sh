# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || exit 2

check_package() {
    cis_require dpkg-query || return 2
    local data rc
    data=$(dpkg-query -W -f='${Status}' "$1" 2>&1); rc=$?
    case $rc in
        0) printf 'Package=%s Status=%s\n' "$1" "$data"; [[ $data == 'install ok installed' ]] ;;
        1) printf 'Package=%s not installed\n' "$1"; return 1 ;;
        *) cis_error "dpkg-query failed for $1: $data"; return 2 ;;
    esac
}

check_module() {
    cis_require uname find lsmod modprobe || return 2
    local kernel base builtin files loaded config
    kernel=$(uname -r) || return 2
    base=$(cis_path "/lib/modules/$kernel")
    [[ -d $base ]] || base=$(cis_path "/usr/lib/modules/$kernel")
    [[ -d $base ]] || { cis_error "module tree unavailable for running kernel $kernel"; return 2; }
    if [[ -r $base/modules.builtin ]] && grep -Eq "/$1[.]ko$" "$base/modules.builtin"; then
        echo "Module=$1 built into kernel; cannot disable with modprobe policy"; return 1
    fi
    files=$(find "$base" -type f -name "$1.ko*" 2>&1) || { cis_error "$files"; return 2; }
    loaded=$(lsmod 2>&1) || { cis_error "$loaded"; return 2; }
    if awk 'NR>1 {print $1}' <<< "$loaded" | grep -qx "$1"; then echo "Module=$1 loaded"; return 1; fi
    [[ -n $files ]] || { echo "Module=$1 absent from running kernel tree"; return 0; }
    config=$(modprobe --showconfig 2>&1) || { cis_error "$config"; return 2; }
    echo "Module=$1 present; checking blacklist and install directive"
    grep -Eq "^blacklist[[:space:]]+$1[[:space:]]*$" <<< "$config" &&
        grep -E "^install[[:space:]]+$1[[:space:]]" <<< "$config" | tail -1 |
        grep -Eq "^install[[:space:]]+$1[[:space:]]+(/usr)?/bin/(false|true)[[:space:]]*$"
}

check_shm() {
    cis_require findmnt || return 2
    local data rc
    data=$(findmnt -rn -M /dev/shm -o OPTIONS 2>&1); rc=$?
    case $rc in
        0) [[ -n $data ]] || return 2; echo "Mount=/dev/shm Options=$data"; [[ ,$data, == *,noexec,* ]] ;;
        1) echo 'No separate /dev/shm mount: applicability needs review, not counted as PASS'; return 4 ;;
        *) cis_error "$data"; return 2 ;;
    esac
}

check_apport() {
    local rc data service
    check_package apport; rc=$?
    (( rc < 2 )) || return 2
    if (( rc == 0 )); then
        [[ -r $(cis_path /etc/default/apport) ]] || return 2
        data=$(awk -F= '/^[[:space:]]*enabled[[:space:]]*=/ {gsub(/[[:space:]]/,"",$2); print $2}' "$(cis_path /etc/default/apport)")
        echo "Apport enabled=$data"
        [[ $data == 0 ]] || return 1
    fi
    cis_require systemctl || return 2
    service=$(systemctl show apport.service --property=ActiveState --value 2>&1) || { cis_error "$service"; return 2; }
    [[ -n $service ]] || return 2
    echo "Apport state=$service"
    [[ $service != active && $service != activating ]]
}

check_sysctl() {
    cis_require sysctl python3 || return 2
    local runtime catbin cfg status ufwfile
    runtime=$(sysctl -n "$1" 2>&1) || { cis_error "$runtime"; return 2; }
    [[ $runtime =~ ^[0-9]+$ ]] || return 2
    catbin=${CIS_SYSCTL_CAT_BIN:-/usr/lib/systemd/systemd-sysctl}
    [[ -x $catbin ]] || { cis_error "missing systemd-sysctl: $catbin"; return 2; }
    cfg=$("$catbin" --cat-config 2>&1) || { cis_error "$cfg"; return 2; }
    if [[ -r $(cis_path /etc/sysctl.conf) ]]; then
        cfg+=$'\n# /etc/sysctl.conf\n'
        cfg+=$(cat "$(cis_path /etc/sysctl.conf)")
    fi
    if command -v ufw >/dev/null; then
        status=$(ufw status 2>&1) || { cis_error "$status"; return 2; }
        if grep -q '^Status: active' <<< "$status"; then
            ufwfile=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {gsub(/["\047]/,"",$2);print $2}' "$(cis_path /etc/default/ufw)" 2>/dev/null)
            ufwfile=${ufwfile:-/etc/ufw/sysctl.conf}
            [[ $ufwfile == /* && -r $(cis_path "$ufwfile") ]] || return 2
            cfg+=$'\n# '"$ufwfile"$'\n'
            cfg+=$(cat "$(cis_path "$ufwfile")")
        fi
    fi
    printf '%s\n' "$cfg" | python3 "$CIS_PROJECT_ROOT/lib/policy.py" sysctl "$1" "$2" "$runtime"
}

check_ufw() {
    cis_require ufw || return 2
    local data
    data=$(ufw status verbose 2>&1) || { cis_error "$data"; return 2; }
    printf '%s\n' "$data"
    grep -q '^Status: active' <<< "$data" && grep -Eq '^Default:.*(deny|reject) \(outgoing\)' <<< "$data"
}

check_ssh() {
    cis_require sshd ss python3 || return 2
    [[ -n ${CIS_VICTIM_IP:-} ]] || { cis_error 'configure CIS_VICTIM_IP in defaults/lab.env'; return 2; }
    python3 -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1])' "$CIS_VICTIM_IP" || return 2
    local cfg sockets effective listening expected
    cfg=$(sshd -T 2>&1) || { cis_error "$cfg"; return 2; }
    sockets=$(ss -Hlnt "sport = :$CIS_EXPECT_SSH_PORT" 2>&1) || { cis_error "$sockets"; return 2; }
    effective=$(awk '$1=="listenaddress" {print $2}' <<< "$cfg" | sort -u)
    listening=$(awk '{print $4}' <<< "$sockets" | sort -u)
    expected="$CIS_VICTIM_IP:$CIS_EXPECT_SSH_PORT"
    printf 'Configured=%s Runtime=%s Expected=%s\n' "$effective" "$listening" "$expected"
    [[ $effective == "$expected" && $listening == "$expected" ]]
}

check_tmout() { python3 "$CIS_PROJECT_ROOT/lib/policy.py" tmout "${CIS_TEST_ROOT:-}" "$CIS_EXPECT_TMOUT_MAX"; }
check_tls() { python3 "$CIS_PROJECT_ROOT/lib/policy.py" tls "${CIS_TEST_ROOT:-}"; }

# Secondary checks only. Their output never replaces the CIS stdout.
case ${1:-} in
    1.1.1.1) check_module cramfs ;;
    1.1.2.2.4) check_shm ;;
    1.5.7) check_apport ;;
    3.3.1.1) check_sysctl net.ipv4.ip_forward "$CIS_EXPECT_FORWARDING" ;;
    3.3.1.2) check_sysctl net.ipv4.conf.all.forwarding "$CIS_EXPECT_FORWARDING" ;;
    3.3.1.3) check_sysctl net.ipv4.conf.default.forwarding "$CIS_EXPECT_FORWARDING" ;;
    4.1.4) check_ufw ;;
    5.1.24) check_ssh ;;
    5.4.3.2) check_tmout ;;
    6.1.2.1) check_package rsyslog ;;
    6.1.2.8) check_package rsyslog-gnutls ;;
    6.1.2.9) check_tls ;;
    *) exit 2 ;;
esac
