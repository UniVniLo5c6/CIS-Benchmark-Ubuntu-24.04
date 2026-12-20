# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || exit 2

check_perm() {
    local file mode uid gid max=$2 kind
    file=$(cis_path "$1")
    [[ -f $file ]] || { cis_error "missing/non-regular file: $1"; return 2; }
    local data
    data=$(stat -Lc '%a %u %g' "$file") || return 2
    read -r mode uid gid <<< "$data"
    [[ $mode =~ ^[0-7]{3,4}$ && $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || return 2
    printf 'Mode=%s, UID=%s, GID=%s; permitted=%s, UID=%s, GID=%s\n' "$mode" "$uid" "$gid" "$max" "$CIS_EXPECT_UID" "$CIS_EXPECT_GID"
    [[ $uid == "$CIS_EXPECT_UID" && $gid == "$CIS_EXPECT_GID" ]] && (( (8#$mode & ~8#$max) == 0 ))
}

check_directory() {
    [[ -d $(cis_path "$1") ]] || { cis_error "missing directory: $1"; return 2; }
    local data mode uid gid
    data=$(stat -Lc '%a %u %g' "$(cis_path "$1")") || return 2
    read -r mode uid gid <<< "$data"
    [[ $mode =~ ^[0-7]{3,4}$ && $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || return 2
    printf 'Directory=%s Mode=%s UID=%s GID=%s; permitted=%s\n' "$1" "$mode" "$uid" "$gid" "$CIS_EXPECT_APT_DIRECTORY_MODE"
    [[ $uid == "$CIS_EXPECT_UID" && $gid == "$CIS_EXPECT_GID" ]] && (( (8#$mode & ~8#$CIS_EXPECT_APT_DIRECTORY_MODE) == 0 ))
}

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

check_service() {
    cis_require systemctl || return 2
    local data active enabled
    data=$(systemctl show "$1" -p LoadState -p ActiveState 2>&1) || { cis_error "$data"; return 2; }
    grep -qx 'LoadState=not-found' <<< "$data" && { echo "Service=$1 not installed"; return 1; }
    active=$(sed -n 's/^ActiveState=//p' <<< "$data")
    [[ -n $active ]] || { cis_error "missing ActiveState for $1"; return 2; }
    printf 'Service=%s Active=%s\n' "$1" "$active"
    [[ $active == active ]] || return 1
    if [[ ${2:-} == enabled ]]; then
        enabled=$(systemctl is-enabled "$1" 2>&1)
        printf 'Enabled=%s\n' "$enabled"
        [[ $enabled == enabled ]] || return 1
    fi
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

check_apt() {
    cis_require apt-config || return 2
    local data rec sug
    data=$(apt-config dump 2>&1) || { cis_error "$data"; return 2; }
    rec=$(awk -F'"' '/^APT::Install-Recommends[[:space:]]/ {print $2}' <<< "$data")
    sug=$(awk -F'"' '/^APT::Install-Suggests[[:space:]]/ {print $2}' <<< "$data")
    [[ -n $rec && -n $sug ]] || { cis_error 'effective APT values unavailable; do not substitute a reference default'; return 2; }
    printf 'Recommends=%s Suggests=%s; expected=%s/%s\n' "$rec" "$sug" "$CIS_EXPECT_RECOMMENDS" "$CIS_EXPECT_SUGGESTS"
    [[ $rec == "$CIS_EXPECT_RECOMMENDS" && $sug == "$CIS_EXPECT_SUGGESTS" ]]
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
    if [[ -z ${CIS_TEST_ROOT:-} && $EUID -eq 0 && ! -d /run/sshd ]]; then
        install -d -m 755 /run/sshd || return 2
    fi
    cfg=$(sshd -T 2>&1) || { cis_error "$cfg"; return 2; }
    sockets=$(ss -Hlnt "sport = :$CIS_EXPECT_SSH_PORT" 2>&1) || { cis_error "$sockets"; return 2; }
    effective=$(awk '$1=="listenaddress" {print $2}' <<< "$cfg" | sort -u)
    listening=$(awk '{print $4}' <<< "$sockets" | sort -u)
    expected="$CIS_VICTIM_IP:$CIS_EXPECT_SSH_PORT"
    printf 'Configured=%s Runtime=%s Expected=%s\n' "$effective" "$listening" "$expected"
    [[ $effective == "$expected" && $listening == "$expected" ]]
}

check_shells() {
    local file
    file=$(cis_path /etc/shells)
    [[ -r $file ]] || return 2
    if grep -Eq '^[[:space:]]*([^#[:space:]]*/)?nologin[[:space:]]*$' "$file"; then
        echo 'nologin listed as a valid login shell'; return 1
    fi
    echo 'nologin not listed in /etc/shells'
}

check_tmout() { python3 "$CIS_PROJECT_ROOT/lib/policy.py" tmout "${CIS_TEST_ROOT:-}" "$CIS_EXPECT_TMOUT_MAX"; }
check_tls() { python3 "$CIS_PROJECT_ROOT/lib/policy.py" tls "${CIS_TEST_ROOT:-}"; }
