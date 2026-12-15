# shellcheck shell=bash
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/env.sh" || exit 2
# These functions COLLECT evidence. A successful collector never grants compliance PASS.
collect_manual() {
    local id=$1 file tree rc
    printf 'Manual control: %s\nCollected UTC: %s\nHuman assessment required.\n' "$id" "$(date -u +%FT%TZ)"
    case $id in
        1.2.2.1)
            cis_require apt-get apt-mark dpkg-query || return 2
            echo '--- Existing APT metadata timestamps (no apt update performed) ---'
            find "$(cis_path /var/lib/apt/lists)" -maxdepth 1 -name '*InRelease' -printf '%TY-%Tm-%Td %TT %f\n' || return 2
            echo '--- Simulated upgrades ---'; apt-get -s upgrade || return 2
            echo '--- Held packages ---'; apt-mark showhold || return 2
            echo '--- Security packages (missing packages are evidence for reviewer) ---'
            dpkg-query -W apparmor auditd ufw || echo 'One or more packages not installed; review required'
            echo '--- Reboot marker ---'; [[ ! -e $(cis_path /var/run/reboot-required) ]] || cat "$(cis_path /var/run/reboot-required)"
            ;;
        6.2.3.30)
            cis_require augenrules auditctl || return 2
            echo '--- On-disk merge check ---'; augenrules --check; rc=$?
            (( rc <= 1 )) || return 2
            echo "augenrules rc=$rc"
            echo '--- Actual runtime rules (compare CONTENT, not just count) ---'; auditctl -l || return 2
            echo '--- Kernel audit settings ---'; auditctl -s || return 2
            echo '--- Persistent rules ---'; cat "$(cis_path /etc/audit/audit.rules)" || return 2
            ;;
        2.1.4)
            cis_require ss || return 2
            echo '--- TCP/UDP listening sockets and processes ---'; ss -lntup || return 2
            echo 'Reviewer must match each listener to approved host purpose; no automatic port whitelist PASS.'
            ;;
        3.1.1)
            cis_require ip sysctl || return 2
            echo '--- IPv6 addresses ---'; ip -6 address show || return 2
            echo '--- IPv6 disable settings ---'
            sysctl net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6 || return 2
            ;;
        7.1.13)
            cis_require python3 find findmnt stat || return 2
            python3 "$CIS_PROJECT_ROOT/lib/collect_suid.py" "${CIS_TEST_ROOT:-}" || return 2
            ;;
        1.1.1.11)
            cis_require uname lsmod findmnt find modprobe || return 2
            tree=$(cis_path "/lib/modules/$(uname -r)/kernel/fs")
            [[ -d $tree ]] || tree=$(cis_path "/usr/lib/modules/$(uname -r)/kernel/fs")
            [[ -d $tree ]] || { cis_error 'filesystem module tree unavailable'; return 2; }
            echo '--- Mounted filesystems ---'; findmnt -rn -o TARGET,FSTYPE,OPTIONS || return 2
            echo '--- Loaded modules ---'; lsmod || return 2
            echo '--- Filesystem module files ---'; find "$tree" -type f -name '*.ko*' || return 2
            echo '--- Effective modprobe policy ---'; modprobe --showconfig || return 2
            ;;
        6.1.1.1.4)
            cis_require find stat getfacl || return 2
            for tree in /var/log/journal /run/log/journal; do
                tree=$(cis_path "$tree")
                if [[ -d $tree ]]; then
                    find "$tree" -xdev -printf '%m %u %g %p\n' || return 2
                    getfacl -R -p "$tree" || return 2
                else echo "Not present: $tree"; fi
            done
            ;;
        6.1.1.1.5)
            cis_require systemd-analyze journalctl df || return 2
            echo '--- Merged journald configuration ---'; systemd-analyze cat-config systemd/journald.conf || return 2
            echo '--- Current disk usage ---'; journalctl --disk-usage || return 2
            df -h /var/log || return 2
            echo "Local policy note: ${CIS_JOURNAL_POLICY_NOTE:-not configured; reviewer must define policy}"
            ;;
        *) cis_error "unknown Manual control: $id"; return 2 ;;
    esac
    return 0
}
