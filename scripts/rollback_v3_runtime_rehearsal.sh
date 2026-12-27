#!/usr/bin/env bash
set -euo pipefail

# Runtime rehearsal only; no persistent sysctl or fstab files are edited.
state=/var/backups/cis-v3-runtime-rollback
unit=cis-v3-runtime-rollback
[[ $EUID -eq 0 ]] || { echo 'ERROR: run as root' >&2; exit 2; }
case "${1:-}" in
  prepare)
    [[ ! -e $state ]] || { echo "ERROR: existing $state; inspect it first" >&2; exit 2; }
    install -d -m 0700 "$state"
    findmnt -n -M /dev/shm -o OPTIONS > "$state/shm-options"
    sysctl -n net.ipv4.ip_forward > "$state/ip-forward"
    : > "$state/interface-forwarding"
    for p in /proc/sys/net/ipv4/conf/*/forwarding; do
      [[ -f $p ]] || continue
      printf '%s %s\n' "$p" "$(cat "$p")" >> "$state/interface-forwarding"
    done
    cp -a /etc/fstab "$state/fstab"
    systemd-run --unit="$unit" --on-active=5m --timer-property=AccuracySec=1s \
      /bin/bash /usr/local/sbin/cis-v3-runtime-rollback.sh restore
    systemctl is-active --quiet "$unit.timer"
    echo "ARMED: $state; rollback will run in 5 minutes"
    ;;
  restore)
    [[ -f $state/ip-forward && -f $state/interface-forwarding && -f $state/shm-options ]] || exit 2
    rc=0
    sysctl -w "net.ipv4.ip_forward=$(cat "$state/ip-forward")" || rc=1
    while read -r path value; do
      [[ $path == /proc/sys/net/ipv4/conf/*/forwarding && $value =~ ^[01]$ ]] || { rc=1; continue; }
      [[ -f $path ]] || continue
      printf '%s\n' "$value" > "$path" || rc=1
    done < "$state/interface-forwarding"
    options=$(cat "$state/shm-options")
    if [[ ,$options, == *,noexec,* ]]; then
      mount -o remount,noexec /dev/shm || rc=1
    else
      mount -o remount,exec /dev/shm || rc=1
    fi
    if ! cmp -s /etc/fstab "$state/fstab"; then
      echo 'ERROR: fstab changed; not overwriting concurrent edits' >&2
      rc=1
    fi
    printf '%s\n' "$rc" > "$state/restore-rc"
    exit "$rc"
    ;;
  *) echo "Usage: sudo $0 prepare|restore" >&2; exit 2 ;;
esac
