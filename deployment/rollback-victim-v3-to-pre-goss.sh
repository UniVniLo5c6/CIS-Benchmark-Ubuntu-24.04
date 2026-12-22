#!/usr/bin/env bash
set -euo pipefail
baseline=/var/backups/cis-layout/20261221T165251Z-16263-9865
[[ $EUID -eq 0 && $(hostname) == ip-172-31-97-46 ]] || { echo 'Wrong host or privileges' >&2; exit 2; }
[[ $# -eq 1 && ( $1 == --check || $1 == --apply ) ]] || { echo 'Usage: sudo bash script --check|--apply' >&2; exit 2; }
[[ -d $baseline && -f $baseline/forwarding/rollback.sh ]] || { echo 'Baseline backup missing' >&2; exit 2; }
[[ $(stat -c %a "$baseline/1.2.1.4/etc/apt/trusted.gpg.d") == 777 ]] || exit 2
[[ $(stat -c %a "$baseline/7.1.3/etc/group") == 664 ]] || exit 2
grep -Fxq /usr/sbin/nologin "$baseline/5.4.3.1/etc/shells" || exit 2
[[ -f /etc/profile.d/50-tmout.sh ]] || exit 2
for module in cramfs freevxfs hfs; do
    config=/etc/modprobe.d/60-$module.conf
    [[ -f $config && ! -L $config ]] || exit 2
    grep -Fxq "install $module /bin/false" "$config" || exit 2
    grep -Fxq "blacklist $module" "$config" || exit 2
done
echo 'Will restore first pre-Goss snapshot of 11 failed controls.'
echo 'Modules: remove three 60-*.conf directives'
echo 'APT trusted.gpg.d: mode 0755 -> 0777'
echo 'Shells: restore /usr/sbin/nologin; remove 50-tmout.sh'
echo 'Group: mode 0644 -> 0664'
echo 'rsyslog: active/enabled -> inactive/disabled'
echo 'IPv4 forwarding: restore recorded pre-Goss runtime and sysctl files'
[[ $1 == --apply ]] || exit 0

recovery=/var/backups/cis-demo-reset-$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$recovery"
for path in /etc/modprobe.d/60-cramfs.conf /etc/modprobe.d/60-freevxfs.conf /etc/modprobe.d/60-hfs.conf \
            /etc/apt/trusted.gpg.d /etc/shells /etc/profile.d/50-tmout.sh /etc/group \
            /etc/sysctl.d/60-ipv4_sysctl.conf; do
    cp -a --parents -- "$path" "$recovery"
done
systemctl is-active rsyslog > "$recovery/rsyslog.active" || true
systemctl is-enabled rsyslog > "$recovery/rsyslog.enabled" || true
for key in net.ipv4.ip_forward net.ipv4.conf.all.forwarding net.ipv4.conf.default.forwarding; do
    sysctl -n "$key" >> "$recovery/forwarding.runtime"
done
echo "Recovery snapshot: $recovery"

for module in cramfs freevxfs hfs; do
    rm -- "/etc/modprobe.d/60-$module.conf"
done
chmod --reference="$baseline/1.2.1.4/etc/apt/trusted.gpg.d" /etc/apt/trusted.gpg.d
cp -a -- "$baseline/5.4.3.1/etc/shells" /etc/shells
rm -- /etc/profile.d/50-tmout.sh
chmod --reference="$baseline/7.1.3/etc/group" /etc/group
systemctl disable --now rsyslog
bash "$baseline/forwarding/rollback.sh"
echo 'Pre-Goss configuration restored. Run a fresh Goss audit and service checks.'
