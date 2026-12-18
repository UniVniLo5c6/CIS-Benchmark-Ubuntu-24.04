#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"
set -euo pipefail
[[ ${CIS_UFW_OUTGOING_APPROVED:-false} == true && -n ${CIS_BACKUP_DIR:-} ]] || exit 2
status=$(ufw status verbose)
grep -q '^Status: active' <<< "$status" || { echo 'ERROR: configure/enable UFW before this rule' >&2; exit 2; }
[[ -n ${CIS_CONTROLLER_IP:-} ]] || exit 2
dns=${CIS_DNS_SERVERS:-}
if [[ -z $dns ]]; then
    dns=$(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -v '^127\.' | sort -u || true)
fi
[[ -n $dns ]] || { echo 'ERROR: configure CIS_DNS_SERVERS; no usable DNS resolver found' >&2; exit 2; }
python3 - "$dns" <<'PY'
import ipaddress,sys
for x in sys.argv[1].split():assert not ipaddress.IPv4Address(x).is_loopback
PY
snapshot="$CIS_BACKUP_DIR/4.1.4"
[[ -d $snapshot/etc/ufw && -f $snapshot/etc/default/ufw ]] || exit 2
rollback="$snapshot/rollback.sh"
{
    printf '#!/usr/bin/env bash\nset -euo pipefail\n'
    printf 'cp -a %q/. /etc/ufw/\n' "$snapshot/etc/ufw"
    printf 'cp -a %q /etc/default/ufw\n' "$snapshot/etc/default/ufw"
    printf 'ufw reload\n'
} > "$rollback"
chmod 700 "$rollback"
unit="cis-layout-ufw-$(basename "$CIS_BACKUP_DIR")"
if systemctl is-active --quiet "$unit.timer"; then echo 'ERROR: timer already active' >&2; exit 2; fi
systemd-run --unit="$unit" --on-active=5min /bin/bash "$rollback"
systemctl is-active --quiet "$unit.timer" || exit 2
# Timer is armed before any firewall write, including allow rules.
ufw allow in from "$CIS_CONTROLLER_IP" to any port "$CIS_EXPECT_SSH_PORT" proto tcp
ufw allow out to "${CIS_TLS_TARGET:-$CIS_CONTROLLER_IP}" port "${CIS_TLS_PORT:-6514}" proto tcp
for address in $dns; do
    ufw allow out to "$address" port 53 proto udp
    ufw allow out to "$address" port 53 proto tcp
done
ufw allow out 80/tcp
ufw allow out 443/tcp
ufw allow out 123/udp
ufw default deny outgoing
echo "Rollback scheduled: $unit.timer; confirm from a NEW Controller SSH session"
