# Shared wrapper for the three coupled IPv4 parameters. One timer per run.
[[ $CIS_FORWARDING_APPROVED == true ]] || exit 2
target=/etc/sysctl.d/60-ipv4_sysctl.conf
cis_regular_target "$target"
case $CIS_FIX_RULE in
    3.3.1.1) key=net.ipv4.ip_forward ;;
    3.3.1.2) key=net.ipv4.conf.all.forwarding ;;
    3.3.1.3) key=net.ipv4.conf.default.forwarding ;;
    *) exit 2 ;;
esac
unit=cis-ipv4-$(basename "$CIS_BACKUP_DIR")
snapshot=$CIS_BACKUP_DIR/forwarding
if [[ ! -d $snapshot ]]; then
    # Snapshot only possible edit targets, including the resolved systemd includes.
    install -d -m 0700 "$snapshot"
    /usr/lib/systemd/systemd-sysctl --cat-config > "$snapshot/sources"
    python3 - "$snapshot" "$target" <<'PY'
from pathlib import Path
import re, sys, subprocess
base, target = map(Path, sys.argv[1:])
paths = {target, Path('/etc/sysctl.conf')}
paths.update(Path(p) for p in re.findall(r'^# (/[^\s]+\.conf)$', (base/'sources').read_text(), re.M))
ufw = Path('/etc/default/ufw')
if ufw.is_file():
    paths.update(Path(x.strip('"').strip("'")) for x in re.findall(r'^\s*IPT_SYSCTL=(\S+)', ufw.read_text(), re.M))
for p in paths:
    if not p.is_file():
        continue
    p = p.resolve()
    if not p.is_relative_to('/etc'):
        if re.search(r'(?m)^\s*net[./]ipv4[./](ip_forward|conf[./](all|default)[./]forwarding)\s*=\s*1',p.read_text()):
            raise SystemExit(f'Review vendor file before proceeding: {p}')
        continue
    subprocess.run(['cp','-a','--parents','--',str(p),str(base)], check=True)
PY
    if [[ ! -f $target ]]; then touch "$snapshot/absent"; fi
    for path in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/{all,default}/forwarding /proc/sys/net/ipv4/conf/*/forwarding; do
        printf '%s %s\n' "$path" "$(< "$path")" >> "$snapshot/runtime"
    done
    cat > "$snapshot/rollback.sh" <<'ROLLBACK'
#!/usr/bin/env bash
set -u
cd "$(dirname "$0")" || exit 2
rc=0
if [[ -e absent ]]; then
    mv /etc/sysctl.d/60-ipv4_sysctl.conf ./withdrawn.conf || rc=1
fi
while IFS= read -r -d '' file; do
    cmp -s "$file" "/$file" || cp -a -- "$file" "/$file" || rc=1
done < <(find etc -type f -print0)
while read -r path value; do
    [[ -f $path ]] || continue
    printf '%s\n' "$value" > "$path" || rc=1
done < runtime
exit "$rc"
ROLLBACK
    chmod 0700 "$snapshot/rollback.sh"
    systemd-run --unit="$unit" --on-active=5min /bin/bash "$snapshot/rollback.sh"
fi
systemctl is-active --quiet "$unit.timer" || exit 2
# CIS ends this example with grep && sed. A last non-match returns 1.
cis_step 01-bash.sh || {
    [[ $? == 1 && ! -s $CIS_FIX_DIR/01-bash.sh.err ]] || exit 2
}
if [[ -d /etc/sysctl.d ]]; then
    cis_step 02-cmd.sh 'Directory already exists'
else
    cis_step 02-cmd.sh
fi
if [[ -f $target ]] && grep -Fxq "$key = 0" "$target"; then
    cis_step 03-cmd.sh 'Assignment already present'
else
    cis_step 03-cmd.sh
fi
cis_step 04-cmd.sh
echo "Rollback armed: $unit.timer"
