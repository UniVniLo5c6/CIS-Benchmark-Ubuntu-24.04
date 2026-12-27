#!/usr/bin/env python3
"""Time-limited rollback rehearsal for v3 sysctl and /dev/shm."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path('/var/backups/cis-v3-persistent-rollback')
SCRIPT = Path('/usr/local/sbin/cis-v3-persistent-rollback.py')
UNIT = 'cis-v3-persistent-rollback'
TARGET = Path('/etc/sysctl.d/60-ipv4_sysctl.conf')
FSTAB = Path('/etc/fstab')


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def save():
    if ROOT.exists():
        raise RuntimeError(f'Backup already exists: {ROOT}')
    ROOT.mkdir(mode=0o700, parents=True)
    config = command('/usr/lib/systemd/systemd-sysctl', '--cat-config')
    files = {FSTAB.resolve(), Path('/etc/sysctl.conf').resolve(), TARGET}
    for line in config.splitlines():
        if line.startswith('# /') and line.endswith('.conf'):
            candidate = Path(line[2:])
            if candidate.exists():
                files.add(candidate.resolve())
    ufw = Path('/etc/default/ufw')
    if ufw.exists():
        for line in ufw.read_text().splitlines():
            if line.startswith('IPT_SYSCTL='):
                candidate = Path(line.split('=', 1)[1].strip().strip("'\""))
                if candidate.is_file():
                    files.add(candidate.resolve())
    entries = []
    for path in sorted(files):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RuntimeError(f'Unsupported file: {path}')
        entry = {'path': str(path), 'exists': path.exists()}
        if path.exists():
            backup = ROOT / 'files' / str(path).lstrip('/')
            backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(path, backup)
            st = path.stat()
            entry.update(uid=st.st_uid, gid=st.st_gid,
                         sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        entries.append(entry)
    runtime = {}
    for path in sorted(Path('/proc/sys/net/ipv4/conf').glob('*/forwarding')):
        runtime[str(path)] = path.read_text().strip()
    snapshot = {'files': entries, 'runtime': runtime,
                'ip_forward': command('sysctl', '-n', 'net.ipv4.ip_forward'),
                'shm_options': command('findmnt', '-n', '-M', '/dev/shm', '-o', 'OPTIONS')}
    (ROOT / 'snapshot.json').write_text(json.dumps(snapshot, indent=2) + '\n')
    subprocess.run(['systemd-run', f'--unit={UNIT}', '--on-active=90s',
                    '--timer-property=AccuracySec=1s', str(SCRIPT), 'restore'], check=True)
    subprocess.run(['systemctl', 'is-active', '--quiet', UNIT + '.timer'], check=True)
    print(f'ARMED: {ROOT} (90 seconds); files={len(entries)}', flush=True)


def test_changes():
    if command('systemctl', 'is-active', UNIT + '.timer') != 'active':
        raise RuntimeError('Timer is not active')
    snap = json.loads((ROOT / 'snapshot.json').read_text())
    if any(x['path'] == str(TARGET) and not x['exists'] for x in snap['files']):
        TARGET.touch(mode=0o644)
    with TARGET.open('a') as f:
        f.write('\n# CIS rollback rehearsal\nnet.ipv4.ip_forward = 0\nnet.ipv4.conf.all.forwarding = 0\nnet.ipv4.conf.default.forwarding = 0\n')
    with FSTAB.open('a') as f:
        f.write('\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0 # CIS rollback rehearsal\n')
    subprocess.run(['findmnt', '--verify', '--tab-file', str(FSTAB)], check=True)
    subprocess.run(['sysctl', '-w', 'net.ipv4.ip_forward=0',
                    'net.ipv4.conf.all.forwarding=0',
                    'net.ipv4.conf.default.forwarding=0'], check=True)
    subprocess.run(['mount', '-o', 'remount,noexec', '/dev/shm'], check=True)
    print('TEST APPLIED; timer remains armed', flush=True)


def restore():
    snap = json.loads((ROOT / 'snapshot.json').read_text())
    errors = []
    for entry in snap['files']:
        path = Path(entry['path'])
        try:
            if path.is_symlink():
                raise RuntimeError(f'Refusing to replace symlink: {path}')
            if entry['exists']:
                backup = ROOT / 'files' / str(path).lstrip('/')
                if hashlib.sha256(backup.read_bytes()).hexdigest() != entry['sha256']:
                    raise RuntimeError(f'Corrupt backup: {backup}')
                if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
                    shutil.copy2(backup, path)
                    os.chown(path, entry['uid'], entry['gid'])
            elif path.exists():
                path.unlink()
        except Exception as error:
            errors.append(str(error))
    for args in (['systemctl', 'daemon-reload'],
                 ['sysctl', '-w', 'net.ipv4.ip_forward=' + snap['ip_forward']]):
        if subprocess.run(args).returncode:
            errors.append('Command failed: ' + ' '.join(args))
    for name, value in snap['runtime'].items():
        p = Path(name)
        if p.exists():
            try:
                p.write_text(value + '\n')
            except OSError as error:
                errors.append(str(error))
    option = 'noexec' if 'noexec' in snap['shm_options'].split(',') else 'exec'
    if subprocess.run(['mount', '-o', 'remount,' + option, '/dev/shm']).returncode:
        errors.append('Remount failed')
    (ROOT / 'restore-result.json').write_text(json.dumps({'ok': not errors, 'errors': errors}, indent=2) + '\n')
    if errors:
        raise RuntimeError('; '.join(errors))
    print('RESTORE OK', flush=True)


def main():
    if os.geteuid() != 0 or command('hostname') != 'ip-172-31-97-46':
        raise RuntimeError('Run as root on Victim-v3 only')
    if len(sys.argv) != 2 or sys.argv[1] not in ('prepare', 'test', 'restore'):
        raise RuntimeError('Usage: prepare | test | restore')
    {'prepare': save, 'test': test_changes, 'restore': restore}[sys.argv[1]]()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
