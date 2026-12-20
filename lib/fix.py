"""Validate the CIS remediation plan and run only the step requested by its wrapper."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def plan(rule):
    if not re.fullmatch(r'\d+(?:\.\d+)+', rule):
        raise ValueError('invalid remediation ID')
    folder = ROOT / 'cis-original/remediation' / rule
    spec = json.loads((folder / 'plan.json').read_text())
    if spec['id'] != rule or [s['file'] for s in spec['steps']] != sorted(p.name for p in folder.glob('*.sh')):
        raise ValueError('invalid remediation plan')
    if not spec['steps'] and spec['source'] != 'config-only':
        raise ValueError('missing remediation commands')
    for item in spec['steps']:
        path = folder / item['file']
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
            raise ValueError(f'checksum mismatch: {path}')
    return spec, folder


def step(rule, directory, name, reason=None):
    spec, folder = plan(rule)
    target = directory / 'result.json'
    trace = json.loads(target.read_text())
    if trace['plan'] != spec or any(s['file'] == name for s in trace['steps']):
        raise ValueError('changed plan or duplicate step')
    item = next((s for s in spec['steps'] if s['file'] == name), None)
    if not item or item.get('disabled') or (rule, name) == ('1.5.7', '03-cmd.sh'):
        raise ValueError('step is not enabled')
    if reason:
        trace['steps'].append(dict(file=name, skipped=reason))
        rc = 0
    else:
        result = subprocess.run(['bash', folder / name], stdin=subprocess.DEVNULL, capture_output=True)
        rc = result.returncode
        (directory / (name+'.out')).write_bytes(result.stdout)
        (directory / (name+'.err')).write_bytes(result.stderr)
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
        trace['steps'].append(dict(file=name, rc=rc))
    target.write_text(json.dumps(trace, indent=2)+'\n')
    return rc


def apply(rule, directory):
    spec, _ = plan(rule)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    path = directory / 'result.json'
    skipped = [dict(file=s['file'], skipped=s['disabled']) for s in spec['steps'] if s.get('disabled')]
    path.write_text(json.dumps(dict(rule=rule, plan=spec, steps=skipped), indent=2)+'\n')
    wrapper = ROOT/'remediation'/f'{rule}.sh'
    result = subprocess.run(['bash', wrapper], stdin=subprocess.DEVNULL,
                            env=dict(os.environ, CIS_FIX_RULE=rule, CIS_FIX_DIR=str(directory)))
    trace = json.loads(path.read_text())
    trace['wrapper_rc'] = result.returncode
    trace['wrapper_sha256'] = hashlib.sha256(wrapper.read_bytes()).hexdigest()
    path.write_text(json.dumps(trace, indent=2)+'\n')
    if not result.returncode and len(trace['steps']) != len(spec['steps']):
        raise ValueError('wrapper missed a remediation step')
    return result.returncode


if __name__ == '__main__':
    try:
        if os.geteuid() != 0 or os.getenv('CIS_APPLY') != '1' or os.getenv('CIS_TEST_ROOT'):
            raise ValueError('use the privileged remediation workflow')
        action, rule, directory, *args = sys.argv[1:]
        if action not in ('apply', 'step'):
            raise ValueError('invalid action')
        sys.exit((apply if action == 'apply' else step)(rule, Path(directory), *args))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(2)
