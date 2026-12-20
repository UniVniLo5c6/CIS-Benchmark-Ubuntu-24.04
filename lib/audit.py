"""Run a pinned CIS procedure on the assessed host. No remediation here."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

from expected import MeasurementError, check_execution, evaluate

ROOT = Path(__file__).resolve().parents[1]
GUARDS = {'1.1.1.1', '1.1.2.2.4', '1.5.7', '3.3.1.1', '3.3.1.2', '3.3.1.3',
          '4.1.4', '5.1.24', '5.4.3.2', '6.1.2.1', '6.1.2.8', '6.1.2.9'}


def load(rule):
    if not re.fullmatch(r'\d+(?:\.\d+)+', rule):
        raise MeasurementError('invalid ID')
    contract = json.loads((ROOT / 'expected' / f'{rule}.json').read_text())
    folder = ROOT / 'cis-original/audit' / rule
    steps = contract['steps']
    if (contract['id'] != rule or not steps or
            [s['file'] for s in steps] != sorted(p.name for p in folder.glob('*.sh'))):
        raise MeasurementError('incomplete or invalid script list')
    for step in steps:
        path = folder / step['file']
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != step['sha256']:
            raise MeasurementError(f'checksum mismatch: {path.name}')
    return contract, folder


def execute(argv, timeout=45):
    # Capture PIPESTATUS from Bash itself without editing the script or piping its stdout.
    with tempfile.TemporaryFile() as codes:
        env = dict(os.environ, BASH_ENV=str(ROOT/'lib/pipe-status.sh'), CIS_PIPE_FD=str(codes.fileno()))
        with subprocess.Popen(['bash', *argv], env=env, pass_fds=(codes.fileno(),),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, start_new_session=True) as process:
            try:
                out, err = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                out, err = process.communicate()
                return 124, [], out, err + b'\nERROR: step timed out\n'
        codes.seek(0)
        return process.returncode, list(map(int, codes.read().split())), out, err


def record(directory, log, name, result, *, raw=True):
    rc, pipeline, out, err = result
    if raw:
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    sys.stderr.buffer.write(err)
    sys.stderr.buffer.flush()
    log.append(dict(file=name, rc=rc, pipeline=pipeline))
    if directory:
        (directory / (name+'.out')).write_bytes(out)
        (directory / (name+'.err')).write_bytes(err)


def measure(rule, directory, trace):
    contract, folder = load(rule)
    trace['expected'] = contract
    for tool in contract['requires']:
        if not shutil.which(tool):
            raise MeasurementError('missing tool: ' + tool)
    results = []
    for step in contract['steps']:
        name = step['file']
        if (rule, name) == ('1.2.2.1', '01-cmd.sh'):
            trace['steps'].append(dict(file=name, skipped=step['skip']))
            continue
        if rule == '1.1.1.1' and step.get('when') == 'module-present' and not results[0].strip():
            trace['steps'].append(dict(file=name, skipped='cramfs not found'))
            continue
        result = execute([folder/name], timeout=180 if rule == '7.1.13' else 45)
        record(directory, trace['steps'], name, result)
        rc, pipeline, out, err = result
        text = out.decode(errors='replace')
        check_execution(rule, name, rc, pipeline, err.decode(errors='replace'), text)
        results.append(text)
    passed = evaluate(contract, results)
    trace['cis_output_matches'] = passed
    if rule in GUARDS:
        result = execute([ROOT/'lib/checks.sh', rule])
        record(directory, trace['steps'], 'lab-check', result, raw=False)
        guard = result[0]
        trace['lab_check_rc'] = guard
        if guard == 4 and rule == '1.1.2.2.4':
            return 4
        if guard not in (0, 1):
            raise MeasurementError('lab-check failed to measure, see lab-check.out')
        if guard == 0 and not passed and rule in {'5.1.24', '6.1.2.9', '5.4.3.2'}:
            raise MeasurementError('CIS output and lab parser disagree, review before applying changes')
        passed = passed and guard == 0
    if rule == '6.2.3.30':
        # The CIS --check command only checks the merge on disk.
        result = execute([ROOT/'lib/collect.sh', rule])
        record(directory, trace['steps'], 'runtime-rules', result)
        if result[0]:
            raise MeasurementError('could not collect runtime audit rules')
    return 10 if passed is False else 0


def main(rule):
    os.umask(0o077)
    directory = Path(os.environ['CIS_STEP_DIR']) if os.environ.get('CIS_STEP_DIR') else None
    trace = dict(rule=rule, steps=[])
    if directory:
        directory.mkdir(parents=True, exist_ok=False)
    try:
        rc = measure(rule, directory, trace)
    except (OSError, ValueError, TypeError, KeyError, IndexError, re.error, subprocess.SubprocessError) as exc:
        rc = 2
        trace['error'] = str(exc)
        print(f'ERROR: {exc}', file=sys.stderr)
    if directory:
        trace['adapter_rc'] = 1 if rc == 10 else rc
        (directory/'result.json').write_text(json.dumps(trace, indent=2)+'\n')
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
