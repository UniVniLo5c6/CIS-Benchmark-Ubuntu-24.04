#!/usr/bin/env python3
"""Execute a custom CIS control (audit or remediate) using the unified contract."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from custom_controls import MeasurementError, aggregate_audit_steps, evaluate_step


def verify_sha256(path: Path, expected_sha: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise MeasurementError(f'Script không tồn tại hoặc là symlink không an toàn: {path.name}')
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected_sha:
        raise MeasurementError(f'Sai SHA-256 cho {path.name}: {actual[:12]} != {expected_sha[:12]}')


def run_bash_script(path: Path, timeout: int, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    env = dict(os.environ)
    env.setdefault('LC_ALL', 'C')
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        ['/bin/bash', str(path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_audit(control_dir: Path) -> dict[str, Any]:
    spec = json.loads((control_dir / 'spec.json').read_text(encoding='utf-8'))
    step_outcomes: list[dict[str, Any]] = []
    actual_parts: list[str] = []

    for index, step in enumerate(spec['audit']['steps'], start=1):
        script_path = control_dir / step['file']
        try:
            verify_sha256(script_path, step['sha256'])
            rc, stdout, stderr = run_bash_script(script_path, int(step.get('timeout', 30)))
            result = evaluate_step(step, rc, stdout, stderr)
            step_outcomes.append({
                'step': index,
                'file': step['file'],
                'rc': rc,
                'status': result['status'],
                'actual': result['actual'],
                'expected': result['expected'],
                'rule_results': result['rule_results'],
            })
            actual_parts.append(f"S{index}:{result['actual']}")
        except (MeasurementError, subprocess.TimeoutExpired, OSError) as exc:
            step_outcomes.append({
                'step': index,
                'file': step['file'],
                'status': 'ERROR',
                'error': str(exc),
            })
            actual_parts.append(f"S{index}:ERROR({exc})")

    overall = aggregate_audit_steps(spec['type'], step_outcomes)
    return {
        'id': spec['id'],
        'name': spec['title'],
        'member': spec['member'],
        'type': spec['type'],
        'status': overall,
        'actual': ' | '.join(actual_parts)[:400],
        'expected': spec.get('expected_summary', ''),
        'default': 'N/A',
        'steps': step_outcomes,
    }


def run_remediate(control_dir: Path, approve_high_risk: bool) -> dict[str, Any]:
    spec = json.loads((control_dir / 'spec.json').read_text(encoding='utf-8'))
    base = {
        'id': spec['id'],
        'name': spec['title'],
        'member': spec['member'],
    }
    if spec['type'] == 'Manual' or not spec['remediation'].get('enabled', False):
        return {
            **base,
            'status': 'SKIP',
            'before': 'PENDING' if spec['type'] == 'Manual' else 'SKIP',
            'after': 'PENDING' if spec['type'] == 'Manual' else 'SKIP',
            'details': '| Remediation disabled or Manual control',
        }

    pre = run_audit(control_dir)
    before = pre['status']
    if before == 'PASS':
        return {
            **base,
            'status': 'SKIP',
            'before': 'PASS',
            'after': 'PASS',
            'details': '| Already PASS',
        }
    if before in ('ERROR', 'PENDING'):
        return {
            **base,
            'status': 'ERROR' if before == 'ERROR' else 'SKIP',
            'before': before,
            'after': before,
            'details': f'| Blocked remediation because pre-audit is {before}',
        }

    if spec['remediation'].get('requires_approval', False) and not approve_high_risk:
        return {
            **base,
            'status': 'SKIP',
            'before': before,
            'after': before,
            'details': '| High-risk remediation requires approval (CIS_APPROVE_CUSTOM_HIGH_RISK=true)',
        }

    apply_steps = []
    apply_error = None
    for index, step in enumerate(spec['remediation']['steps'], start=1):
        script_path = control_dir / step['file']
        try:
            verify_sha256(script_path, step['sha256'])
            rc, stdout, stderr = run_bash_script(
                script_path,
                int(step.get('timeout', 120)),
                extra_env={'DEBIAN_FRONTEND': 'noninteractive'},
            )
            allowed_rc = step.get('allowed_rc', [0])
            apply_steps.append({
                'step': index,
                'file': step['file'],
                'rc': rc,
                'allowed_rc': allowed_rc,
                'stderr': stderr.strip()[:240],
            })
            if rc not in allowed_rc:
                err_msg = stderr.strip().replace('\n', ' | ')[:200]
                apply_error = (
                    f"Step {index} ({step['file']}) exited rc={rc} (allowed_rc={allowed_rc})"
                    + (f": {err_msg}" if err_msg else "")
                )
                break
        except (MeasurementError, subprocess.TimeoutExpired, OSError) as exc:
            apply_error = f"Step {index} ({step['file']}): {exc}"
            apply_steps.append({'step': index, 'file': step['file'], 'error': str(exc)})
            break

    post = run_audit(control_dir)
    after = post['status']
    if apply_error or after == 'ERROR':
        status = 'ERROR'
    elif after == 'PASS':
        status = 'FIXED'
    else:
        status = 'FAILED'

    details = f'| Initial={before} | Final={after}'
    if apply_error:
        details += f' | Error={apply_error}'
    return {
        **base,
        'status': status,
        'before': before,
        'after': after,
        'details': details,
        'apply_steps': apply_steps,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('audit', 'remediate'))
    parser.add_argument('--control-dir', required=True, type=Path)
    parser.add_argument('--approve-high-risk', action='store_true')
    args = parser.parse_args()

    control_dir = args.control_dir.expanduser().resolve()
    if args.action == 'audit':
        result = run_audit(control_dir)
    else:
        result = run_remediate(control_dir, approve_high_risk=args.approve_high_risk)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
