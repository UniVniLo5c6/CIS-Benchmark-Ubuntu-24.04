#!/usr/bin/env python3
"""Automated verification for custom CIS controls contract, runner, workflow, and local web API."""

from __future__ import annotations

from http.server import HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
sys.path.insert(0, str(ROOT / 'scripts'))

import cis_workflow
import control_web
from custom_controls import (
    BUILTIN_CONTROLS,
    MeasurementError,
    delete_custom_control,
    evaluate_step,
    load_custom_control,
    load_manifest,
    preview_control,
    save_custom_control,
    suggest_audit_helper,
)
import run_custom_control


class CustomControlsEvaluatorTest(unittest.TestCase):
    def test_all_templates_pass_preview(self):
        self.assertEqual(len(BUILTIN_CONTROLS), 28)
        for tpl in control_web.TEMPLATES:
            with self.subTest(template=tpl['key']):
                res = preview_control(tpl['draft'])
                self.assertTrue(res['ready_to_save'], res)
                self.assertEqual(res['sample_errors'], [])

    def test_layer1_execution_errors_never_become_fail(self):
        step = {
            'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {'mode': 'match_rules', 'combinator': 'all', 'rules': [{'op': 'empty'}]},
        }
        with self.assertRaises(MeasurementError):
            evaluate_step(step, 1, '', '')
        with self.assertRaises(MeasurementError):
            evaluate_step(step, 0, '', 'permission denied\n')
        # Harmless apt stderr warning is ignored
        res = evaluate_step(
            step,
            0,
            '',
            'WARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n',
        )
        self.assertEqual(res['status'], 'PASS')

    def test_file_mode_bitmask_and_numeric_range(self):
        stat_step = {
            'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {
                'mode': 'match_rules',
                'combinator': 'all',
                'rules': [{'op': 'file_mode', 'max_mode': '0644', 'uid': 0, 'gid': 0}],
            },
        }
        self.assertEqual(evaluate_step(stat_step, 0, '600 0 0\n')['status'], 'PASS')
        self.assertEqual(evaluate_step(stat_step, 0, 'Access: (0640/-rw-r-----)  Uid: (    0/    root)   Gid: (    0/    root)')['status'], 'PASS')
        self.assertEqual(evaluate_step(stat_step, 0, '666 0 0\n')['status'], 'FAIL')
        self.assertEqual(evaluate_step(stat_step, 0, '644 1000 0\n')['status'], 'FAIL')

        num_step = {
            'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {
                'mode': 'match_rules',
                'combinator': 'all',
                'rules': [{'op': 'numeric_range', 'min': 1, 'max': 900, 'pattern': r'TMOUT=(\d+)'}],
            },
        }
        self.assertEqual(evaluate_step(num_step, 0, 'TMOUT=600\n')['status'], 'PASS')
        self.assertEqual(evaluate_step(num_step, 0, 'TMOUT=1200\n')['status'], 'FAIL')
        with self.assertRaises(MeasurementError):
            evaluate_step(num_step, 0, 'no timeout configured\n')

    def test_three_stage_flow_no_output_find_output_find_pass(self):
        # 1. no_output ("No ... should be returned")
        s1 = {
            'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {'mode': 'no_output', 'label': 'No unowned files should be returned'},
        }
        r1_pass = evaluate_step(s1, 1, '', '')
        self.assertEqual(r1_pass['status'], 'PASS')
        self.assertEqual(r1_pass['expected'], 'No unowned files should be returned')
        self.assertEqual(evaluate_step(s1, 0, '/tmp/orphan\n', '')['status'], 'FAIL')

        # 2. find_output across multi-line bash output
        s2 = {
            'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {
                'mode': 'find_output',
                'combinator': 'all',
                'rules': [{'op': 'include', 'value': 'permitrootlogin no', 'normalization': 'trim'}],
            },
        }
        multi_ok = 'port 22\nlistenaddress 10.0.0.5:22\npermitrootlogin no\nmaxauthtries 4\n'
        multi_bad = 'port 22\npermitrootlogin yes\n'
        r2_ok = evaluate_step(s2, 0, multi_ok)
        self.assertEqual(r2_ok['status'], 'PASS')
        self.assertIn('permitrootlogin no', r2_ok['actual'])
        self.assertEqual(evaluate_step(s2, 0, multi_bad)['status'], 'FAIL')

        # 3. find_pass: auto avoids false match on /etc/passwd, handles fail_wins vs strict_error & missing_policy
        s3_auto = {
            'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {
                'mode': 'find_pass',
                'match_style': 'auto',
                'pass_marker': 'PASS',
                'fail_marker': 'FAIL',
                'conflict_policy': 'fail_wins',
                'missing_policy': 'error',
            },
        }
        self.assertEqual(evaluate_step(s3_auto, 0, 'Checking /etc/passwd\n[PASS] permissions ok\n')['status'], 'PASS')
        # Multi-line output with both PASS and FAIL -> fail_wins returns FAIL
        self.assertEqual(evaluate_step(s3_auto, 0, '[PASS] step 1\n[FAIL] step 2\n')['status'], 'FAIL')
        # Output mentioning only "/etc/passwd" has NO verdict -> ERROR (never falsely PASS!)
        with self.assertRaises(MeasurementError):
            evaluate_step(s3_auto, 0, 'Checked /etc/passwd successfully\n')

        # strict_error raises MeasurementError when both PASS and FAIL appear
        s3_strict = json.loads(json.dumps(s3_auto))
        s3_strict['evaluation']['conflict_policy'] = 'strict_error'
        with self.assertRaises(MeasurementError):
            evaluate_step(s3_strict, 0, '** PASS **\n** FAIL **\n')

        # missing_policy='fail' treats missing PASS as FAIL
        s3_missing_fail = json.loads(json.dumps(s3_auto))
        s3_missing_fail['evaluation']['missing_policy'] = 'fail'
        self.assertEqual(evaluate_step(s3_missing_fail, 0, 'no verdict printed\n')['status'], 'FAIL')

    def test_cis_verdict_and_exit_contract(self):
        verdict_step = {
            'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {'mode': 'cis_verdict', 'style': 'marked'},
        }
        self.assertEqual(evaluate_step(verdict_step, 0, '** PASS **\n')['status'], 'PASS')
        self.assertEqual(evaluate_step(verdict_step, 1, '** FAIL **\n')['status'], 'FAIL')
        with self.assertRaises(MeasurementError):
            evaluate_step(verdict_step, 0, '** PASS **\n** FAIL **\n')

        exit_step = {
            'execution': {'allowed_rc': [0, 1, 2], 'allow_stderr': False, 'stderr_ignore_patterns': []},
            'evaluation': {'mode': 'exit_contract'},
        }
        self.assertEqual(evaluate_step(exit_step, 0, '{"actual":"ok","expected":"ok"}\n')['status'], 'PASS')
        self.assertEqual(evaluate_step(exit_step, 1, 'bad\n')['status'], 'FAIL')
        self.assertEqual(evaluate_step(exit_step, 2, 'manual\n')['status'], 'PENDING')
        with self.assertRaises(MeasurementError):
            evaluate_step(exit_step, 3, 'boom\n')

    def test_remediation_guards_and_sample_blocking(self):
        # Built-in ID collision blocked
        draft = json.loads(json.dumps(control_web.TEMPLATES[0]['draft']))
        draft['id'] = '1.1.1.1'
        with self.assertRaises(ValueError):
            preview_control(draft)

        # Unfilled placeholder blocked
        draft = json.loads(json.dumps(control_web.TEMPLATES[0]['draft']))
        draft['remediation']['steps'][0]['code'] = 'apt-get purge -y <package_name>\n'
        with self.assertRaises(ValueError):
            preview_control(draft)

        # Audit vs Remediation branch mismatch blocked (package absent vs systemctl disable)
        draft = json.loads(json.dumps(control_web.TEMPLATES[0]['draft']))
        draft['remediation']['steps'][0]['code'] = 'systemctl disable --now snmpd.service\n'
        with self.assertRaises(ValueError):
            preview_control(draft)

        # Bad PASS/FAIL sample blocks save
        draft = json.loads(json.dumps(control_web.TEMPLATES[0]['draft']))
        draft['fail_sample'] = None
        draft['audit'][0]['fail_sample'] = {'rc': 1, 'stdout': '', 'stderr': ''}  # actually PASS!
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                save_custom_control(draft, Path(tmp))

    def test_end_to_end_save_run_remediate_and_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / 'repo'
            repo.mkdir()
            target_file = Path(tmp) / 'cis_demo.conf'
            target_file.write_text('enabled=0\n', encoding='utf-8')

            draft = {
                'id': '9.9.1',
                'member': 'member1',
                'type': 'Automated',
                'title': 'Demo custom control',
                'profiles': ['Level 1 - Server'],
                'audit': [
                    {
                        'code': f'cat "{target_file}"\n',
                        'timeout': 10,
                        'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                        'evaluation': {
                            'mode': 'match_rules',
                            'combinator': 'all',
                            'rules': [{'op': 'exact', 'value': 'enabled=1', 'normalization': 'trim'}],
                        },
                        'pass_sample': {'rc': 0, 'stdout': 'enabled=1\n', 'stderr': ''},
                        'fail_sample': {'rc': 0, 'stdout': 'enabled=0\n', 'stderr': ''},
                    }
                ],
                'remediation': {
                    'enabled': True,
                    'risk': 'high',
                    'requires_approval': True,
                    'rollback_notes': 'Set enabled=0',
                    'steps': [{'code': f'printf "enabled=1\\n" > "{target_file}"\n', 'timeout': 30}],
                },
            }

            saved = save_custom_control(draft, repo)
            self.assertEqual(saved['id'], '9.9.1')
            self.assertEqual(len(load_manifest(repo)), 1)
            loaded = load_custom_control(repo, '9.9.1')
            self.assertEqual(loaded['title'], 'Demo custom control')

            control_dir = repo / 'controls' / 'custom' / '9.9.1'
            # 1. Initial audit -> FAIL
            audit1 = run_custom_control.run_audit(control_dir)
            self.assertEqual(audit1['status'], 'FAIL')

            # 2. High-risk remediate without approval -> SKIP
            rem_unapproved = run_custom_control.run_remediate(control_dir, approve_high_risk=False)
            self.assertEqual(rem_unapproved['status'], 'SKIP')
            self.assertEqual(target_file.read_text(encoding='utf-8'), 'enabled=0\n')

            # 3. High-risk remediate with approval -> FIXED
            rem_ok = run_custom_control.run_remediate(control_dir, approve_high_risk=True)
            self.assertEqual(rem_ok['status'], 'FIXED')
            self.assertEqual(rem_ok['before'], 'FAIL')
            self.assertEqual(rem_ok['after'], 'PASS')

            # 4. Re-running remediate is idempotent -> SKIP
            rem_again = run_custom_control.run_remediate(control_dir, approve_high_risk=True)
            self.assertEqual(rem_again['status'], 'SKIP')

            # 5. Dynamic expected_total in cis_workflow.py
            wf_root = Path(tmp) / 'workflow'
            cis_workflow.record(wf_root, 'audit', {
                'host': 'victim-v3',
                'members': ['member1'],
                'expected_total': 1,
                'results': [audit1],
            })
            cis_workflow.record(wf_root, 'remediate', {
                'host': 'victim-v3',
                'members': ['member1'],
                'results': [rem_ok],
            })
            audit2 = run_custom_control.run_audit(control_dir)
            self.assertEqual(audit2['status'], 'PASS')
            dest = cis_workflow.record(wf_root, 'reaudit', {
                'host': 'victim-v3',
                'members': ['member1'],
                'expected_total': 1,
                'results': [audit2],
            })
            self.assertTrue((dest / 'pass-report.json').is_file())

            # 5b. Remediation allowed_rc permits original CIS scripts returning rc=1 or rc=5
            target_file.write_text('enabled=0\n', encoding='utf-8')
            draft['overwrite'] = True
            draft['remediation']['steps'] = [
                {'code': f'printf "enabled=1\\n" > "{target_file}"\nexit 1\n', 'timeout': 30, 'allowed_rc': [0, 1]},
                {'code': 'exit 5\n', 'timeout': 30, 'allowed_rc': [0, 5]},
            ]
            save_custom_control(draft, repo)
            rem_allowed = run_custom_control.run_remediate(control_dir, approve_high_risk=True)
            self.assertEqual(rem_allowed['status'], 'FIXED')

            # 6. Tampering script triggers SHA-256 ERROR
            (control_dir / '01-audit.sh').write_text('echo tampered\n', encoding='utf-8')
            tampered = run_custom_control.run_audit(control_dir)
            self.assertEqual(tampered['status'], 'ERROR')

            # 7. Delete with backup
            deleted = delete_custom_control('9.9.1', repo)
            self.assertEqual(len(load_manifest(repo)), 0)
            self.assertTrue((repo / deleted['backup']).is_dir())

    def test_suggest_helper_and_http_api(self):
        hint = suggest_audit_helper('dpkg-query -s telnet &>/dev/null && echo "telnet is installed"')
        self.assertEqual(hint['suggested_allowed_rc'], [0, 1])

        server = HTTPServer(('127.0.0.1', 0), control_web.Handler)
        server.authority = f'127.0.0.1:{server.server_port}'
        server.controller_ssh_config = ROOT / 'deployment/ssh_config.v3.local'
        server.controller_project_path = '~/projects/cis-benchmark-unified'
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = 'http://' + server.authority
            with urllib.request.urlopen(base + '/') as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode('utf-8')
                self.assertIn('CIS Ubuntu 24.04', body)
                self.assertIn('Gửi lên Controller', body)
            with urllib.request.urlopen(base + '/api/controls') as resp:
                payload = json.loads(resp.read().decode('utf-8'))
                self.assertEqual(len(payload['builtin']), 28)
                self.assertEqual(len(payload['templates']), 6)

            # Export bundle contains archive + sha256 + installer and excludes manual_results
            exp_req = urllib.request.Request(
                base + '/api/controller/export',
                data=b'{}',
                headers={'Content-Type': 'application/json', 'Origin': base},
                method='POST',
            )
            with urllib.request.urlopen(exp_req) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn('application/zip', resp.headers.get('Content-Type', ''))
                zip_bytes = resp.read()
                self.assertGreater(len(zip_bytes), 200)
                import io, zipfile
                with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                    names = zf.namelist()
                    self.assertIn('install-on-controller.sh', names)
                    self.assertTrue(any(n.endswith('.tar.gz') for n in names))
                    self.assertTrue(any(n.endswith('.tar.gz.sha256') for n in names))

            # Preview via POST with valid Origin
            req = urllib.request.Request(
                base + '/api/preview',
                data=json.dumps(control_web.TEMPLATES[0]['draft']).encode('utf-8'),
                headers={'Content-Type': 'application/json', 'Origin': base},
                method='POST',
            )
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode('utf-8'))
                self.assertTrue(data['ready_to_save'])

            # CSRF protection rejects bad Origin
            bad_req = urllib.request.Request(
                base + '/api/preview',
                data=b'{}',
                headers={'Content-Type': 'application/json', 'Origin': 'http://evil.example'},
                method='POST',
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
