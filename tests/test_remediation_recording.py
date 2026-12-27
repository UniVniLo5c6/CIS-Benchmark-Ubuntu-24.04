#!/usr/bin/env python3
"""Check the statuses emitted by each Ansible remediation reporting task."""
import re
import unittest
from pathlib import Path

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar

ROOT = Path(__file__).resolve().parents[1]


class RemediationReportingTest(unittest.TestCase):
    def test_rule_reporting_statuses(self):
        files = sorted(ROOT.glob('roles/member*/tasks/rules/*_remediation.yml'))
        self.assertEqual(len(files), 20)
        for path in files:
            with self.subTest(rule=path.name):
                tasks = yaml.safe_load(path.read_text())
                task = next(t for t in tasks if t.get('name', '').startswith(
                    ('Record CIS remediation result', 'Record remediation result for CIS')))
                variables = task.get('vars', {})
                expression = variables.get('cis_remediation_status')
                if expression is None:
                    expression = task['ansible.builtin.set_fact']['cis_remediation_results']
                names = set(re.findall(r'\b[a-z][a-z0-9_]*(?:initial_status|_status|_fix|_result|_confirm)\b', expression))
                base = {n: ({'rc': 0} if n.endswith(('_fix', '_result', '_confirm'))
                            else 'FAIL' if n.endswith('initial_status') else 'PASS') for n in names}
                base.update(cis_remediation_results=[], cis_member='member1', cis_rule_status='PASS')
                def status(values):
                    output = Templar(loader=DataLoader(), variables=values).template(expression)
                    return output[-1]['status'] if isinstance(output, list) else output
                self.assertEqual(status(base), 'FIXED')
                passed = dict(base)
                for n in names:
                    if n.endswith('initial_status'):
                        passed[n] = 'PASS'
                self.assertEqual(status(passed), 'SKIP')
                failed = dict(base)
                for n in names:
                    if n.endswith('_status') and not n.endswith('initial_status'):
                        failed[n] = 'FAIL'
                self.assertEqual(status(failed), 'FAILED')
                error = dict(base)
                for n in names:
                    if n.endswith(('_fix', '_result')):
                        error[n] = {'rc': 1}
                self.assertEqual(status(error), 'ERROR')


if __name__ == '__main__':
    unittest.main()
