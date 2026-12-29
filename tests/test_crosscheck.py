#!/usr/bin/env python3
"""Exercise the cross-check probe on a sample filesystem; no Victim needed."""
import contextlib
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe, report = load('crosscheck_probe'), load('crosscheck_report')

UNIT = 'sys/fs/cgroup/system.slice/{}/cgroup.procs'
TCP = '  sl  local_address rem_address   st\n'
GOOD = {
    'lib/modules/6.8.0/kernel/fs/cramfs/cramfs.ko.zst': 'x',
    'etc/modprobe.d/60-cramfs.conf': 'install cramfs /bin/false\nblacklist cramfs\n',
    'proc/modules': 'ext4 1 1 - Live 0x0\n',
    'proc/self/mountinfo': '30 25 0:26 / /dev/shm rw,nosuid,nodev,noexec shared:4 - tmpfs tmpfs rw\n',
    'etc/apt/apt.conf.d/60-weak': 'APT::Install-Recommends "0";\nAPT { Install-Suggests "0"; };\n',
    'etc/default/apport': 'enabled=0\n',
    'proc/sys/kernel/core_pattern': 'core\n',
    'var/lib/dpkg/status': '\n\n'.join(
        f'Package: {name}\nStatus: install ok installed' for name in
        ('apport', 'systemd-coredump', 'rsyslog', 'rsyslog-gnutls')),
    'etc/systemd/coredump.conf': '[Coredump]\n#Storage=external\n',
    'etc/systemd/coredump.conf.d/60-coredump.conf': '[Coredump]\nStorage=none\n',
    'etc/default/ufw': 'IPV6=yes\nDEFAULT_OUTPUT_POLICY="DROP"\nIPT_SYSCTL=/etc/ufw/sysctl.conf\n',
    'etc/ufw/ufw.conf': 'ENABLED=yes\n',
    'etc/ufw/sysctl.conf': 'net/ipv4/conf/all/accept_redirects=0\n',
    'etc/sysctl.conf': '#net.ipv4.ip_forward=1\n',
    'etc/sysctl.d/60-ipv4_sysctl.conf': 'net.ipv4.ip_forward = 0\nnet.ipv4.conf.all.forwarding = 0\n'
                                        'net.ipv4.conf.default.forwarding = 0\n',
    'proc/sys/net/ipv4/ip_forward': '0\n',
    'proc/sys/net/ipv4/conf/all/forwarding': '0\n',
    'proc/sys/net/ipv4/conf/default/forwarding': '0\n',
    'proc/sys/net/ipv4/conf/all/accept_redirects': '0\n',
    'etc/ssh/sshd_config': 'Include /etc/ssh/sshd_config.d/*.conf\nMatch User x\n  X11Forwarding no\n',
    'etc/ssh/sshd_config.d/60-listen.conf': 'ListenAddress 172.31.97.46\n',
    # 172.31.97.46:22 LISTEN, then an established connection to port 6514.
    'proc/net/tcp': TCP + '0: 2E611FAC:0016 00000000:0000 0A\n1: 2E611FAC:9C40 4A621FAC:1972 01\n',
    'etc/login.defs': 'PASS_WARN_AGE\t7\n',
    'etc/shadow': 'root:*:1:0:99999:7:::\nubuntu:$y$j9T$secret:1:0:99999:7:::\n',
    'etc/shells': '# shells\n/bin/bash\n',
    'etc/profile': '',
    'etc/profile.d/60-tmout.sh': 'typeset -xr TMOUT=900\n',
    UNIT.format('systemd-journald.service'): '200\n',
    UNIT.format('rsyslog.service'): '300\n',
    'etc/systemd/system/multi-user.target.wants/rsyslog.service': '',
    'etc/rsyslog.conf': '',
    'etc/rsyslog.d/60-cis.conf': '# action(type="omfwd")\naction(\n  type="omfwd"\n  target="172.31.98.74"\n'
                                 '  port="6514"\n  StreamDriver="gtls"\n  StreamDriverMode="1"\n)\n',
    'etc/audit/auditd.conf': 'disk_full_action = halt\ndisk_error_action = HALT\n',
}
MODES = {'/etc/apt/trusted.gpg.d': (0o755, 0, 0)}
SHELL = 'declare -rx TMOUT="900"\n'

# rule id -> changes that must turn PASS into FAIL
BROKEN = {
    '1.1.1.1': [{'etc/modprobe.d/60-cramfs.conf': 'blacklist cramfs\n'}, {'proc/modules': 'cramfs 1 0 - Live 0x0\n'}],
    '1.1.2.2.4': [{'proc/self/mountinfo': '30 25 0:26 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n'}],
    '1.2.1.2': [{'etc/apt/apt.conf.d/60-weak': '// APT::Install-Recommends "0";\n'},
                {'etc/apt/apt.conf.d/99-late': 'apt::install-suggests "1";\n'}],
    '1.5.7': [{'etc/default/apport': 'enabled=1\n'},
              {'proc/sys/kernel/core_pattern': '|/usr/share/apport/apport -p%p\n'}],
    '1.5.12': [{'etc/systemd/coredump.conf.d/60-coredump.conf': '[Other]\nStorage=none\n'},
               {'usr/lib/systemd/coredump.conf.d/90-late.conf': '[Coredump]\nStorage=external\n'}],
    '2.1.18': [{'var/lib/dpkg/status': 'Package: snmpd\nStatus: install ok installed\n',
                UNIT.format('snmpd.service'): '9\n'}],
    '3.3.1.1': [{'proc/sys/net/ipv4/ip_forward': '1\n'}, {'etc/sysctl.conf': 'net.ipv4.ip_forward=1\n'},
                {'etc/sysctl.d/60-ipv4_sysctl.conf': ''}],
    '3.3.1.2': [{'etc/sysctl.d/90-late.conf': 'net.ipv4.conf.all.forwarding=1\n'}],
    '3.3.1.3': [{'proc/sys/net/ipv4/conf/default/forwarding': '1\n'}],
    '3.3.1.8': [{'etc/ufw/sysctl.conf': 'net/ipv4/conf/all/accept_redirects=1\n'}],
    '4.1.4': [{'etc/ufw/ufw.conf': 'ENABLED=no\n'},
              {'etc/default/ufw': 'IPV6=yes\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'}],
    '5.1.24': [{'etc/ssh/sshd_config.d/60-listen.conf': ''},
               {'proc/net/tcp': TCP + '0: 00000000:0016 00000000:0000 0A\n'},
               {'proc/net/tcp6': TCP + '0: ' + '0' * 32 + ':0016 ' + '0' * 32 + ':0000 0A\n'}],
    '5.4.1.3': [{'etc/login.defs': 'PASS_WARN_AGE 3\n'}, {'etc/shadow': 'u:$y$x$y:1:0:99999:3:::\n'}],
    '5.4.3.1': [{'etc/shells': '/usr/sbin/nologin\n'}],
    '5.4.3.2': [{'etc/profile.d/60-tmout.sh': 'typeset -xr TMOUT=1800\n'}],
    '6.1.1.1.1': [{UNIT.format('systemd-journald.service'): ''}],
    '6.1.2.1': [{'var/lib/dpkg/status': 'Package: rsyslog\nStatus: deinstall ok config-files\n'}],
    '6.1.2.2': [{UNIT.format('rsyslog.service'): ''},
                {'etc/systemd/system/multi-user.target.wants/rsyslog.service': None}],
    '6.1.2.8': [{'var/lib/dpkg/status': 'Package: rsyslog\nStatus: install ok installed\n'}],
    '6.1.2.9': [{'etc/rsyslog.d/60-cis.conf': '# action(type="omfwd" StreamDriver="gtls")\n'
                                              'action(type="omfwd" target="x" port="514")\n'}],
    '6.2.2.3': [{'etc/audit/auditd.conf': 'disk_full_action = SUSPEND\ndisk_error_action = halt\n'},
                {'etc/audit/auditd.conf': '#disk_full_action = halt\ndisk_error_action = halt\n'}],
}
FILE_MODES = {'1.2.1.4': '/etc/apt/trusted.gpg.d', '1.6.8': '/etc/issue.net', '7.1.1': '/etc/passwd',
              '7.1.2': '/etc/passwd-', '7.1.3': '/etc/group'}


def fake_run(shell=SHELL, policy='DROP'):
    def run(command, env=None):
        return (0, shell) if command[0] == 'bash' else (0, f'-P OUTPUT {policy}\n')
    return run


def measure(changes=None, modes=None, run=None):
    with tempfile.TemporaryDirectory() as root:
        for name, text in {**GOOD, **(changes or {})}.items():
            if text is not None:
                path = Path(root, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
        table = {**MODES, **(modes or {})}
        with mock.patch.object(probe, 'ROOT', root), mock.patch.object(probe, 'run', run or fake_run()), \
                mock.patch.object(probe, 'stat_of', lambda path: table.get(path, (0o644, 0, 0))):
            return {row['id']: row for row in probe.probe()['results']}


class ProbeTest(unittest.TestCase):
    def test_compliant_host_passes_every_control(self):
        self.assertEqual({i: r['actual'] for i, r in measure().items() if r['status'] != 'PASS'}, {})

    def test_each_deviation_fails_its_own_control(self):
        self.assertEqual(set(BROKEN) | set(FILE_MODES), set(probe.CHECKS))
        for rule_id, variants in BROKEN.items():
            for changes in variants:
                with self.subTest(rule=rule_id, changes=changes):
                    row = measure(changes)[rule_id]
                    self.assertEqual(row['status'], 'FAIL', row)

    def test_permissions_and_ownership(self):
        for rule_id, path in FILE_MODES.items():
            limit = 0o755 if rule_id == '1.2.1.4' else 0o644
            for mode in ((limit | 0o020, 0, 0), (limit, 1000, 0), (limit, 0, 5), (limit | 0o4000, 0, 0)):
                with self.subTest(rule=rule_id, mode=mode):
                    self.assertEqual(measure(modes={path: mode})[rule_id]['status'], 'FAIL')
            self.assertEqual(measure(modes={path: (0o600, 0, 0)})[rule_id]['status'], 'PASS')

    def test_effective_shell_and_kernel_policy_are_measured(self):
        for shell in ('', 'declare -x TMOUT="900"\n', 'declare -r TMOUT="900"\n', 'declare -rx TMOUT="0"\n'):
            self.assertEqual(measure(run=fake_run(shell=shell))['5.4.3.2']['status'], 'FAIL')
        self.assertEqual(measure(run=fake_run(policy='ACCEPT'))['4.1.4']['status'], 'FAIL')

    def test_unreadable_source_is_error_and_isolated(self):
        results = measure({'etc/audit/auditd.conf': None, 'etc/shadow': None})
        self.assertEqual({i for i, r in results.items() if r['status'] == 'ERROR'}, {'6.2.2.3', '5.4.1.3'})

    def test_password_hashes_never_leave_the_host(self):
        self.assertNotIn('secret', json.dumps(measure()))

    def test_probe_is_independent_and_read_only(self):
        source = (REPO / 'scripts/crosscheck_probe.py').read_text(encoding='utf-8')
        commands = set(re.findall(r'run\(\[(?:")?(\w+)', source))
        self.assertEqual(commands, {'tool', 'bash'})
        self.assertNotRegex(source, r'open\([^)]*["\'][wa]b?["\']|os\.(remove|unlink|chmod|rename)|write_text')


class ReportTest(unittest.TestCase):
    STAMP = '20261227T164033758229Z'

    def run_report(self, group, second, probe_stamp=STAMP, prefix=''):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            run = base / 'wf' / f'{self.STAMP}-audit'
            run.mkdir(parents=True)
            rows = [{'id': i, 'type': 'Manual' if s == 'PENDING' else 'Automated', 'status': s, 'actual': 'a|b'}
                    for i, s in group.items()]
            (run / 'results.json').write_text(json.dumps(
                {'action': 'audit', 'host': 'v', 'timestamp_utc': self.STAMP, 'results': rows}))
            (base / 'p.json').write_text(prefix + json.dumps(
                {'kind': 'cis-crosscheck-probe', 'hostname': 'h', 'timestamp_utc': probe_stamp,
                 'results': [{'id': i, 'status': s, 'actual': 'x|y', 'source': 'f'} for i, s in second.items()]}))
            argv = ['r', '--workflow-dir', str(base / 'wf'), '--probe', str(base / 'p.json'), '--out', str(base / 'o')]
            output = io.StringIO()
            with mock.patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output), \
                    contextlib.redirect_stderr(output):
                code = report.main()
            markdown = base / 'o/crosscheck.md'
            return code, output.getvalue(), markdown.read_text(encoding='utf-8') if markdown.exists() else ''

    def test_agreement_ignores_manual_and_banner(self):
        code, text, markdown = self.run_report({'1.1': 'PASS', '1.2': 'FAIL', '9.9': 'PENDING'},
                                               {'1.1': 'PASS', '1.2': 'FAIL'}, prefix='[CIS] SSH...\n')
        self.assertEqual(code, 0, text)
        self.assertIn('2 khớp, 0 lệch, 0 không so được. 1 mục Manual', text)
        self.assertIn('x\\|y', markdown)

    def test_difference_error_and_missing_are_reported(self):
        code, text, _ = self.run_report({'1.1': 'PASS', '1.2': 'PASS', '1.3': 'PASS'}, {'1.1': 'FAIL', '1.2': 'ERROR'})
        self.assertEqual(code, 1)
        self.assertIn('0 khớp, 1 lệch, 2 không so được', text)

    def test_old_audit_warns_and_bad_probe_is_rejected(self):
        self.assertIn('CẢNH BÁO', self.run_report({'1.1': 'PASS'}, {'1.1': 'PASS'}, '20261228T164033758229Z')[1])
        self.assertEqual(self.run_report({'1.1': 'PASS'}, {'1.1': 'PASS'}, prefix='x')[0], 2)


if __name__ == '__main__':
    unittest.main()
