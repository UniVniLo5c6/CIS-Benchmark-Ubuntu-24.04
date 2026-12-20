#!/usr/bin/env python3
"""Offline fixtures only. Never changes host /etc, packages, services or firewall."""
import ast
import csv
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('report',ROOT/'lib/report.py')
report=importlib.util.module_from_spec(spec);spec.loader.exec_module(report)
remote_spec=importlib.util.spec_from_file_location('remote',ROOT/'commands/remote.py')
remote=importlib.util.module_from_spec(remote_spec);remote_spec.loader.exec_module(remote)


class AssessmentTests(unittest.TestCase):
    def test_brief_console_shows_actual_and_expected(self):
        rows=[{'id':'1.5.2','status':'PASS','actual':'fs.protected_symlinks = 1',
               'expected':'fs.protected_symlinks = 1 (runtime + persistent)'},
              {'id':'1.1.1.2','status':'FAIL','actual':'freevxfs loaded',
               'expected':'Absent or unloaded + blacklist + install /bin/true or /bin/false'}]
        buf=io.StringIO()
        with redirect_stdout(buf):remote.brief_report(rows,'audit','cis-victim-v3','run123',color=True)
        shown=buf.getvalue()
        self.assertIn('AUDIT cis-victim-v3 | Run: run123',shown)
        self.assertIn('\x1b[32m[PASS]',shown)
        self.assertIn('\x1b[31m[FAIL]',shown)
        self.assertIn('Ensure freevxfs kernel module is not available',shown)
        self.assertIn('\x1b[34mOutput:\x1b[0m freevxfs loaded',shown)
        self.assertIn('\x1b[34mExpected:\x1b[0m Absent or unloaded + blacklist + install /bin/true or /bin/false',shown)

    def test_brief_console_splits_long_values(self):
        rows=[{'id':'1.1.1.2','status':'FAIL','actual':'A' * 100,
               'expected':'B' * 100}]
        buf=io.StringIO()
        with redirect_stdout(buf):remote.brief_report(rows,'audit','cis-victim-v3','run123',width=60)
        shown=buf.getvalue()
        self.assertIn('\n  Output: ',shown)
        self.assertIn('\n  Expected: ',shown)
        self.assertIn('…',shown)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='cis-fixture-')
        self.base=Path(self.tmp.name);self.fixture=self.base/'host';self.fixture.mkdir()
        self.bin=self.base/'bin';self.bin.mkdir();self.reports=self.base/'reports'
        self.env=dict(os.environ,CIS_TEST_ROOT=str(self.fixture),CIS_REPORTS_DIR=str(self.reports),PYTHONDONTWRITEBYTECODE='1',CIS_CONFIG=str(self.base/'missing.env'))
        self.env['PATH']=str(self.bin)+':'+os.environ['PATH']
        # Redirect absolute paths only in an isolated test copy. The production
        # runner never edits CIS scripts. Pin each test copy independently.
        self.root=self.base/'project'
        for name in ('commands','lib','audit','expected','defaults','cis-original','remediation'):
            shutil.copytree(ROOT/name,self.root/name,ignore=shutil.ignore_patterns('*.local','lab.env','__pycache__'))
        for path in (self.root/'expected').glob('*.json'):
            contract=json.loads(path.read_text())
            for step in contract['steps']:
                script=self.root/'cis-original/audit'/contract['id']/step['file']
                text=script.read_text().replace('/usr/bin/apt-config','apt-config')
                for prefix in ('/etc/', '/sys/module/', '/usr/lib/modules/', '/lib/modules/', '/lib/systemd/'):
                    text=text.replace(prefix,str(self.fixture)+prefix)
                script.write_text(text)
                step['sha256']=hashlib.sha256(script.read_bytes()).hexdigest()
            path.write_text(json.dumps(contract))
        self.file('/etc/rsyslog.d/empty.conf')
        self.mock('stat', '''last=${!#}
if [[ $last == "$CIS_TEST_ROOT"/* ]]; then
    mode=$(/usr/bin/stat -Lc '%a' "$last") || exit 1
    printf 'Access: (0%s/-rw-r--r--)  Uid: ( %s/ root) Gid: ( %s/ root)\\n' "$mode" "${MOCK_UID:-0}" "${MOCK_GID:-0}"
else exec /usr/bin/stat "$@"; fi
''')
    def tearDown(self):self.tmp.cleanup()
    def mock(self,name,body):
        p=self.bin/name;p.write_text('#!/usr/bin/env bash\n'+body);p.chmod(0o755);return p
    def file(self,path,text='',mode=0o644):
        p=self.fixture/path.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text);p.chmod(mode);return p
    def call(self,*args):return subprocess.run(['bash',str(self.root/args[0]),*map(str,args[1:])],env=self.env,capture_output=True,text=True)
    def py(self,*args):return subprocess.run(['python3',str(self.root/'lib/report.py'),*map(str,args)],env=self.env,capture_output=True,text=True)
    def runs(self):return sorted(self.reports.glob('*/metadata.json'),key=lambda p:p.stat().st_mtime_ns)
    def latest(self):return self.runs()[-1].parent
    def rows(self,run=None):
        with ((run or self.latest())/'results.csv').open(newline='') as f:return list(csv.DictReader(f))
    def audit(self,rid):return self.call('commands/audit.sh','--rule',rid)

    def test_all_active_scripts_parse(self):
        for folder in ['audit','remediation','lib','commands']:
            for p in (ROOT/folder).glob('*.sh'):
                with self.subTest(path=p):self.assertEqual(subprocess.run(['bash','-n',str(p)],capture_output=True).returncode,0)
        for p in (ROOT/'lib').glob('*.py'):ast.parse(p.read_text())

    def test_source_scope_and_entrypoints(self):
        cat=report.catalog();self.assertEqual(len(cat),28)
        self.assertEqual(sum(r['type']=='Manual' for r in cat.values()),8)
        for rid in ('1.1.1.2','1.1.1.3','1.5.2'): self.assertIn(rid,cat)
        for rid in ('1.1.2.2.4','1.2.1.2','1.5.7'): self.assertNotIn(rid,cat)
        for rid,row in cat.items():
            self.assertTrue((ROOT/'audit'/f'{rid}.sh').is_file())
            if row['type']=='Automated':self.assertTrue((ROOT/'remediation'/f'{rid}.sh').is_file())

    def test_contracts_and_original_scripts(self):
        cat=report.catalog()
        self.assertEqual({p.stem for p in (ROOT/'expected').glob('*.json')},set(cat))
        count=0
        for rid,row in cat.items():
            contract=json.loads((ROOT/'expected'/f'{rid}.json').read_text())
            self.assertEqual((contract['id'],contract['type'],contract['criterion']),(rid,row['type'],row['expected']))
            for step in contract['steps']:
                script=ROOT/'cis-original/audit'/rid/step['file']
                self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(),step['sha256'])
                subprocess.run(['bash','-n',script],check=True)
                count+=1
        self.assertEqual(count,45)

    def test_protected_symlinks_pass_fail_and_error(self):
        self.env['MOCK_SYSCTL_VALUE']='1';self.mock('sysctl','if [[ $1 == -n ]]; then echo "$MOCK_SYSCTL_VALUE"; else echo "$1 = $MOCK_SYSCTL_VALUE"; fi\n')
        self.file('/etc/sysctl.conf','fs.protected_symlinks = 1\n')
        self.file('/lib/systemd/systemd-sysctl','#!/bin/bash\nexit 0\n',0o755)
        cat=self.mock('sysctl-cat','cat "$CIS_TEST_ROOT/sysctl-data"\n');self.env['CIS_SYSCTL_CAT_BIN']=str(cat)
        p=self.file('/sysctl-data','# /etc/sysctl.d/60-fs_sysctl.conf\nfs.protected_symlinks = 1\n')
        self.mock('ufw','echo "Status: inactive"\n')
        self.assertEqual(self.audit('1.5.2').returncode,0)
        p.write_text('# /etc/sysctl.d/60-fs_sysctl.conf\nfs.protected_symlinks = 0\n')
        self.assertEqual(self.audit('1.5.2').returncode,1)
        cat.write_text('#!/usr/bin/env bash\nexit 2\n');self.assertEqual(self.audit('1.5.2').returncode,2)

    def test_freevxfs_and_hfs_module_checks(self):
        self.mock('uname','echo fixture-kernel\n');self.mock('lsmod','echo "Module Size Used by"\n')
        self.mock('modprobe','printf "blacklist freevxfs\\ninstall freevxfs /bin/false\\nblacklist hfs\\ninstall hfs /bin/false\\n"\n')
        tree=self.fixture/'lib/modules/fixture-kernel';tree.mkdir(parents=True)
        for rid,mod in [('1.1.1.2','freevxfs'),('1.1.1.3','hfs')]:
            with self.subTest(rid=rid,mod=mod):
                self.assertEqual(self.audit(rid).returncode,0)
                self.file(f'/lib/modules/fixture-kernel/kernel/fs/{mod}/{mod}.ko','')
                self.assertEqual(self.audit(rid).returncode,0)

    def test_tampered_source_blocks_fix(self):
        self.file('/etc/group')
        path=self.root/'cis-original/audit/7.1.3/01-cmd.sh'
        path.write_text('echo bad\n')
        self.assertEqual(self.audit('7.1.3').returncode,2)
        self.assertIn('checksum mismatch',(self.latest()/'stderr/7.1.3.log').read_text())

    def test_apt_update_never_launched(self):
        self.mock('apt','[[ $1 == -s ]] || exit 88\necho simulated\n')
        self.assertEqual(self.audit('1.2.2.1').returncode,3)
        self.assertIn('skipped',self.rows()[0]['reason'])
        self.assertEqual(self.rows()[0]['actual'],'simulated\n')

    def test_tmout_missing_is_a_finding_even_with_trailing_false(self):
        self.file('/etc/profile','')
        self.assertEqual(self.audit('5.4.3.2').returncode,1)
        self.assertIn('** FAIL **',self.rows()[0]['actual'])
        self.assertEqual(self.rows()[0]['status'],'FAIL')

    def test_suid_nonzero_requires_complete_manual_report(self):
        self.mock('findmnt','echo "ext4 / rw"\n')
        # -e must succeed. Use temporary regular files only.
        one=self.file('/file1')
        two=self.file('/file2')
        self.mock('find',f"printf '{one}\\0{two}\\0'")
        self.mock('stat','if [[ $2 == "%#a" ]]; then\n'
                         '  if [[ $3 == */file1 ]]; then echo 04755; else echo 02755; fi\n'
                         'else exec /usr/bin/stat "$@"; fi\n')
        c=self.audit('7.1.13')
        self.assertEqual(c.returncode,3,c.stdout+c.stderr)
        self.assertEqual(self.rows()[0]['status'],'PENDING')
        trace=json.loads((self.latest()/'steps/7.1.13/current/result.json').read_text())
        self.assertEqual(trace['steps'][0]['rc'],1)

    def test_step_tamper_blocks_reaudit_and_display(self):
        self.file('/etc/group')
        self.assertEqual(self.audit('7.1.3').returncode,0)
        run=self.latest()
        (run/'steps/7.1.3/current/01-cmd.sh.err').write_text('changed')
        self.assertEqual(self.call('commands/reaudit.sh','--baseline',run).returncode,2)
        show=subprocess.run(['python3',self.root/'commands/show.py',run],capture_output=True)
        self.assertEqual(show.returncode,2)
        self.assertIn(b'step evidence changed',show.stderr)

    def test_permission_states_and_bitmask(self):
        p=self.file('/etc/group','root:x:0:\n')
        for mode,status,rc in [(0o644,'PASS',0),(0o600,'PASS',0),(0o664,'FAIL',1),(0o641,'FAIL',1),(0o4755,'FAIL',1)]:
            with self.subTest(mode=oct(mode)):
                p.chmod(mode);c=self.audit('7.1.3');self.assertEqual(c.returncode,rc,c.stderr+c.stdout);self.assertEqual(self.rows()[0]['status'],status)

    def test_owner_mismatch_fails(self):
        self.file('/etc/group');self.env['MOCK_UID']='1000'
        c=self.audit('7.1.3');self.assertEqual(c.returncode,1);self.assertEqual(self.rows()[0]['status'],'FAIL')

    def test_missing_file_is_error_not_pass(self):
        c=self.audit('7.1.3');self.assertEqual(c.returncode,2,c.stdout+c.stderr);self.assertEqual(self.rows()[0]['status'],'ERROR')

    def test_unknown_selection_creates_no_run(self):
        c=self.audit('9.9.9');self.assertEqual(c.returncode,2);self.assertFalse(self.reports.exists())

    def test_reaudit_remeasures_and_preserves_baseline(self):
        p=self.file('/etc/group',mode=0o664);self.assertEqual(self.audit('7.1.3').returncode,1)
        baseline=self.latest();old=(baseline/'results.csv').read_bytes();p.chmod(0o644)
        c=self.call('commands/reaudit.sh','--baseline',baseline)
        self.assertEqual(c.returncode,0,c.stdout+c.stderr);self.assertEqual((baseline/'results.csv').read_bytes(),old)
        with (self.latest()/'comparison.csv').open() as f:rows=list(csv.DictReader(f))
        self.assertEqual(rows,[{'id':'7.1.3','before':'FAIL','after':'PASS'}])

    def test_reaudit_rejects_other_host(self):
        self.file('/etc/group');self.assertEqual(self.audit('7.1.3').returncode,0);baseline=self.latest()
        other=self.base/'other-host';other.mkdir();self.env['CIS_TEST_ROOT']=str(other)
        c=self.call('commands/reaudit.sh','--baseline',baseline);self.assertEqual(c.returncode,2);self.assertIn('another host',c.stderr)

    def test_reaudit_requires_baseline(self):
        self.assertEqual(self.call('commands/reaudit.sh').returncode,2)

    def test_dry_remediation_preserves_file_and_exit(self):
        p=self.file('/etc/group','unchanged',0o664);self.audit('7.1.3');baseline=self.latest()
        c=self.call('commands/remediate.sh','--baseline',baseline,'--rule','7.1.3')
        self.assertEqual(c.returncode,3,c.stdout+c.stderr);self.assertEqual(self.rows()[0]['status'],'SKIPPED')
        self.assertEqual(p.read_text(),'unchanged');self.assertEqual(p.stat().st_mode&0o777,0o664)

    def test_apply_refuses_fixture_even_if_root(self):
        self.file('/etc/group',mode=0o664);self.audit('7.1.3');baseline=self.latest()
        c=self.call('commands/remediate.sh','--baseline',baseline,'--rule','7.1.3','--apply')
        self.assertEqual(c.returncode,2);self.assertIn('no fixture mode',c.stderr)

    def test_manual_cannot_be_selected_for_automatic_remediation(self):
        c=self.call('commands/remediate.sh','--rule','3.1.1');self.assertEqual(c.returncode,2)

    def prepare_manual(self):
        self.mock('ip','echo "inet6 ::1/128 scope host"\n')
        self.mock('sysctl','printf "net.ipv6.conf.all.disable_ipv6 = 0\\nnet.ipv6.conf.default.disable_ipv6 = 0\\n"\n')
        c=self.audit('3.1.1');self.assertEqual(c.returncode,3,c.stdout+c.stderr)
        run=self.latest();self.assertEqual(self.rows(run)[0]['status'],'PENDING');return run

    def test_manual_pending_then_human_pass_csv_roundtrip(self):
        run=self.prepare_manual();reason='Approved, reason "quoted"\nSecond line'
        c=self.call('commands/review.sh','--run',run,'--rule','3.1.1','--status','PASS','--reviewer','Member 2','--reason',reason)
        self.assertEqual(c.returncode,0,c.stdout+c.stderr)
        with (run/'reviews.csv').open(newline='') as f:review=list(csv.DictReader(f))[0]
        self.assertEqual(review['reason'],reason);self.assertEqual(self.rows(run)[0]['status'],'PASS')
        self.assertEqual(self.call('commands/summary.sh','--run',run).returncode,0)

    def test_manual_human_fail_preserves_exit_one(self):
        run=self.prepare_manual()
        c=self.call('commands/review.sh','--run',run,'--rule','3.1.1','--status','FAIL','--reviewer','Reviewer','--reason','Policy not met')
        self.assertEqual(c.returncode,1);self.assertEqual(self.rows(run)[0]['status'],'FAIL')

    def test_tampered_evidence_cannot_be_reviewed(self):
        run=self.prepare_manual();(run/'evidence/3.1.1.txt').write_text('changed')
        c=self.call('commands/review.sh','--run',run,'--rule','3.1.1','--status','PASS','--reviewer','Reviewer','--reason','Approve')
        self.assertEqual(c.returncode,2);self.assertIn('evidence changed',c.stderr);self.assertFalse((run/'reviews.csv').exists())

    def test_forged_manual_pass_without_decision_rejected(self):
        run=self.prepare_manual();rows=self.rows(run);rows[0]['status']='PASS'
        with (run/'results.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=report.FIELDS);w.writeheader();w.writerows(rows)
        c=self.call('commands/summary.sh','--run',run);self.assertEqual(c.returncode,2);self.assertIn('human decision',c.stderr)

    def test_incomplete_report_cannot_be_baseline(self):
        self.reports.mkdir();run=self.reports/'partial'
        self.assertEqual(self.py('init','--run',run,'--action','audit','--ids','7.1.1,7.1.3').returncode,0)
        c=self.call('commands/reaudit.sh','--baseline',run);self.assertEqual(c.returncode,2);self.assertIn('incomplete',c.stderr)

    def test_duplicate_append_rejected(self):
        self.file('/etc/group');self.audit('7.1.3');run=self.latest()
        self.assertEqual(self.py('append','--run',run,'--rule','7.1.3','--status','PASS').returncode,2)

    def test_precheck_error_never_calls_fix(self):
        script=f'''. {shlex.quote(str(ROOT/'lib/run.sh'))}
APPLY=true
capture_audit() {{ AUDIT_RC=2; }}
execute_fix() {{ echo UNEXPECTED_FIX; }}
append_result() {{ printf '%s %s\\n' "$1" "$2"; }}
remediate_one 7.1.3
'''
        c=subprocess.run(['bash','-c',script],env=self.env,capture_output=True,text=True)
        self.assertNotIn('UNEXPECTED_FIX',c.stdout);self.assertIn('7.1.3 ERROR',c.stdout)

    def test_postcheck_error_stays_error(self):
        script=f'''. {shlex.quote(str(ROOT/'lib/run.sh'))}
APPLY=true; n=0
capture_audit() {{ n=$((n+1)); if ((n==1)); then AUDIT_RC=1; else AUDIT_RC=2; fi; }}
execute_fix() {{ return 0; }}
append_result() {{ printf '%s %s\\n' "$1" "$2"; }}
remediate_one 7.1.3
'''
        c=subprocess.run(['bash','-c',script],env=self.env,capture_output=True,text=True)
        self.assertIn('7.1.3 ERROR',c.stdout);self.assertNotIn('FAILED',c.stdout)

    def test_tmout_literal_and_misleading_text(self):
        self.file('/etc/profile','')
        p=self.file('/etc/profile.d/50-tmout.sh','TMOUT=900\nreadonly TMOUT\nexport TMOUT\n')
        self.assertEqual(self.audit('5.4.3.2').returncode,0)
        p.write_text('echo "TMOUT=900 readonly TMOUT export TMOUT"\n')
        self.assertEqual(self.audit('5.4.3.2').returncode,1)
        p.write_text('if false; then\nTMOUT=900\nreadonly TMOUT\nexport TMOUT\nfi\n')
        self.assertEqual(self.audit('5.4.3.2').returncode,2)

    def test_tls_comment_does_not_pass_and_include_is_used(self):
        self.mock('rsyslogd','exit 0\n')
        p=self.file('/etc/rsyslog.conf','# StreamDriver="gtls"\n')
        self.assertEqual(self.audit('6.1.2.9').returncode,1)
        self.file('/etc/rsyslog.d/forward.conf','action(type="omfwd" target="log.example" protocol="tcp"\nStreamDriver="gtls")\n')
        self.assertEqual(self.audit('6.1.2.9').returncode,1) # unreferenced config must not count
        p.write_text('$IncludeConfig /etc/rsyslog.d/*.conf\n')
        self.assertEqual(self.audit('6.1.2.9').returncode,0)

    def test_tls_queue_type_keeps_omfwd_identity(self):
        self.mock('rsyslogd','exit 0\n')
        self.file('/etc/rsyslog.conf','$IncludeConfig /etc/rsyslog.d/*.conf\n')
        forward=self.file('/etc/rsyslog.d/forward.conf')
        for params in [
            'type="omfwd"\nqueue.type="LinkedList"',
            'queue.type="LinkedList"\ntype="omfwd"',
        ]:
            with self.subTest(params=params):
                forward.write_text('if ($programname == "cis-nginx") then {\n'
                    'action(\n'+params+'\ntarget="172.31.90.33" port="6514"\n'
                    'protocol="tcp"\nStreamDriver="gtls" StreamDriverMode="1"\n'
                    'StreamDriverAuthMode="x509/name"\n'
                    'StreamDriverPermittedPeers="cis-controller-02"\n'
                    'action.resumeRetryCount="-1"\n)\n}\n')
                c=self.audit('6.1.2.9')
                self.assertEqual(c.returncode,0,c.stdout+c.stderr)
                self.assertEqual(self.rows()[0]['status'],'PASS')

    def test_tls_dotted_parameters_cannot_impersonate_action_fields(self):
        self.mock('rsyslogd','exit 0\n')
        conf=self.file('/etc/rsyslog.conf')
        for params in [
            'type="omfile" queue.type="omfwd" StreamDriver="gtls"',
            'type="omfwd" StreamDriver="ptcp" queue.StreamDriver="gtls"',
        ]:
            with self.subTest(params=params):
                conf.write_text('action('+params+')\n')
                c=self.audit('6.1.2.9')
                self.assertEqual(c.returncode,1,c.stdout+c.stderr)
                self.assertEqual(self.rows()[0]['status'],'FAIL')

    def test_tls_rejects_parallel_plaintext_forwarding(self):
        self.mock('rsyslogd','exit 0\n')
        conf=self.file('/etc/rsyslog.conf')
        for content in [
            'action(type="omfwd" StreamDriver="gtls")\naction(type="omfwd" target="10.0.0.1")\n',
            'action(type="omfwd" StreamDriver="gtls")\n*.* @@10.0.0.1:514\n',
        ]:
            with self.subTest(content=content):
                conf.write_text(content)
                c=self.audit('6.1.2.9')
                self.assertEqual(c.returncode,1,c.stdout+c.stderr)
                self.assertEqual(self.rows()[0]['status'],'FAIL')

    def test_tls_queue_configuration_still_requires_valid_rsyslog_syntax(self):
        self.mock('rsyslogd','echo "invalid configuration" >&2; exit 1\n')
        self.file('/etc/rsyslog.conf',
            'action(type="omfwd" queue.type="LinkedList" StreamDriver="gtls")\n')
        c=self.audit('6.1.2.9')
        self.assertEqual(c.returncode,2,c.stdout+c.stderr)
        self.assertEqual(self.rows()[0]['status'],'ERROR')
        self.assertIn('rsyslog configuration invalid',
            (self.latest()/'steps/6.1.2.9/current/lab-check.out').read_text())

    def test_csv_output_private(self):
        self.file('/etc/group');self.audit('7.1.3');run=self.latest()
        self.assertEqual((run/'results.csv').stat().st_mode&0o777,0o600)
        self.assertEqual(run.stat().st_mode&0o777,0o700)

    def test_original_scripts_preserved_by_hash(self):
        data=json.loads((ROOT/'docs/original-scripts.json').read_text())
        self.assertEqual(len(data['files']),40)
        for record in data['files']:
            p=ROOT/'legacy/ansible'/record['path']
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),record['sha256'])

    def test_unsafe_config_not_sourced(self):
        marker=self.base/'SHOULD_NOT_EXIST'
        config=self.base/'unsafe.env';config.write_text('touch '+shlex.quote(str(marker))+'\n');config.chmod(0o666)
        self.env['CIS_CONFIG']=str(config)
        self.assertEqual(self.audit('7.1.3').returncode,2);self.assertFalse(marker.exists())

    def test_lab_cannot_override_expected(self):
        self.file('/etc/group')
        config=self.base/'lab.env';config.write_text('CIS_EXPECT_ACCOUNT_MODE=0777\n');config.chmod(0o600)
        self.env['CIS_CONFIG']=str(config)
        self.assertEqual(self.audit('7.1.3').returncode,2)

    def test_changed_config_invalidates_baseline(self):
        self.file('/etc/group')
        config=self.base/'lab.env';config.write_text("CIS_JOURNAL_POLICY_NOTE='first policy'\n");config.chmod(0o600)
        self.env['CIS_CONFIG']=str(config);self.assertEqual(self.audit('7.1.3').returncode,0)
        run=self.latest();config.write_text("CIS_JOURNAL_POLICY_NOTE='changed policy'\n")
        self.assertEqual(self.call('commands/reaudit.sh','--baseline',run).returncode,2)

    def test_missing_record_rejected_despite_complete_flag(self):
        self.file('/etc/group');self.audit('7.1.3');run=self.latest()
        with (run/'results.csv').open('w',newline='') as f:csv.DictWriter(f,fieldnames=report.FIELDS).writeheader()
        self.assertEqual(self.call('commands/summary.sh','--run',run).returncode,2)

    def test_error_exit_survives_csv_export(self):
        c=self.audit('7.1.3');self.assertEqual(c.returncode,2)
        run=self.latest();self.assertTrue((run/'results.csv').is_file())
        self.assertEqual(self.call('commands/summary.sh','--run',run).returncode,2)

    def test_report_status_matches_action(self):
        self.file('/etc/group');self.audit('7.1.3');run=self.latest();rows=self.rows(run);rows[0]['status']='FIXED'
        with (run/'results.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=report.FIELDS);w.writeheader();w.writerows(rows)
        self.assertEqual(self.call('commands/summary.sh','--run',run).returncode,2)

    def test_manual_decision_not_carried_to_new_measurement(self):
        run=self.prepare_manual()
        c=self.call('commands/review.sh','--run',run,'--rule','3.1.1','--status','PASS','--reviewer','Member','--reason','Approved')
        self.assertEqual(c.returncode,0)
        existing={p.parent for p in self.runs()}
        c=self.call('commands/reaudit.sh','--baseline',run)
        new={p.parent for p in self.runs()}-existing
        self.assertEqual(len(new),1)
        self.assertEqual(c.returncode,3);self.assertEqual(self.rows(new.pop())[0]['status'],'PENDING')

    def test_generated_tmout_config(self):
        for rid,target,want in [
            ('5.4.3.2','/etc/profile.d/50-tmout.sh','# Set TMOUT to 900 seconds\ntypeset -xr TMOUT=900'),
        ]:
            script=(ROOT/'cis-original/remediation'/rid/'01-cmd.sh').read_text()
            self.assertIn('> '+target,script)
            path=self.base/'sample.conf'
            subprocess.run(['bash','-c',script.replace(target,shlex.quote(str(path)))],check=True)
            self.assertEqual(path.read_text().strip(),want)

    def test_all_remediation_sources_pinned(self):
        import fix
        plans={rid:fix.plan(rid) for rid,r in report.catalog().items() if r['type']=='Automated'}
        self.assertEqual(len(plans),20)
        self.assertEqual(sum(len(c['steps']) for c,_ in plans.values()),45)
        self.assertEqual({r for r,(c,_) in plans.items() if not c['steps']},{'5.1.24','5.4.3.1','6.1.2.9'})
        for spec,folder in plans.values():
            for step in spec['steps']:
                subprocess.run(['bash','-n',folder/step['file']],check=True)

    def test_changed_step_rejected(self):
        import fix
        from unittest.mock import patch
        rid='1.5.2'
        with patch.object(fix,'ROOT',self.root):
            plan,folder=fix.plan(rid)
            (self.base/'result.json').write_text(json.dumps(dict(plan=plan,steps=[])))
            with patch.object(fix.subprocess,'run') as command:
                (folder/'01-bash.sh').write_text('exit 0\n')
                with self.assertRaises(ValueError):fix.step(rid,self.base,'01-bash.sh')
                command.assert_not_called()

    def test_precheck_pass_skips_without_fix(self):
        self.file('/etc/group',mode=0o644)
        self.assertEqual(self.audit('7.1.3').returncode,0)
        c=self.call('commands/remediate.sh','--baseline',self.latest(),'--rule','7.1.3')
        self.assertEqual(c.returncode,0,c.stdout+c.stderr)
        run=Path(c.stdout.split('Run directory: ',1)[1].splitlines()[0])
        self.assertEqual(self.rows(run)[0]['status'],'SKIPPED')
        self.assertFalse((run/'steps/7.1.3/fix').exists())

    def test_remediate_status_requires_post_audit(self):
        for after,fix_rc,expected in [(0,0,'FIXED'),(1,0,'FAILED'),(2,0,'ERROR'),(0,1,'ERROR')]:
            script=f'''. {shlex.quote(str(ROOT/'lib/run.sh'))}
APPLY=true; n=0
capture_audit() {{ n=$((n+1)); if ((n==1)); then AUDIT_RC=1; else AUDIT_RC={after}; fi; }}
execute_fix() {{ return {fix_rc}; }}
append_result() {{ echo "$n $2"; }}
remediate_one 7.1.3'''
            c=subprocess.run(['bash','-c',script],env=self.env,capture_output=True,text=True)
            self.assertEqual(c.stdout.strip(),f'2 {expected}')

    def test_risky_change_requires_approval(self):
        script=f'''. {shlex.quote(str(ROOT/'lib/run.sh'))}
APPLY=true; APPROVE_FORWARDING=false; APPROVE_FIREWALL=false
capture_audit() {{ AUDIT_RC=1; }}
execute_fix() {{ echo UNEXPECTED; }}
append_result() {{ echo "$2"; }}
remediate_one 3.3.1.1
remediate_one 4.1.4'''
        c=subprocess.run(['bash','-c',script],env=self.env,capture_output=True,text=True)
        self.assertEqual(c.stdout.split(),['SKIPPED','SKIPPED'])

    def test_sysctl_runtime_persistent_conflicts_and_read_errors(self):
        self.env['MOCK_SYSCTL_VALUE']='0';self.mock('sysctl','if [[ $1 == -n ]]; then echo "$MOCK_SYSCTL_VALUE"; else echo "$1 = $MOCK_SYSCTL_VALUE"; fi\n')
        self.file('/etc/sysctl.conf','net.ipv4.ip_forward = 0\n')
        self.file('/lib/systemd/systemd-sysctl','#!/bin/bash\nexit 0\n',0o755)
        cat=self.mock('sysctl-cat','cat "$CIS_TEST_ROOT/sysctl-data"\n');self.env['CIS_SYSCTL_CAT_BIN']=str(cat)
        p=self.file('/sysctl-data','# /etc/sysctl.d/60.conf\nnet.ipv4.ip_forward = 0\n')
        self.mock('ufw','echo "Status: inactive"\n')
        self.assertEqual(self.audit('3.3.1.1').returncode,0)
        p.write_text('# /etc/sysctl.d/10.conf\nnet.ipv4.ip_forward = 1\n# /etc/sysctl.d/60.conf\nnet.ipv4.ip_forward = 0\n')
        self.assertEqual(self.audit('3.3.1.1').returncode,1)
        cat.write_text('#!/usr/bin/env bash\nexit 2\n');self.assertEqual(self.audit('3.3.1.1').returncode,2)

    def test_module_read_error_absence_disabled_and_builtin(self):
        self.mock('uname','echo fixture-kernel\n');self.mock('lsmod','echo "Module Size Used by"\n')
        self.mock('modprobe','printf "blacklist cramfs\\ninstall cramfs /bin/false\\n"\n')
        self.assertEqual(self.audit('1.1.1.1').returncode,2) # unavailable module tree is not absence
        tree=self.fixture/'lib/modules/fixture-kernel';tree.mkdir(parents=True)
        self.assertEqual(self.audit('1.1.1.1').returncode,0)
        self.file('/lib/modules/fixture-kernel/kernel/fs/cramfs/cramfs.ko','')
        self.assertEqual(self.audit('1.1.1.1').returncode,0)
        self.file('/lib/modules/fixture-kernel/modules.builtin','kernel/fs/cramfs/cramfs.ko\n')
        self.assertEqual(self.audit('1.1.1.1').returncode,1)

    def test_service_error_is_not_inactive(self):
        mock=self.mock('systemctl','echo "Failed to connect to bus" >&2; exit 1\n')
        self.assertEqual(self.audit('6.1.1.1.1').returncode,2)
        mock.write_text('#!/usr/bin/env bash\nprintf "LoadState=loaded\\nActiveState=inactive\\n"\n')
        self.assertEqual(self.audit('6.1.1.1.1').returncode,1)

    def test_remediation_report_not_accepted_as_measurement_baseline(self):
        self.file('/etc/group',mode=0o664);self.audit('7.1.3');base=self.latest()
        self.call('commands/remediate.sh','--baseline',base,'--rule','7.1.3');rem=self.latest()
        self.assertEqual(self.call('commands/reaudit.sh','--baseline',rem).returncode,2)

    def test_network_confirmation_cannot_be_shortcut_in_fixture(self):
        self.reports.mkdir();run=self.reports/'network-run'
        self.assertEqual(self.py('init','--run',run,'--action','remediation','--ids','5.1.24').returncode,0)
        (run/'evidence/5.1.24.txt').write_text('post-check evidence')
        self.assertEqual(self.py('append','--run',run,'--rule','5.1.24','--status','PENDING_CONFIRMATION').returncode,0)
        self.assertEqual(self.py('finish','--run',run).returncode,3)
        self.assertEqual(self.py('confirmed','--run',run).returncode,2)
        self.assertEqual(self.rows(run)[0]['status'],'PENDING_CONFIRMATION')

if __name__=='__main__':unittest.main(verbosity=2)
