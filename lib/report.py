#!/usr/bin/env python3
"""CSV results, run integrity, and human review. Standard library only."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'lib'))
from integrity import steps_digest, verify_steps

FIELDS=['run_id','host_id','host','action','member','id','type','status','actual','expected','reason','evidence','evidence_sha256']
REVIEWS=['run_id','host_id','id','status','reviewer','reason','reviewed_at','evidence_sha256']
STATUSES={'PASS','FAIL','ERROR','PENDING','NOT_APPLICABLE','SKIPPED','FIXED','FAILED','ALREADY_COMPLIANT','PENDING_CONFIRMATION'}
def now():return datetime.now(timezone.utc).isoformat()
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def fix_sources():
    files = sorted((ROOT/'cis-original/remediation').glob('*/*'))
    return files + sorted((ROOT/'remediation').glob('*.sh')) + [ROOT/'lib'/name for name in ('fix.py','remediation_guard.sh','sysctl_fix.sh','run.sh','network.sh')]
def fingerprint():
    config=Path(os.environ.get('CIS_CONFIG',str(ROOT/'defaults/lab.env')))
    data=b''.join((ROOT/'defaults'/n).read_bytes() for n in ['controls.csv','expected.env'])
    data+=b''.join(p.name.encode()+b'\0'+p.read_bytes() for p in sorted((ROOT/'expected').glob('*.json')))
    for p in fix_sources() + sorted((ROOT/'cis-original/audit').glob('*/*.sh')) + [ROOT/'lib'/f for f in ('audit.py','expected.py','checks.sh','policy.py','pipe-status.sh')]:
        data+=str(p.relative_to(ROOT)).encode()+b'\0'+p.read_bytes()
    return hashlib.sha256(data+(config.read_bytes() if config.is_file() else b'')).hexdigest()
def catalog():
    with (ROOT/'defaults/controls.csv').open(newline='') as f:rows=list(csv.DictReader(f))
    if not rows or len(rows)!=len({r['id'] for r in rows}):raise ValueError('duplicate/empty catalog')
    for r in rows:
        if not re.fullmatch(r'\d+(?:\.\d+)+',r['id']) or r['type'] not in ['Automated','Manual']:raise ValueError('invalid control')
    return {r['id']:r for r in rows}
def host_id():
    fixture=os.environ.get('CIS_TEST_ROOT','')
    identity='fixture:'+str(Path(fixture).resolve()) if fixture else (Path('/etc/machine-id').read_text().strip() if Path('/etc/machine-id').exists() else socket.gethostname())
    return hashlib.sha256(identity.encode()).hexdigest()
def atomic(path,writer):
    path=Path(path);fd,tmp=tempfile.mkstemp(prefix='.'+path.name,dir=path.parent)
    try:
        with os.fdopen(fd,'w',newline='') as f:writer(f);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def write_csv(path,rows,fields=FIELDS):
    def emit(f):
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    atomic(path,emit)
def read_csv(path,fields=FIELDS):
    with Path(path).open(newline='') as f:
        r=csv.DictReader(f)
        if r.fieldnames!=fields:raise ValueError('unexpected CSV schema')
        return list(r)
def save_meta(run,meta):atomic(run/'metadata.json',lambda f:json.dump(meta,f,ensure_ascii=False,indent=2))
def read_run(run,complete=True):
    run=Path(run).resolve();meta=json.loads((run/'metadata.json').read_text());rows=read_csv(run/'results.csv');cat=catalog()
    verify_steps(run, meta)
    expected=meta['expected_ids']
    if meta['action'] not in ['audit','reaudit','remediation'] or not isinstance(expected,list) or not expected or len(expected)!=len(set(expected)) or any(i not in cat for i in expected):raise ValueError('invalid run metadata/selection')
    if meta['host_id']!=host_id():raise ValueError('run belongs to another host/fixture')
    if meta['definition_sha256']!=fingerprint():raise ValueError('definitions changed; collect fresh baseline')
    ids=[r['id'] for r in rows]
    if len(ids)!=len(set(ids)) or set(ids)-set(meta['expected_ids']):raise ValueError('duplicate/unexpected IDs')
    if complete and (not meta.get('complete') or set(ids)!=set(meta['expected_ids'])):raise ValueError('incomplete run')
    decisions=read_csv(run/'reviews.csv',REVIEWS) if (run/'reviews.csv').exists() else []
    decisions={r['id']:r for r in decisions}
    for row in rows:
        if any(row[k]!=meta[k] for k in ['run_id','host_id','host','action']):raise ValueError('record identity mismatch')
        rid=row['id']
        if rid not in cat or any(row[k]!=cat[rid][k] for k in ['type','member','expected']):raise ValueError('record/catalog mismatch')
        if set(row)!=set(FIELDS) or row['status'] not in STATUSES:raise ValueError('invalid record schema/status')
        allowed=({'PENDING','PASS','FAIL','ERROR'} if row['type']=='Manual' else {'PASS','FAIL','ERROR','NOT_APPLICABLE'}) if meta['action'] in ['audit','reaudit'] else {'ALREADY_COMPLIANT','SKIPPED','FIXED','FAILED','ERROR','PENDING_CONFIRMATION'}
        if row['status'] not in allowed or (meta['action']=='remediation' and row['type']=='Manual'):raise ValueError('status incompatible with action/type')
        if row['status']=='PENDING_CONFIRMATION' and rid not in ['4.1.4','5.1.24','3.3.1.1','3.3.1.2','3.3.1.3']:raise ValueError('unexpected network confirmation control')
        ev=run/'evidence'/f'{rid}.txt'
        if row['evidence']!=f'evidence/{rid}.txt' or not ev.is_file() or digest(ev)!=row['evidence_sha256']:raise ValueError(f'evidence changed/missing: {rid}')
        if row['type']=='Manual' and row['status'] in ['PASS','FAIL']:
            d=decisions.get(rid,{})
            if any(d.get(k)!=row[k] for k in ['run_id','host_id','id','status','evidence_sha256']) or not d.get('reviewer') or not d.get('reason') or not d.get('reviewed_at'):raise ValueError(f'invalid human decision: {rid}')
    return run,meta,rows
def code(rows):
    states={r['status'] for r in rows}
    if not rows or 'ERROR' in states:return 2
    if states & {'FAIL','FAILED'}:return 1
    if states & {'PENDING','NOT_APPLICABLE','PENDING_CONFIRMATION'}:return 3
    if any(r['status']=='SKIPPED' and not r['reason'].startswith('Already compliant') for r in rows):return 3
    return 0
def show(run,details=True):
    run,m,rows=read_run(run)
    if details:
        for r in rows:print(f"[{r['status']}] {r['id']} {' '.join((r['reason'] or r['actual']).split())[:160]}")
    print('---');print(f"Run: {m['run_id']} | host: {m['host']} | action: {m['action']} | Complete: true")
    print(f'{len(rows)}/{len(m["expected_ids"])} records | '+' '.join(f'{k}={v}' for k,v in sorted(Counter(r['status'] for r in rows).items())))
    print('CSV:',run/'results.csv');return code(rows)
def select(a):
    rows=[r for r in catalog().values() if (not a.rule or r['id']==a.rule) and (not a.member or r['member']==a.member) and (not a.kind or r['type']==a.kind)]
    if not rows:raise ValueError('empty/unknown selection or ineligible control')
    print('\n'.join(r['id'] for r in rows));return 0
def init(a):
    ids=a.ids.split(',');cat=catalog()
    if not ids or len(ids)!=len(set(ids)) or any(i not in cat for i in ids):raise ValueError('invalid expected IDs')
    run=Path(a.run).resolve();run.mkdir(mode=0o700,exist_ok=False)
    (run/'evidence').mkdir(mode=0o700);(run/'stderr').mkdir(mode=0o700)
    try:commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except subprocess.SubprocessError:commit='unavailable'
    try:dirty=bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True,stderr=subprocess.DEVNULL))
    except subprocess.SubprocessError:dirty=None
    files=sorted(p for folder in ['audit','remediation','lib','commands','expected'] for p in (ROOT/folder).glob('*') if p.suffix in ['.sh','.py','.json'])
    files+=sorted((ROOT/'cis-original/audit').glob('*/*.sh'))
    files=sorted(set(files+fix_sources()))
    tree_hash=hashlib.sha256(b''.join(str(p.relative_to(ROOT)).encode()+b'\0'+p.read_bytes() for p in files)).hexdigest()
    m=dict(run_id=run.name,host=socket.gethostname(),host_id=host_id(),effective_uid=os.geteuid(),action=a.action,expected_ids=ids,definition_sha256=fingerprint(),source_commit=commit,source_dirty=dirty,source_tree_sha256=tree_hash,started_at=now(),complete=False,ssh_connection=os.environ.get('CIS_ORIGINAL_SSH_CONNECTION',''),fixture=bool(os.environ.get('CIS_TEST_ROOT')))
    save_meta(run,m);write_csv(run/'results.csv',[]);return 0
def append(a):
    run,m,rows=read_run(a.run,complete=False);cat=catalog();rid=a.rule
    if rid not in m['expected_ids'] or any(r['id']==rid for r in rows):raise ValueError('unexpected/duplicate ID')
    if a.status not in STATUSES:raise ValueError('unknown status')
    if cat[rid]['type']=='Manual' and a.status not in ['PENDING','ERROR']:raise ValueError('collector cannot assign Manual PASS/FAIL')
    ev=run/'evidence'/f'{rid}.txt';text=ev.read_text(errors='replace')
    row={k:'' for k in FIELDS};row.update({k:m[k] for k in ['run_id','host_id','host','action']});row.update({k:cat[rid][k] for k in ['id','member','type','expected']})
    row.update(status=a.status,actual=text[:4096],reason=a.reason,evidence=f'evidence/{rid}.txt',evidence_sha256=digest(ev))
    rows.append(row);write_csv(run/'results.csv',rows);print(f'[{a.status}] {rid} {" ".join((a.reason or text).split())[:160]}');return 0
def finish(a):
    run,m,rows=read_run(a.run,complete=False);m['finished_at']=now();m['complete']=not a.interrupted and set(r['id'] for r in rows)==set(m['expected_ids'])
    m['steps_sha256']=steps_digest(run)
    if a.interrupted:m['interrupted']=True
    save_meta(run,m)
    if not m['complete']:print('ERROR: incomplete/interrupted run',file=sys.stderr);return 2
    return show(run,details=False)
def review(a):
    run=Path(a.run).resolve()
    with (run/'.review.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX);run,m,rows=read_run(run)
        found=[r for r in rows if r['id']==a.rule and r['type']=='Manual']
        if len(found)!=1 or found[0]['status']!='PENDING':raise ValueError('requires pending Manual evidence; collect a fresh run to reassess')
        if not a.reason.strip() or not a.reviewer.strip():raise ValueError('reviewer and rationale required')
        row=found[0];ds=read_csv(run/'reviews.csv',REVIEWS) if (run/'reviews.csv').exists() else []
        if any(d['id']==a.rule for d in ds):raise ValueError('decision already exists')
        d={k:row[k] for k in ['run_id','host_id','id','evidence_sha256']};d.update(status=a.status,reviewer=a.reviewer,reason=a.reason,reviewed_at=now())
        ds.append(d);write_csv(run/'reviews.csv',ds,REVIEWS);row['status']=a.status;row['reason']=f'{a.reviewer}: {a.reason}';write_csv(run/'results.csv',rows)
    return show(run)
def compare(a):
    _,bm,br=read_run(a.baseline);run,am,ar=read_run(a.run)
    if bm['host_id']!=am['host_id'] or bm['definition_sha256']!=am['definition_sha256'] or set(bm['expected_ids'])!=set(am['expected_ids']):raise ValueError('comparison requires same host, definitions and IDs')
    old={r['id']:r['status'] for r in br};rows=[dict(id=r['id'],before=old[r['id']],after=r['status']) for r in ar]
    write_csv(run/'comparison.csv',rows,['id','before','after']);print('Comparison:',run/'comparison.csv');return 0
def confirmed(a):
    run,m,rows=read_run(a.run)
    if m['action']!='remediation':raise ValueError('not a remediation run')
    if os.geteuid()!=0 or os.environ.get('CIS_TEST_ROOT'):raise ValueError('network confirmation requires privileged live-host checks')
    proof=run/'confirmation.json';st=proof.stat()
    if st.st_uid!=0 or st.st_mode&0o077:raise ValueError('confirmation receipt must be private and root-owned')
    receipt=json.loads(proof.read_text())
    if any(receipt.get(k)!=m[k] for k in ['run_id','host_id']) or not receipt.get('current_ssh') or receipt['current_ssh']==m.get('ssh_connection') or receipt.get('checks')!=['fresh-ssh','dns','http','mtls','audit','timers-cancelled']:
        raise ValueError('invalid network confirmation receipt')
    for row in rows:
        if row['status']=='PENDING_CONFIRMATION':row['status']='FIXED';row['reason']='fresh SSH, service checks and timer cancellation confirmed'
    m['confirmed_at']=now();save_meta(run,m);write_csv(run/'results.csv',rows);return show(run)
def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    q=s.add_parser('select');q.add_argument('--rule');q.add_argument('--member');q.add_argument('--kind',choices=['Manual','Automated'])
    q=s.add_parser('init');q.add_argument('--run',required=True);q.add_argument('--action',choices=['audit','reaudit','remediation'],required=True);q.add_argument('--ids',required=True)
    q=s.add_parser('append');q.add_argument('--run',required=True);q.add_argument('--rule',required=True);q.add_argument('--status',required=True);q.add_argument('--reason',default='')
    q=s.add_parser('finish');q.add_argument('--run',required=True);q.add_argument('--interrupted',action='store_true')
    for cmd in ['summary','validate','metadata','confirmed']:
        q=s.add_parser(cmd);q.add_argument('--run',required=True)
    q=s.add_parser('review');q.add_argument('--run',required=True);q.add_argument('--rule',required=True);q.add_argument('--status',choices=['PASS','FAIL'],required=True);q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True)
    q=s.add_parser('compare');q.add_argument('--run',required=True);q.add_argument('--baseline',required=True)
    a=p.parse_args()
    if a.command=='summary':return show(a.run)
    if a.command in ['validate','metadata']:
        _,m,_=read_run(a.run)
        if a.command=='metadata':print(json.dumps(m))
        return 0
    return dict(select=select,init=init,append=append,finish=finish,review=review,compare=compare,confirmed=confirmed)[a.command](a)
if __name__=='__main__':
    os.umask(0o077)
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError,csv.Error) as e:print('ERROR:',e,file=sys.stderr);raise SystemExit(2)
