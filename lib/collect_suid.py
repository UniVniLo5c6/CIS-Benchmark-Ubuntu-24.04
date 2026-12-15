#!/usr/bin/env python3
"""Collect SUID/SGID inventory; package membership is evidence, never automatic approval."""
import json
import subprocess
import sys

root=sys.argv[1]
try:
    if root:
        mounts=[root]
        print('FIXTURE mode: scanning only',root)
    else:
        p=subprocess.run(['findmnt','--json','-o','TARGET,FSTYPE,OPTIONS'],capture_output=True,text=True,check=True)
        mounts=[]
        def visit(rows):
            for row in rows:
                options=set((row.get('options') or '').split(','))
                fstype=row.get('fstype','')
                if not fstype.startswith(('proc','sysfs','devtmpfs','devpts','cgroup','nfs','smb','fuse')) and not options.intersection({'nosuid','noexec'}):
                    mounts.append(row['target'])
                visit(row.get('children',[]))
        visit(json.loads(p.stdout)['filesystems'])
    print('Mount scope:',mounts)
    files=set()
    for mount in sorted(set(mounts)):
        p=subprocess.run(['find',mount,'-xdev','-type','f','(','-perm','-4000','-o','-perm','-2000',')','-print0'],capture_output=True,check=True)
        files.update(x.decode(errors='replace') for x in p.stdout.split(b'\0') if x)
    for name in sorted(files):
        p=subprocess.run(['stat','-Lc','%a %u %g',name],capture_output=True,text=True,check=True)
        pkg=subprocess.run(['dpkg-query','-S',name],capture_output=True,text=True)
        print(json.dumps({'path':name,'metadata':p.stdout.strip(),'package_lookup_rc':pkg.returncode,'package':pkg.stdout.strip()},ensure_ascii=False))
    print('Review necessity, integrity, image/snap provenance and exceptions for every file. No automatic PASS.')
except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
    print('ERROR:',exc,file=sys.stderr);raise SystemExit(2)
