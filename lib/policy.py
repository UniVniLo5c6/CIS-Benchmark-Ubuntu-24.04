#!/usr/bin/env python3
"""Read-only parsers. Unsupported/ambiguous syntax is ERROR, never assumed PASS."""
import glob
import re
import shlex
import subprocess
import sys
from pathlib import Path


def sysctl_check(key, expected, runtime):
    entries=[]; source='unknown'
    for line in sys.stdin:
        if line.startswith('# /'):
            source=line[2:].strip(); continue
        line=re.split(r'[#;]',line,1)[0].strip()
        if '=' not in line: continue
        k,v=line.split('=',1)
        if k.strip().lstrip('-').replace('/','.') == key:
            entries.append((source,v.strip()))
    print(f'Runtime={runtime} Expected={expected} Persistent={entries}')
    if not entries: return 1
    return 0 if runtime==expected and entries[-1][1]==expected and all(v==expected for f,v in entries if f.startswith('/etc/')) else 1


def tmout_check(root, maximum):
    paths=sorted(set(glob.glob(root+'/etc/*bashrc')+[root+'/etc/profile']+glob.glob(root+'/etc/profile.d/*.sh')))
    assignments=[]; readonly=False; exported=False
    for name in paths:
        p=Path(name)
        if not p.exists(): continue
        depth=0
        for no,line in enumerate(p.read_text().splitlines(),1):
            # Only support literal, unconditional settings. Never source host profiles.
            stripped=line.strip()
            if not stripped or stripped.startswith('#'): continue
            if re.match(r'^(if|for|while|until|case|select|function)\b',stripped) or stripped.endswith('{'):
                depth+=1
            if 'TMOUT' in line:
                tokens=shlex.split(line,comments=True,posix=True)
                if not tokens: continue
                if tokens[0] in ['echo','printf','grep']: continue
                if depth or any(x in line for x in ['&&','||',';','`','$(']):
                    print(f'ERROR: conditional/compound TMOUT requires review: {name}:{no}');return 2
                if tokens[0]=='unset' and 'TMOUT' in tokens[1:]:
                    print(f'TMOUT unset: {name}:{no}');return 1
                valid=False
                for token in tokens:
                    if token.startswith('TMOUT='):
                        value=token.split('=',1)[1]
                        if not value.isdigit():
                            print(f'ERROR: nonliteral TMOUT: {name}:{no}');return 2
                        assignments.append((name,no,int(value)));valid=True
                if tokens[0] in ['readonly','export'] and any(t=='TMOUT' or t.startswith('TMOUT=') for t in tokens[1:]):
                    if tokens[0]=='readonly':readonly=True
                    else:exported=True
                    valid=True
                if tokens[0] in ['typeset','declare']:
                    flags=''.join(t[1:] for t in tokens[1:] if t.startswith('-'))
                    if 'r' in flags:readonly=True
                    if 'x' in flags:exported=True
                elif tokens[0].startswith('TMOUT=') and len(tokens)>1:
                    print(f'ERROR: temporary command assignment: {name}:{no}');return 2
                if not valid:
                    print(f'ERROR: unsupported TMOUT syntax: {name}:{no}');return 2
            if re.match(r'^(fi|done|esac|})\b',stripped):depth=max(0,depth-1)
    print(f'Assignments={assignments}; readonly={readonly}; export={exported}; maximum={maximum}')
    return 0 if assignments and readonly and exported and all(0<v<=int(maximum) for _,_,v in assignments) else 1


def tls_check(root):
    main=Path(root+'/etc/rsyslog.conf')
    if not main.is_file(): print('ERROR: missing rsyslog.conf');return 2
    seen=set(); texts=[]
    def load(p):
        p=p.resolve()
        if p in seen:return
        seen.add(p)
        raw=p.read_text()
        # Retain quoted #; only remove comments outside quotes.
        clean=[]
        for line in raw.splitlines():
            quote=None; escaped=False; out=''
            for c in line:
                if c=='#' and quote is None:break
                out+=c
                if c=='"' and not escaped:quote=None if quote else '"'
                escaped=(c=='\\' and not escaped)
            clean.append(out)
        text='\n'.join(clean);texts.append(text)
        includes=re.findall(r'(?mi)^\s*\$IncludeConfig\s+(\S+)',text)
        includes+=re.findall(r'\binclude\s*\(\s*file\s*=\s*"([^"]+)"',text)
        for pattern in includes:
            if not pattern.startswith('/'):raise ValueError('relative include needs review')
            for child in sorted(glob.glob(root+pattern)):load(Path(child))
    load(main)
    text='\n'.join(texts)
    actions=re.findall(r'\baction\s*\(([^()]*)\)',text,re.S|re.I)
    forwards=[]
    for a in actions:
        # RainerScript parameter names contain dots: queue.type is independent
        # of type, and must never overwrite the action's omfwd identity.
        params=dict((k.lower(),v) for k,v in re.findall(r'(?<![\w.])([A-Za-z_][\w.]*)\s*=\s*"([^"]*)"',a))
        if params.get('type','').lower()=='omfwd':forwards.append(params)
    if not forwards:
        print('No explicit omfwd action found; unsupported legacy/global-only forwarding needs review')
        return 2 if re.search(r'@@?|DefaultNetstreamDriver',text) else 1
    print('Forward actions:',forwards)
    if not all(p.get('streamdriver','').lower()=='gtls' for p in forwards):
        print('Non-gtls omfwd action detected');return 1
    if re.search(r'(?m)^[^#\n$]*[ \t]@@?[A-Za-z0-9\[]',text):
        print('Legacy plaintext forwarding detected');return 1
    p=subprocess.run(['rsyslogd','-N1'],capture_output=True,text=True)
    if p.returncode:print('ERROR: rsyslog configuration invalid:',p.stderr);return 2
    print('gtls configured; delivery and peer authentication require separate service verification')
    return 0


if __name__=='__main__':
    try:
        command,*args=sys.argv[1:]
        rc={'sysctl':sysctl_check,'tmout':tmout_check,'tls':tls_check}[command](*args)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        print('ERROR:',exc);rc=2
    raise SystemExit(rc)
