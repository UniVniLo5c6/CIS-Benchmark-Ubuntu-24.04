"""Interpret the actual CIS command streams. Ambiguity is an error, never a fix request."""
import os
import re


class MeasurementError(ValueError):
    pass


def check_execution(rule, name, rc, pipeline, err, out):
    # grep normally returns 1 for no match. Check producers separately, especially
    # when grep is expected to emit nothing (Apport, /dev/shm).
    allowed = {0}
    index = int(name[:2])
    if rule in {'1.2.1.2', '1.1.2.2.4', '1.5.7', '5.4.3.1', '6.1.2.1',
                '6.1.2.8', '6.1.2.9', '6.1.1.1.5', '6.2.3.30', '1.1.1.11',
                '3.3.1.1', '3.3.1.2', '3.3.1.3', '1.1.1.1', '5.1.24'}:
        allowed.add(1)
    if rule in {'6.1.2.2', '6.1.1.1.1'}:
        allowed.update({1, 3, 4})
    # A final optional [ -n ... ] && printf can return 1 after a valid report.
    if rule == '5.4.3.2' and re.search(r'^\s*\*\* FAIL \*\*\s*$', out, re.M):
        allowed.add(1)
    if rule == '7.1.13':
        if '- Audit Result:' not in out or not all(bit in out for bit in ('SUID', 'SGID')):
            raise MeasurementError('incomplete SUID/SGID report')
        if '- end of list -' in out and '- Review the preceding' in out:
            allowed.add(1)
    if rule in {'6.1.2.2', '6.1.1.1.1'} and (not out.strip() or
            (rc != 0 and out.strip() in {'enabled', 'active'})):
        raise MeasurementError('inconsistent systemctl output')
    producers = {0}
    if rule == '1.5.7' and index == 2:
        producers.update({3, 4})  # systemctl inactive / unit not found
    if rule == '1.1.2.2.4':
        producers.add(1)  # check_shm separately distinguishes no mount
    if not pipeline or any(n not in producers for n in pipeline[:-1]) or rc not in allowed:
        raise MeasurementError(f'{name}: rc={rc}, pipeline={pipeline}')
    if rule == '1.2.2.1':
        err = err.replace('WARNING: apt does not have a stable CLI interface. Use with caution in scripts.', '')
    if err.strip():
        raise MeasurementError(f'{name}: unexpected stderr')


def evaluate(contract, outputs):
    """Return True/False for a complete automated measurement, None for Manual."""
    kind = contract['matcher']
    data = [out.strip() for out in outputs]
    if not data:
        raise MeasurementError('no executed steps')
    first = data[0]
    if kind == 'manual' and contract['type'] == 'Manual':
        return None
    if contract['type'] != 'Automated':
        raise MeasurementError('wrong rule type')
    if kind == 'empty':
        return all(out == '' for out in outputs)
    if kind == 'lines':
        patterns = contract['fullmatch']
        if len(patterns) != len(data):
            raise MeasurementError('incomplete step list')
        return all(re.fullmatch(pattern, actual) for pattern, actual in zip(patterns, data))
    if kind == 'apt':
        pairs = re.findall(r'^APT::Install-(Recommends|Suggests)\s+"([^"]*)";$', first, re.M)
        return len(pairs) == 2 and dict(pairs) == contract['values']
    if kind == 'cramfs':
        if not first:
            return True
        if len(data) != 3 or not first.startswith('cramfs exists in '):
            raise MeasurementError('unexpected module output')
        config = data[2].splitlines()
        return (not data[1] and 'blacklist cramfs' in config
                and any(re.fullmatch(r'install cramfs /bin/(true|false)', x) for x in config))
    if kind == 'access':
        m = re.fullmatch(r'Access: \(([0-7]{1,5})/([d-])[^)]+\)\s+Uid: \( *(\d+)/ *[^)]*\) Gid: [({] *(\d+)/ *[^)]*\)', first)
        if not m:
            raise MeasurementError('cannot parse stat output')
        mode, file_type, uid, gid = m.groups()
        expected_type = 'd' if contract['id'] == '1.2.1.4' else '-'
        if file_type != expected_type:
            raise MeasurementError('unexpected file type')
        return uid == gid == '0' and int(mode, 8) & ~int(contract['max_mode'], 8) == 0
    if kind == 'listen':
        address = os.environ.get('CIS_VICTIM_IP')
        if not address:
            raise MeasurementError('missing CIS_VICTIM_IP')
        return first == f"listenaddress {address}:{os.environ['CIS_EXPECT_SSH_PORT']}"
    if kind == 'sysctl':
        key = re.escape(contract['key'])
        runtime = re.fullmatch(key + r'\s*=\s*(\d+)', first)
        if not runtime or len(data) != 2:
            raise MeasurementError('invalid sysctl measurement')
        settings = []
        for line in data[1].splitlines():
            match = re.fullmatch(r'- "' + key + r' = (\S+)" is set in: "([^"]+)"', line.strip())
            if not match:
                raise MeasurementError('cannot parse sysctl file result')
            settings.append(match.groups())
        value = contract['value']
        return (runtime[1] == value and bool(settings) and settings[0][0] == value
                and all(v == value for v, path in settings if path.startswith('/etc/')))
    if kind == 'tmout':
        states = re.findall(r'^\s*\*\* (PASS|FAIL) \*\*\s*$', first, re.M)
        if len(states) != 1:
            raise MeasurementError('missing or ambiguous TMOUT verdict')
        return states == ['PASS']
    if kind == 'tls':
        return bool(re.search(r'^(?:/[^:\n]+:)?[ \t]*StreamDriver="gtls"', first, re.M | re.I))
    raise MeasurementError(f'unknown matcher {kind}')
