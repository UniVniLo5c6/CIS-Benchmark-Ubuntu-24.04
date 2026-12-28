#!/usr/bin/env python3
"""Unified contract, validator, evaluator, and storage for CIS custom controls."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
from typing import Any

SCHEMA_VERSION = 1

MEMBERS = ('member1', 'member2', 'member3', 'member4')
PROFILES = (
    'Level 1 - Server',
    'Level 1 - Workstation',
    'Level 2 - Server',
    'Level 2 - Workstation',
)
CONTROL_TYPES = ('Automated', 'Manual')
RISKS = ('low', 'medium', 'high')
EVALUATION_MODES = (
    'no_output',
    'find_output',
    'find_pass',
    'match_rules',
    'cis_verdict',
    'exit_contract',
    'evidence',
)
FIND_PASS_STYLES = ('auto', 'cis_marked', 'custom_text')
CONFLICT_POLICIES = ('fail_wins', 'strict_error')
MISSING_POLICIES = ('error', 'fail')
COMBINATORS = ('all', 'any')
MATCH_OPS = (
    'empty',
    'non_empty',
    'exact',
    'include',
    'exclude',
    'regex',
    'not_regex',
    'rc_equals',
    'numeric_range',
    'file_mode',
)
NORMALIZATIONS = ('trim', 'collapse', 'raw')

BUILTIN_CONTROLS: list[dict[str, str]] = [
    # member1
    {'id': '1.1.1.1', 'member': 'member1', 'type': 'Automated', 'title': 'Ensure cramfs kernel module is not available'},
    {'id': '1.1.2.2.4', 'member': 'member1', 'type': 'Automated', 'title': 'Ensure noexec option set on /dev/shm partition'},
    {'id': '1.2.1.2', 'member': 'member1', 'type': 'Automated', 'title': 'Ensure weak dependencies are configured'},
    {'id': '1.2.1.4', 'member': 'member1', 'type': 'Automated', 'title': 'Ensure access to /etc/apt/trusted.gpg.d directory is configured'},
    {'id': '1.5.7', 'member': 'member1', 'type': 'Automated', 'title': 'Ensure Automatic Error Reporting is configured'},
    {'id': '1.2.2.1', 'member': 'member1', 'type': 'Manual', 'title': 'Ensure updates, patches, and additional security software are installed'},
    {'id': '6.2.3.30', 'member': 'member1', 'type': 'Manual', 'title': 'Ensure the running and on disk configuration is the same'},
    # member2
    {'id': '3.3.1.1', 'member': 'member2', 'type': 'Automated', 'title': 'Ensure net.ipv4.ip_forward is configured'},
    {'id': '3.3.1.2', 'member': 'member2', 'type': 'Automated', 'title': 'Ensure net.ipv4.conf.all.forwarding is configured'},
    {'id': '3.3.1.3', 'member': 'member2', 'type': 'Automated', 'title': 'Ensure net.ipv4.conf.default.forwarding is configured'},
    {'id': '4.1.4', 'member': 'member2', 'type': 'Automated', 'title': 'Ensure ufw outgoing default is configured'},
    {'id': '5.1.24', 'member': 'member2', 'type': 'Automated', 'title': 'Ensure sshd ListenAddress is configured'},
    {'id': '2.1.4', 'member': 'member2', 'type': 'Manual', 'title': 'Ensure only approved services are listening on a network interface'},
    {'id': '3.1.1', 'member': 'member2', 'type': 'Manual', 'title': 'Ensure IPv6 status is identified'},
    # member3
    {'id': '5.4.3.1', 'member': 'member3', 'type': 'Automated', 'title': 'Ensure nologin is not listed in /etc/shells'},
    {'id': '5.4.3.2', 'member': 'member3', 'type': 'Automated', 'title': 'Ensure default user shell timeout is configured'},
    {'id': '7.1.1', 'member': 'member3', 'type': 'Automated', 'title': 'Ensure access to /etc/passwd is configured'},
    {'id': '7.1.2', 'member': 'member3', 'type': 'Automated', 'title': 'Ensure access to /etc/passwd- is configured'},
    {'id': '7.1.3', 'member': 'member3', 'type': 'Automated', 'title': 'Ensure access to /etc/group is configured'},
    {'id': '7.1.13', 'member': 'member3', 'type': 'Manual', 'title': 'Ensure SUID and SGID files are reviewed'},
    {'id': '1.1.1.11', 'member': 'member3', 'type': 'Manual', 'title': 'Ensure unused filesystems kernel modules are not available'},
    # member4
    {'id': '6.1.1.1.1', 'member': 'member4', 'type': 'Automated', 'title': 'Ensure journald service is active'},
    {'id': '6.1.2.1', 'member': 'member4', 'type': 'Automated', 'title': 'Ensure rsyslog is installed'},
    {'id': '6.1.2.2', 'member': 'member4', 'type': 'Automated', 'title': 'Ensure rsyslog service is enabled and active'},
    {'id': '6.1.2.8', 'member': 'member4', 'type': 'Automated', 'title': 'Ensure rsyslog-gnutls is installed'},
    {'id': '6.1.2.9', 'member': 'member4', 'type': 'Automated', 'title': 'Ensure rsyslog forwarding uses gtls'},
    {'id': '6.1.1.1.4', 'member': 'member4', 'type': 'Manual', 'title': 'Ensure journald log file access is configured'},
    {'id': '6.1.1.1.5', 'member': 'member4', 'type': 'Manual', 'title': 'Ensure journald log file rotation is configured'},
]

BUILTIN_RULE_IDS = {item['id'] for item in BUILTIN_CONTROLS}

DEFAULT_STDERR_IGNORES = (
    'WARNING: apt does not have a stable CLI interface. Use with caution in scripts.',
)

_HIGH_RISK_PATTERNS = (
    (re.compile(r'/etc/ssh/sshd_config|\bsshd\b', re.I), 'Chỉnh sửa SSH (nguy cơ mất kết nối SSH)'),
    (re.compile(r'\bufw\b|\biptables\b|\bnft\b', re.I), 'Chỉnh sửa Firewall (nguy cơ chặn SSH/dịch vụ)'),
    (re.compile(r'\bip_forward\b|\bsysctl\b', re.I), 'Thay đổi tham số kernel/mạng sysctl (có thể ảnh hưởng Docker/routing)'),
    (re.compile(r'\bmount\b[^\n]*remount|/etc/fstab', re.I), 'Thay đổi mount/fstab'),
    (re.compile(r'/etc/pam\.d/|\bpasswd\b|/etc/shadow', re.I), 'Thay đổi xác thực PAM/tài khoản'),
    (re.compile(r'\bupdate-grub\b|/etc/default/grub', re.I), 'Thay đổi cấu hình GRUB bootloader'),
    (re.compile(r'/etc/rsyslog|\brsyslog\b[^\n]*tls', re.I), 'Thay đổi cấu hình rsyslog/TLS'),
)

_PLACEHOLDER_PATTERNS = (
    re.compile(r'(?<![<&\w/])<([A-Za-z][A-Za-z0-9_ .-]{1,36})>(?!>)'),
    re.compile(r'\b(YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGE_ME|INSERT_[A-Z0-9_]+)\b'),
)

_APT_ACTION_RE = re.compile(
    r'^\s*(?:sudo\s+)?(?:DEBIAN_FRONTEND=\S+\s+)?apt(?:-get)?\s+([^\n;#|&]+)',
    re.M,
)

_GNU_STAT_RE = re.compile(
    r'Access:\s*\(([0-7]{3,5})/([d\-lcbps])[^)]*\)\s+Uid:\s*\(\s*(\d+)/[^)]*\)\s+Gid:\s*[\(\{]\s*(\d+)/[^\)\}]*[\)\}]'
)
_COMPACT_STAT_RE = re.compile(r'^\s*([0-7]{3,5})\s+(\d+)\s+(\d+)(?:\s+([d\-f]))?\s*$')


class MeasurementError(ValueError):
    """Raised when an audit step fails to produce a trustworthy measurement."""


def json_bytes(record: Any) -> bytes:
    return (json.dumps(record, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def normalize_newlines(text: str) -> str:
    return text.replace('\r\n', '\n').replace('\r', '\n')


def sanitize_bash_code(code: str) -> str:
    """Clean common PDF copy-paste artifacts such as trailing spaces after line-continuation '\\'."""
    lines = [re.sub(r'\\[ \t]+$', r'\\', line) for line in normalize_newlines(code).splitlines()]
    return '\n'.join(lines)


def normalize_text(text: str, mode: str = 'trim') -> str:
    text = normalize_newlines(text)
    if mode == 'raw':
        return text
    if mode == 'collapse':
        return ' '.join(text.split())
    # trim: strip leading/trailing whitespace on whole output and trailing spaces per line
    lines = [line.rstrip() for line in text.strip().splitlines()]
    return '\n'.join(lines)


def _strip_comments(code: str) -> str:
    lines = []
    for line in normalize_newlines(code).splitlines():
        stripped = line.lstrip()
        if stripped.startswith('#'):
            continue
        lines.append(line)
    return '\n'.join(lines)


def validate_bash_syntax(code: str, label: str) -> None:
    if not isinstance(code, str) or not code.strip():
        raise ValueError(f'{label}: cần nhập code Bash.')
    normalized = normalize_newlines(code)
    if not any(line.strip() and not line.lstrip().startswith('#') for line in normalized.splitlines()):
        raise ValueError(f'{label}: script chỉ chứa chú thích, không có lệnh thực thi.')
    checked = subprocess.run(
        ['/bin/bash', '-n'],
        input=normalized,
        text=True,
        capture_output=True,
        env={'LC_ALL': 'C', 'PATH': os.environ.get('PATH', '/usr/bin:/bin')},
        timeout=5,
    )
    if checked.returncode != 0:
        detail = checked.stderr.strip() or f'exit code {checked.returncode}'
        raise ValueError(f'{label}: lỗi cú pháp Bash — {detail}')


def detect_placeholders(code: str) -> list[str]:
    """Detect unfilled template placeholders like <username> or YOUR_IP in shell code."""
    found: list[str] = []
    body = _strip_comments(code)
    for line in body.splitlines():
        # Skip heredoc opener lines or lines with process substitution/here-strings cleanly
        for pattern in _PLACEHOLDER_PATTERNS:
            for match in pattern.finditer(line):
                token = match.group(0)
                if token.lower() in ('<dev/null>', '<stdin>', '<stdout>', '<stderr>'):
                    continue
                # Avoid false positives on HTML/XML tags if someone writes printf '<tag>'
                inner = match.group(1) if match.lastindex else token
                if token.startswith('<') and inner.lower() in ('br', 'hr', 'p', 'div', 'span', 'html', 'body'):
                    continue
                if token not in found:
                    found.append(token)
    return found


def detect_package_probe(code: str) -> str | None:
    """Return package name if the step is a standard dpkg-query package check."""
    body = _strip_comments(code).strip()
    match = re.search(r'\bdpkg-query\s+(?:-s|--status)\s+([a-z0-9][a-z0-9+.-]*)', body)
    return match.group(1) if match else None


def suggest_audit_helper(code: str) -> dict[str, Any]:
    """Return non-binding advisory suggestions aligned with the 3-step flow:
    1. no_output -> 2. find_output -> 3. find_pass.
    """
    if not isinstance(code, str) or not code.strip():
        return {'hints': [], 'suggested_mode': 'no_output', 'suggested_allowed_rc': [0, 1]}
    body = normalize_newlines(code)
    hints: list[str] = []
    suggested_mode = 'find_output'
    suggested_allowed_rc = [0]
    suggested_evaluation: dict[str, Any] = {
        'mode': 'find_output',
        'combinator': 'all',
        'rules': [{'op': 'include', 'value': '', 'normalization': 'trim'}],
    }

    has_cis_marked = bool(re.search(r'\*{2,3}\s+PASS\s+\*{2,3}', body) and re.search(r'\*{2,3}\s+FAIL\s+\*{2,3}', body))
    has_custom_pf = bool(
        re.search(r'(?:echo|printf)[^\n]*\bPASS\b', body)
        and re.search(r'(?:echo|printf)[^\n]*\bFAIL\b', body)
    )

    if has_cis_marked:
        suggested_mode = 'find_pass'
        suggested_allowed_rc = [0, 1]
        suggested_evaluation = {
            'mode': 'find_pass',
            'match_style': 'cis_marked',
            'pass_marker': 'PASS',
            'fail_marker': 'FAIL',
            'conflict_policy': 'strict_error',
            'missing_policy': 'error',
        }
        hints.append('Flow Bước 3 (Find "PASS"): Phát hiện script CIS in ** PASS ** / ** FAIL ** → dùng mode find_pass (cis_marked) với allowed_rc=[0, 1].')
    elif has_custom_pf:
        suggested_mode = 'find_pass'
        suggested_allowed_rc = [0, 1]
        suggested_evaluation = {
            'mode': 'find_pass',
            'match_style': 'auto',
            'pass_marker': 'PASS',
            'fail_marker': 'FAIL',
            'conflict_policy': 'fail_wins',
            'missing_policy': 'error',
        }
        hints.append('Flow Bước 3 (Find "PASS"): Phát hiện script custom tự in PASS/FAIL → dùng mode find_pass (auto, fail_wins).')
    elif re.search(r'\bexit\s+0\b', body) and re.search(r'\bexit\s+1\b', body):
        suggested_mode = 'exit_contract'
        suggested_allowed_rc = [0, 1, 2]
        suggested_evaluation = {'mode': 'exit_contract'}
        hints.append('Phát hiện script tự trả exit 0 / exit 1 → khuyến nghị mode exit_contract (0=PASS, 1=FAIL, 2=PENDING).')
    elif detect_package_probe(body):
        pkg = detect_package_probe(body)
        suggested_mode = 'no_output'
        suggested_allowed_rc = [0, 1]
        suggested_evaluation = {
            'mode': 'no_output',
            'label': f'No {pkg} package should be returned',
        }
        hints.append(
            f'Flow Bước 1 (No ... should be returned): Phát hiện kiểm tra gói "{pkg}" bằng dpkg-query với allowed_rc=[0, 1]. '
            f'Nếu muốn gói ĐÃ CÀI thì chuyển sang Bước 2 (Find output) với op="include" hoặc op="rc_equals"=0.'
        )
    elif re.search(r'\bsystemctl\s+(?:is-enabled|is-active|show)\b', body):
        suggested_mode = 'find_output'
        suggested_allowed_rc = [0, 1, 3, 4]
        suggested_evaluation = {
            'mode': 'find_output',
            'combinator': 'all',
            'rules': [{'op': 'exact', 'value': 'enabled', 'normalization': 'trim'}],
        }
        hints.append('Flow Bước 2 (Find output): Phát hiện systemctl → đặt allowed_rc=[0, 1, 3, 4] để tìm đúng trạng thái mong đợi.')
    elif re.search(r'\bstat\b', body):
        suggested_mode = 'find_output'
        suggested_allowed_rc = [0]
        suggested_evaluation = {
            'mode': 'find_output',
            'combinator': 'all',
            'rules': [{'op': 'file_mode', 'max_mode': '0644', 'uid': 0, 'gid': 0}],
        }
        hints.append('Flow Bước 2 (Find output): Phát hiện lệnh stat → khuyến nghị op="file_mode" để kiểm tra bitmask quyền và UID/GID.')
    elif re.search(r'\bsysctl\b|\bsshd\s+-T\b|\bufw\s+status\b|\bfindmnt\b', body):
        suggested_mode = 'find_output'
        suggested_allowed_rc = [0, 1] if re.search(r'\]\s*&&\s*(?:printf|echo)\b|\bgrep\b', body) else [0]
        suggested_evaluation = {
            'mode': 'find_output',
            'combinator': 'all',
            'rules': [{'op': 'regex', 'value': r'^\S+\s*=\s*0$'}],
        }
        hints.append('Flow Bước 2 (Find output): Lệnh trả về nhiều dòng cấu hình → dùng Find output (include/regex) để tìm dòng hợp lý.')
    elif re.search(r'\]\s*&&\s*(?:printf|echo)\b', body):
        suggested_mode = 'find_output'
        suggested_allowed_rc = [0, 1]
        suggested_evaluation = {
            'mode': 'find_output',
            'combinator': 'all',
            'rules': [{'op': 'include', 'value': '', 'normalization': 'collapse'}],
        }
        hints.append(
            'Flow Bước 2 (Find output): Script CIS kết thúc bằng "[ ... ] && printf/echo" sẽ trả rc=1 khi không có dữ liệu → '
            'đã gợi ý allowed_rc=[0, 1] để tránh báo ERROR oan.'
        )
    elif re.search(r'\bgrep\b|\bfind\b', body):
        suggested_mode = 'no_output'
        suggested_allowed_rc = [0, 1]
        suggested_evaluation = {
            'mode': 'no_output',
            'label': 'Nothing should be returned',
        }
        hints.append('Flow Bước 1 (No ... should be returned): Lệnh grep/find tìm vi phạm → nếu không có vi phạm thì stdout rỗng (allowed_rc=[0, 1]). Nếu cần tìm chuỗi hợp lý hãy chuyển sang Bước 2 (Find output).')
    else:
        hints.append('Chọn theo flow: (1) No ... should be returned → (2) Find output → (3) Find "PASS", rồi kiểm thử bằng 2 mẫu PASS & FAIL.')

    return {
        'suggested_mode': suggested_mode,
        'suggested_allowed_rc': suggested_allowed_rc,
        'suggested_evaluation': suggested_evaluation,
        'hints': hints,
    }


def analyze_remediation_steps(
    remediation_codes: list[str],
    audit_steps_spec: list[dict[str, Any]],
    audit_codes: list[str],
) -> dict[str, Any]:
    """Inspect remediation scripts for placeholders, interactivity, risk, and branch mismatches."""
    errors: list[str] = []
    warnings: list[str] = []
    risk_reasons: list[str] = []

    combined_remediation = '\n'.join(_strip_comments(code) for code in remediation_codes)

    for idx, code in enumerate(remediation_codes, start=1):
        placeholders = detect_placeholders(code)
        if placeholders:
            errors.append(
                f'Remediation bước {idx}: còn placeholder chưa điền giá trị thật: {", ".join(placeholders)}'
            )
        body = _strip_comments(code)
        for match in _APT_ACTION_RE.finditer(body):
            args_str = match.group(1)
            try:
                tokens = shlex.split(args_str)
            except ValueError:
                tokens = args_str.split()
            subcmd = next((t for t in tokens if not t.startswith('-')), '')
            if subcmd in ('install', 'remove', 'purge', 'upgrade', 'dist-upgrade', 'autoremove'):
                has_yes = any(t in ('-y', '--yes', '--assume-yes') or (t.startswith('-') and not t.startswith('--') and 'y' in t) for t in tokens)
                if not has_yes:
                    warnings.append(
                        f'Remediation bước {idx}: lệnh apt "{subcmd}" thiếu cờ -y (chạy tự động sẽ treo chờ xác nhận). Hãy thêm -y.'
                    )
        for pattern, reason in _HIGH_RISK_PATTERNS:
            if pattern.search(body) and reason not in risk_reasons:
                risk_reasons.append(reason)

    # Check general Audit <-> Remediation branch consistency for package/service controls
    for idx, (step_spec, audit_code) in enumerate(zip(audit_steps_spec, audit_codes), start=1):
        pkg = detect_package_probe(audit_code)
        if not pkg:
            continue
        ev = step_spec.get('evaluation', {})
        mode = ev.get('mode')
        rules = ev.get('rules', []) if mode in ('match_rules', 'find_output') else []
        expects_absent = (mode == 'no_output') or any(
            (r.get('op') == 'empty') or (r.get('op') == 'rc_equals' and int(r.get('value', -1)) == 1)
            for r in rules
        )
        expects_present = any(
            (r.get('op') == 'rc_equals' and int(r.get('value', -1)) == 0)
            or (r.get('op') == 'include' and pkg in str(r.get('value', '')))
            for r in rules
        )
        esc_pkg = re.escape(pkg)
        has_purge = bool(re.search(rf'\bapt(?:-get)?\b[^\n]*\b(?:purge|remove)\b[^\n]*\b{esc_pkg}\b', combined_remediation))
        has_install = bool(re.search(rf'\bapt(?:-get)?\b[^\n]*\binstall\b[^\n]*\b{esc_pkg}\b', combined_remediation))
        has_disable = bool(re.search(rf'\bsystemctl\b[^\n]*\b(?:disable|mask)\b[^\n]*\b{esc_pkg}(?:\.service)?\b', combined_remediation))

        if expects_absent and has_disable and not has_purge:
            errors.append(
                f'Lệch nhánh Audit ↔ Remediation cho gói "{pkg}" (Audit bước {idx}): '
                f'Audit đang kiểm tra gói VẮNG MẶT, nhưng Remediation chỉ disable/mask dịch vụ mà không gỡ gói (apt purge).'
            )
        if expects_absent and has_install:
            errors.append(
                f'Xung đột Audit ↔ Remediation cho gói "{pkg}" (Audit bước {idx}): '
                f'Audit yêu cầu gói vắng mặt nhưng Remediation lại cài đặt gói.'
            )
        if expects_present and has_purge and not has_install:
            errors.append(
                f'Xung đột Audit ↔ Remediation cho gói "{pkg}" (Audit bước {idx}): '
                f'Audit yêu cầu gói đã cài nhưng Remediation lại gỡ gói.'
            )

    suggested_risk = 'high' if risk_reasons else 'low'
    return {
        'errors': errors,
        'warnings': warnings,
        'suggested_risk': suggested_risk,
        'risk_reasons': risk_reasons,
    }


def _validate_allowed_rc(raw: Any, label: str) -> list[int]:
    if raw is None:
        return [0]
    if not isinstance(raw, list) or not raw:
        raise ValueError(f'{label}: allowed_rc phải là danh sách mã thoát (0–255).')
    result: list[int] = []
    for item in raw:
        if type(item) is not int or not (0 <= item <= 255):
            raise ValueError(f'{label}: mã thoát trong allowed_rc phải là số nguyên 0–255.')
        if item not in result:
            result.append(item)
    return sorted(result)


def _validate_match_rule(rule: Any, label: str, rule_index: int) -> dict[str, Any]:
    if not isinstance(rule, dict):
        raise ValueError(f'{label}, điều kiện {rule_index}: dữ liệu không hợp lệ.')
    op = rule.get('op')
    if op not in MATCH_OPS:
        raise ValueError(f'{label}, điều kiện {rule_index}: toán tử "{op}" không được hỗ trợ.')

    cleaned: dict[str, Any] = {'op': op}
    if op in ('empty', 'non_empty'):
        return cleaned

    if op in ('exact', 'include', 'exclude'):
        value = rule.get('value')
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f'{label}, điều kiện {rule_index}: "{op}" cần giá trị văn bản khác rỗng.')
        norm = rule.get('normalization', 'trim')
        if norm not in NORMALIZATIONS:
            raise ValueError(f'{label}, điều kiện {rule_index}: kiểu chuẩn hóa "{norm}" không hợp lệ.')
        cleaned['value'] = normalize_newlines(value)
        cleaned['normalization'] = norm
        return cleaned

    if op in ('regex', 'not_regex'):
        value = rule.get('value')
        if not isinstance(value, str) or not value:
            raise ValueError(f'{label}, điều kiện {rule_index}: "{op}" cần biểu thức regex.')
        try:
            re.compile(value, re.M)
        except re.error as exc:
            raise ValueError(f'{label}, điều kiện {rule_index}: regex không hợp lệ ({exc}).') from exc
        cleaned['value'] = value
        return cleaned

    if op == 'rc_equals':
        value = rule.get('value')
        if isinstance(value, str) and value.strip().isdigit():
            value = int(value.strip())
        if type(value) is not int or not (0 <= value <= 255):
            raise ValueError(f'{label}, điều kiện {rule_index}: rc_equals cần số nguyên 0–255.')
        cleaned['value'] = value
        return cleaned

    if op == 'numeric_range':
        min_val = rule.get('min')
        max_val = rule.get('max')
        if min_val in ('', None):
            min_val = None
        else:
            min_val = float(min_val)
        if max_val in ('', None):
            max_val = None
        else:
            max_val = float(max_val)
        if min_val is None and max_val is None:
            raise ValueError(f'{label}, điều kiện {rule_index}: numeric_range cần ít nhất min hoặc max.')
        if min_val is not None and max_val is not None and min_val > max_val:
            raise ValueError(f'{label}, điều kiện {rule_index}: min không được lớn hơn max.')
        pattern = rule.get('pattern') or ''
        if pattern:
            try:
                re.compile(pattern, re.M)
            except re.error as exc:
                raise ValueError(f'{label}, điều kiện {rule_index}: regex trích số không hợp lệ ({exc}).') from exc
            cleaned['pattern'] = pattern
        if min_val is not None:
            cleaned['min'] = int(min_val) if min_val.is_integer() else min_val
        if max_val is not None:
            cleaned['max'] = int(max_val) if max_val.is_integer() else max_val
        return cleaned

    if op == 'file_mode':
        max_mode = str(rule.get('max_mode', '')).strip()
        if not re.fullmatch(r'0?[0-7]{3,4}', max_mode):
            raise ValueError(f'{label}, điều kiện {rule_index}: max_mode phải là quyền bát phân hợp lệ (vd: 0644, 0600).')
        cleaned['max_mode'] = max_mode.zfill(4)
        for id_key in ('uid', 'gid'):
            val = rule.get(id_key)
            if val not in ('', None):
                if isinstance(val, str) and val.strip().isdigit():
                    val = int(val.strip())
                if type(val) is not int or val < 0:
                    raise ValueError(f'{label}, điều kiện {rule_index}: {id_key} phải là số nguyên >= 0.')
                cleaned[id_key] = val
        file_type = rule.get('file_type')
        if file_type not in ('', None):
            if file_type not in ('-', 'd'):
                raise ValueError(f'{label}, điều kiện {rule_index}: file_type chỉ nhận "-" (file) hoặc "d" (thư mục).')
            cleaned['file_type'] = file_type
        return cleaned

    raise ValueError(f'{label}, điều kiện {rule_index}: không hỗ trợ toán tử {op}.')


def validate_step_evaluation(raw_exec: Any, raw_eval: Any, label: str, is_manual: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    exec_in = raw_exec if isinstance(raw_exec, dict) else {}
    eval_in = raw_eval if isinstance(raw_eval, dict) else {}

    mode = 'evidence' if is_manual else eval_in.get('mode', 'match_rules')
    if mode not in EVALUATION_MODES:
        raise ValueError(f'{label}: chế độ đánh giá "{mode}" không hợp lệ.')

    allow_stderr = bool(exec_in.get('allow_stderr', False))
    ignores_raw = exec_in.get('stderr_ignore_patterns', [])
    if not isinstance(ignores_raw, list) or any(not isinstance(p, str) for p in ignores_raw):
        raise ValueError(f'{label}: stderr_ignore_patterns phải là danh sách chuỗi.')
    stderr_ignores = [p.strip() for p in ignores_raw if p.strip()]
    for pattern in stderr_ignores:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f'{label}: regex bỏ qua stderr không hợp lệ ({exc}).') from exc

    if mode == 'exit_contract':
        execution = {
            'allowed_rc': [0, 1, 2],
            'allow_stderr': allow_stderr,
            'stderr_ignore_patterns': stderr_ignores,
        }
        evaluation = {'mode': 'exit_contract'}
        return execution, evaluation

    allowed_rc = _validate_allowed_rc(exec_in.get('allowed_rc', [0]), label)
    execution = {
        'allowed_rc': allowed_rc,
        'allow_stderr': allow_stderr,
        'stderr_ignore_patterns': stderr_ignores,
    }

    if mode == 'evidence':
        return execution, {'mode': 'evidence'}

    if mode == 'no_output':
        label_text = str(eval_in.get('label', '')).strip() or 'Nothing should be returned'
        if len(label_text) > 180:
            raise ValueError(f'{label}: nhãn "No ... should be returned" tối đa 180 ký tự.')
        return execution, {'mode': 'no_output', 'label': label_text}

    if mode == 'find_pass':
        match_style = eval_in.get('match_style', 'auto')
        if match_style not in FIND_PASS_STYLES:
            raise ValueError(f'{label}: match_style của find_pass chỉ nhận auto, cis_marked hoặc custom_text.')
        pass_marker = str(eval_in.get('pass_marker', 'PASS')).strip() or 'PASS'
        fail_marker = str(eval_in.get('fail_marker', 'FAIL')).strip() or 'FAIL'
        if match_style == 'custom_text' and pass_marker.lower() == fail_marker.lower():
            raise ValueError(f'{label}: pass_marker và fail_marker phải khác nhau.')
        conflict_policy = eval_in.get('conflict_policy', 'fail_wins')
        if conflict_policy not in CONFLICT_POLICIES:
            raise ValueError(f'{label}: conflict_policy chỉ nhận fail_wins hoặc strict_error.')
        missing_policy = eval_in.get('missing_policy', 'error')
        if missing_policy not in MISSING_POLICIES:
            raise ValueError(f'{label}: missing_policy chỉ nhận error hoặc fail.')
        return execution, {
            'mode': 'find_pass',
            'match_style': match_style,
            'pass_marker': pass_marker,
            'fail_marker': fail_marker,
            'conflict_policy': conflict_policy,
            'missing_policy': missing_policy,
        }

    if mode == 'cis_verdict':
        style = eval_in.get('style', 'marked')
        if style not in ('marked', 'plain'):
            raise ValueError(f'{label}: định dạng cis_verdict chỉ nhận "marked" hoặc "plain".')
        return execution, {'mode': 'cis_verdict', 'style': style}

    # find_output or match_rules
    combinator = eval_in.get('combinator', 'all')
    if combinator not in COMBINATORS:
        raise ValueError(f'{label}: combinator phải là "all" (AND) hoặc "any" (OR).')
    raw_rules = eval_in.get('rules')
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError(f'{label}: chế độ {mode} cần ít nhất 1 điều kiện tìm/so khớp.')
    rules = [_validate_match_rule(item, label, i) for i, item in enumerate(raw_rules, start=1)]

    # Guard: if any rule expects rc_equals=X, make sure X is in allowed_rc
    for rule in rules:
        if rule['op'] == 'rc_equals' and rule['value'] not in allowed_rc:
            raise ValueError(
                f'{label}: điều kiện rc_equals={rule["value"]} nhưng {rule["value"]} chưa có trong allowed_rc={allowed_rc}.'
            )

    return execution, {'mode': mode, 'combinator': combinator, 'rules': rules}


def describe_evaluation(execution: dict[str, Any], evaluation: dict[str, Any]) -> str:
    mode = evaluation['mode']
    if mode == 'evidence':
        return f"Thu minh chứng (allowed_rc={execution['allowed_rc']})"
    if mode == 'no_output':
        label = evaluation.get('label') or 'Nothing should be returned'
        return f"{label} [stdout rỗng, allowed_rc={execution['allowed_rc']}]"
    if mode == 'find_pass':
        style = evaluation.get('match_style', 'auto')
        p_mark = evaluation.get('pass_marker', 'PASS')
        f_mark = evaluation.get('fail_marker', 'FAIL')
        if style == 'cis_marked':
            desc = 'Find "** PASS **" / "** FAIL **"'
        elif style == 'custom_text':
            desc = f'Find {p_mark!r} / {f_mark!r}'
        else:
            desc = 'Find "PASS" / "FAIL" (auto)'
        return f"{desc} [{evaluation.get('conflict_policy', 'fail_wins')}, allowed_rc={execution['allowed_rc']}]"
    if mode == 'exit_contract':
        return 'Exit contract (0=PASS, 1=FAIL, 2=PENDING)'
    if mode == 'cis_verdict':
        marker = '** PASS **' if evaluation.get('style') == 'marked' else 'PASS'
        return f"Kết luận CIS ({marker}, allowed_rc={execution['allowed_rc']})"
    parts = []
    for r in evaluation.get('rules', []):
        op = r['op']
        if op == 'empty':
            parts.append('stdout rỗng')
        elif op == 'non_empty':
            parts.append('stdout không rỗng')
        elif op == 'rc_equals':
            parts.append(f"rc == {r['value']}")
        elif op == 'numeric_range':
            lo = r.get('min', '-∞')
            hi = r.get('max', '+∞')
            parts.append(f"số trong [{lo}, {hi}]")
        elif op == 'file_mode':
            extra = []
            if 'uid' in r:
                extra.append(f"uid={r['uid']}")
            if 'gid' in r:
                extra.append(f"gid={r['gid']}")
            if 'file_type' in r:
                extra.append(f"type={r['file_type']}")
            suffix = (' & ' + ', '.join(extra)) if extra else ''
            parts.append(f"mode <= {r['max_mode']}{suffix}")
        else:
            parts.append(f"{op}({r['value']!r})")
    joiner = ' AND ' if evaluation.get('combinator', 'all') == 'all' else ' OR '
    prefix = 'Find output: ' if mode == 'find_output' else ''
    return f"{prefix}{joiner.join(parts)} [allowed_rc={execution['allowed_rc']}]"


def _filter_stderr(stderr: str, ignore_patterns: list[str]) -> str:
    remaining = []
    compiled = [re.compile(p) for p in ignore_patterns]
    for line in normalize_newlines(stderr).splitlines():
        text = line.strip()
        if not text:
            continue
        if any(ign in text for ign in DEFAULT_STDERR_IGNORES):
            continue
        if any(pat.search(text) for pat in compiled):
            continue
        remaining.append(line)
    return '\n'.join(remaining)


def _evaluate_single_rule(rule: dict[str, Any], rc: int, stdout: str) -> tuple[bool, str]:
    op = rule['op']
    if op == 'empty':
        ok = stdout.strip() == ''
        return ok, 'stdout rỗng' if ok else f'stdout không rỗng ({len(stdout.strip())} ký tự)'
    if op == 'non_empty':
        ok = stdout.strip() != ''
        return ok, 'stdout có dữ liệu' if ok else 'stdout bị rỗng'
    if op == 'rc_equals':
        expected = int(rule['value'])
        ok = rc == expected
        return ok, f'rc={rc} == {expected}' if ok else f'rc={rc} != {expected}'
    if op in ('exact', 'include', 'exclude'):
        norm = rule.get('normalization', 'trim')
        actual = normalize_text(stdout, norm)
        target = normalize_text(rule['value'], norm)
        if op == 'exact':
            ok = actual == target
            return ok, 'khớp chính xác' if ok else f'khác giá trị mong đợi ({actual!r} != {target!r})'
        if op == 'include':
            ok = target in actual
            if ok:
                matched_line = next((ln.strip() for ln in actual.splitlines() if target in ln), target)
                return True, f'tìm thấy dòng: {matched_line[:120]!r}'
            return False, f'không tìm thấy {target!r}'
        ok = target not in actual
        return ok, f'không chứa {target!r}' if ok else f'có chứa chuỗi cấm {target!r}'
    if op == 'regex':
        m = re.search(rule['value'], normalize_newlines(stdout), re.M)
        if m:
            line = next((ln.strip() for ln in normalize_newlines(stdout).splitlines() if re.search(rule['value'], ln)), m.group(0))
            return True, f'tìm thấy dòng khớp regex: {line[:120]!r}'
        return False, f'không tìm thấy dòng khớp regex {rule["value"]!r}'
    if op == 'not_regex':
        ok = not bool(re.search(rule['value'], normalize_newlines(stdout), re.M))
        return ok, f'không khớp regex cấm {rule["value"]!r}' if ok else f'bị khớp regex cấm {rule["value"]!r}'
    if op == 'numeric_range':
        text = normalize_newlines(stdout)
        pattern = rule.get('pattern')
        if pattern:
            match = re.search(pattern, text, re.M)
            if not match:
                raise MeasurementError(f'Không tìm thấy số khớp regex {pattern!r} trong stdout.')
            raw_num = match.group(1) if match.lastindex else match.group(0)
        else:
            match = re.search(r'-?\d+(?:\.\d+)?', text)
            if not match:
                raise MeasurementError('Không phân tích được giá trị số từ stdout.')
            raw_num = match.group(0)
        try:
            num = float(raw_num)
        except ValueError as exc:
            raise MeasurementError(f'Giá trị "{raw_num}" không phải số hợp lệ.') from exc
        lo = rule.get('min')
        hi = rule.get('max')
        ok = (lo is None or num >= lo) and (hi is None or num <= hi)
        return ok, f'giá trị {raw_num} trong khoảng [{lo}, {hi}]' if ok else f'giá trị {raw_num} ngoài khoảng [{lo}, {hi}]'
    if op == 'file_mode':
        text = normalize_newlines(stdout).strip()
        m_gnu = _GNU_STAT_RE.search(text)
        m_compact = _COMPACT_STAT_RE.match(text) if not m_gnu else None
        if m_gnu:
            mode_str, ftype, uid_s, gid_s = m_gnu.groups()
        elif m_compact:
            mode_str, uid_s, gid_s, ftype_opt = m_compact.groups()
            ftype = '-' if ftype_opt in (None, 'f', '-') else ftype_opt
        else:
            raise MeasurementError(
                'Không phân tích được output stat (hỗ trợ output GNU stat hoặc "stat -Lc \'%a %u %g\'").'
            )
        actual_mode = int(mode_str, 8)
        max_mode = int(rule['max_mode'], 8)
        uid = int(uid_s)
        gid = int(gid_s)
        checks = []
        mode_ok = (actual_mode & ~max_mode) == 0
        checks.append((mode_ok, f'mode={mode_str} <= {rule["max_mode"]}'))
        if 'uid' in rule:
            checks.append((uid == rule['uid'], f'uid={uid} (mong đợi {rule["uid"]})'))
        if 'gid' in rule:
            checks.append((gid == rule['gid'], f'gid={gid} (mong đợi {rule["gid"]})'))
        if 'file_type' in rule:
            checks.append((ftype == rule['file_type'], f'type={ftype} (mong đợi {rule["file_type"]})'))
        ok = all(item[0] for item in checks)
        detail = ', '.join(item[1] for item in checks)
        return ok, detail
    raise MeasurementError(f'Toán tử không được hỗ trợ: {op}')


def _marker_regex(marker: str) -> re.Pattern[str]:
    escaped = re.escape(marker)
    if re.fullmatch(r'[A-Za-z0-9_]+', marker):
        return re.compile(rf'(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])', re.I)
    return re.compile(escaped)


def _scan_find_pass(stdout: str, evaluation: dict[str, Any]) -> tuple[list[str], list[str]]:
    text = normalize_newlines(stdout)
    style = evaluation.get('match_style', 'auto')
    pass_hits: list[str] = []
    fail_hits: list[str] = []

    if style == 'cis_marked':
        pat = re.compile(r'^\s*\*{2,3}\s+(PASS|FAIL)\s+\*{2,3}\s*$', re.I)
        for line in text.splitlines():
            m = pat.match(line)
            if m:
                (pass_hits if m.group(1).upper() == 'PASS' else fail_hits).append(line.strip())
        return pass_hits, fail_hits

    if style == 'custom_text':
        p_re = _marker_regex(evaluation.get('pass_marker', 'PASS'))
        f_re = _marker_regex(evaluation.get('fail_marker', 'FAIL'))
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            if f_re.search(s):
                fail_hits.append(s)
            if p_re.search(s):
                pass_hits.append(s)
        return pass_hits, fail_hits

    # auto: safe verdict recognition (matches ** PASS **, [PASS] ..., PASS, PASS: ..., Status: PASS; never matches passwd/password)
    auto_pat = re.compile(
        r'^\s*(?:\*{2,3}\s*(PASS|FAIL)\s*\*{2,3}|\[(PASS|FAIL)\](?:\s+.*)?|(PASS|FAIL)(?:\s*[:|\-—]\s*.*|\s*))$'
        r'|\b(?:audit\s+result|result|status|verdict)\s*[:=-]\s*\[?(PASS|FAIL)\]?\b',
        re.I,
    )
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        m = auto_pat.search(s)
        if m:
            token = next(g for g in m.groups() if g).upper()
            (pass_hits if token == 'PASS' else fail_hits).append(s)
    return pass_hits, fail_hits


def evaluate_step(step_spec: dict[str, Any], rc: int, stdout: str, stderr: str = '') -> dict[str, Any]:
    """Evaluate one audit step using the unified two-layer contract."""
    execution = step_spec['execution']
    evaluation = step_spec['evaluation']
    mode = evaluation['mode']

    filtered_err = _filter_stderr(stderr, execution.get('stderr_ignore_patterns', []))
    if not execution.get('allow_stderr', False) and filtered_err:
        raise MeasurementError(f'Stderr bất thường: {filtered_err[:240]}')

    if mode == 'exit_contract':
        parsed_actual = None
        parsed_expected = None
        lines = [line.strip() for line in normalize_newlines(stdout).splitlines() if line.strip()]
        if lines and lines[-1].startswith('{') and lines[-1].endswith('}'):
            try:
                meta = json.loads(lines[-1])
                if isinstance(meta, dict):
                    parsed_actual = meta.get('actual')
                    parsed_expected = meta.get('expected')
            except json.JSONDecodeError:
                pass
        if rc == 0:
            status = 'PASS'
        elif rc == 1:
            status = 'FAIL'
        elif rc == 2:
            status = 'PENDING'
        else:
            raise MeasurementError(f'exit_contract chỉ nhận rc 0/1/2, nhưng nhận rc={rc}.')
        return {
            'status': status,
            'actual': str(parsed_actual) if parsed_actual is not None else (stdout.strip()[:200] or f'rc={rc}'),
            'expected': str(parsed_expected) if parsed_expected is not None else 'rc=0 (PASS)',
            'rule_results': [{'op': 'exit_contract', 'ok': status == 'PASS', 'detail': f'rc={rc} -> {status}'}],
        }

    allowed_rc = execution.get('allowed_rc', [0])
    if rc not in allowed_rc:
        raise MeasurementError(f'Mã thoát rc={rc} không nằm trong allowed_rc={allowed_rc}.')

    if mode == 'evidence':
        return {
            'status': 'EVIDENCE',
            'actual': stdout.strip()[:240] or '(rỗng)',
            'expected': 'Thu thập minh chứng',
            'rule_results': [{'op': 'evidence', 'ok': True, 'detail': f'rc={rc}, {len(stdout)} bytes'}],
        }

    if mode == 'no_output':
        stripped = stdout.strip()
        label = evaluation.get('label') or 'Nothing should be returned'
        ok = stripped == ''
        first_line = stripped.splitlines()[0][:180] if stripped else '(rỗng)'
        return {
            'status': 'PASS' if ok else 'FAIL',
            'actual': f'Nothing returned (rc={rc})' if ok else f'Returned: {first_line}',
            'expected': label,
            'rule_results': [{
                'op': 'no_output',
                'ok': ok,
                'detail': 'stdout rỗng (đạt yêu cầu)' if ok else f'có output trả về: {first_line!r}',
            }],
        }

    if mode == 'find_pass':
        pass_hits, fail_hits = _scan_find_pass(stdout, evaluation)
        conflict_policy = evaluation.get('conflict_policy', 'fail_wins')
        missing_policy = evaluation.get('missing_policy', 'error')

        if pass_hits and fail_hits:
            if conflict_policy == 'strict_error':
                raise MeasurementError(
                    f'Output chứa đồng thời cả PASS ({len(pass_hits)}) và FAIL ({len(fail_hits)}).'
                )
            return {
                'status': 'FAIL',
                'actual': f'FAIL ({len(fail_hits)} FAIL, {len(pass_hits)} PASS): {fail_hits[0][:140]}',
                'expected': describe_evaluation(execution, evaluation),
                'rule_results': [{
                    'op': 'find_pass',
                    'ok': False,
                    'detail': f'fail_wins: tìm thấy {len(fail_hits)} dòng FAIL (vd: {fail_hits[0][:100]!r})',
                }],
            }
        if fail_hits:
            return {
                'status': 'FAIL',
                'actual': fail_hits[0][:180],
                'expected': describe_evaluation(execution, evaluation),
                'rule_results': [{
                    'op': 'find_pass',
                    'ok': False,
                    'detail': f'tìm thấy FAIL: {fail_hits[0][:120]!r}',
                }],
            }
        if pass_hits:
            return {
                'status': 'PASS',
                'actual': pass_hits[0][:180],
                'expected': describe_evaluation(execution, evaluation),
                'rule_results': [{
                    'op': 'find_pass',
                    'ok': True,
                    'detail': f'tìm thấy PASS: {pass_hits[0][:120]!r}',
                }],
            }
        if missing_policy == 'fail':
            return {
                'status': 'FAIL',
                'actual': stdout.strip().splitlines()[0][:180] if stdout.strip() else f'(rỗng, rc={rc})',
                'expected': describe_evaluation(execution, evaluation),
                'rule_results': [{
                    'op': 'find_pass',
                    'ok': False,
                    'detail': 'không tìm thấy dấu hiệu PASS trong output',
                }],
            }
        raise MeasurementError('Không tìm thấy dòng kết luận PASS hoặc FAIL hợp lệ trong stdout.')

    if mode == 'cis_verdict':
        style = evaluation.get('style', 'marked')
        if style == 'marked':
            pattern = re.compile(r'^\s*\*{2,3}\s+(PASS|FAIL)\s+\*{2,3}\s*$', re.M)
        else:
            pattern = re.compile(r'^\s*(PASS|FAIL)\s*$', re.M)
        verdicts = set(pattern.findall(normalize_newlines(stdout)))
        if not verdicts:
            raise MeasurementError(f'Không tìm thấy dòng kết luận CIS ({style}) trong stdout.')
        if verdicts == {'PASS', 'FAIL'}:
            raise MeasurementError('Output mơ hồ: xuất hiện đồng thời cả PASS và FAIL.')
        verdict = next(iter(verdicts))
        return {
            'status': verdict,
            'actual': f'Verdict={verdict} (rc={rc})',
            'expected': '** PASS **' if style == 'marked' else 'PASS',
            'rule_results': [{'op': 'cis_verdict', 'ok': verdict == 'PASS', 'detail': f'Tìm thấy {verdict}'}],
        }

    # find_output or match_rules
    results = []
    for rule in evaluation['rules']:
        ok, detail = _evaluate_single_rule(rule, rc, stdout)
        results.append({'op': rule['op'], 'ok': ok, 'detail': detail})
    combinator = evaluation.get('combinator', 'all')
    passed = all(r['ok'] for r in results) if combinator == 'all' else any(r['ok'] for r in results)
    matched_summary = next((r['detail'] for r in results if r['ok']), None)
    if passed and matched_summary:
        summary_actual = matched_summary[:180]
    else:
        summary_actual = stdout.strip().splitlines()[0][:180] if stdout.strip() else f'(rỗng, rc={rc})'
    return {
        'status': 'PASS' if passed else 'FAIL',
        'actual': summary_actual,
        'expected': describe_evaluation(execution, evaluation),
        'rule_results': results,
    }


def aggregate_audit_steps(control_type: str, step_outcomes: list[dict[str, Any]]) -> str:
    if any(item['status'] == 'ERROR' for item in step_outcomes):
        return 'ERROR'
    if control_type == 'Manual':
        return 'PENDING'
    deciding = [item['status'] for item in step_outcomes if item['status'] != 'EVIDENCE']
    if not deciding:
        return 'ERROR'
    if 'FAIL' in deciding:
        return 'FAIL'
    if 'PENDING' in deciding:
        return 'PENDING'
    return 'PASS'


def build_control(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes], list[str]]:
    """Validate draft control payload and return (spec, files_map, warnings)."""
    if not isinstance(data, dict):
        raise ValueError('Dữ liệu chỉ tiêu không hợp lệ.')

    rule_id = str(data.get('id', '')).strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', rule_id) or len(rule_id) > 50:
        raise ValueError('Mã chỉ tiêu phải gồm các nhóm chữ số phân cách bằng dấu chấm (vd: 1.1.1.2).')
    if rule_id in BUILTIN_RULE_IDS:
        raise ValueError(
            f'Mã {rule_id} thuộc 28 chỉ tiêu có sẵn trên nhánh main. '
            f'Hãy chọn mã chỉ tiêu mới để tránh trùng ID báo cáo.'
        )

    member = str(data.get('member', '')).strip()
    if member not in MEMBERS:
        raise ValueError('Chọn nhóm thành viên hợp lệ (member1–member4).')

    control_type = str(data.get('type', '')).strip()
    if control_type not in CONTROL_TYPES:
        raise ValueError('Chọn loại chỉ tiêu hợp lệ (Automated hoặc Manual).')
    is_manual = control_type == 'Manual'

    title = str(data.get('title', '')).strip()
    if not title or len(title) > 240:
        raise ValueError('Nhập tên/tiêu đề chỉ tiêu (tối đa 240 ký tự).')

    profiles = data.get('profiles', [])
    if not isinstance(profiles, list) or any(p not in PROFILES for p in profiles):
        raise ValueError('Hồ sơ CIS không hợp lệ.')
    profiles = [p for p in PROFILES if p in profiles]

    description = str(data.get('description', '')).strip()
    manual_criteria = str(data.get('manual_criteria', '')).strip()
    if is_manual and not manual_criteria:
        raise ValueError('Chỉ tiêu Manual cần nhập tiêu chí đánh giá thủ công.')

    raw_audit = data.get('audit')
    if not isinstance(raw_audit, list) or not (1 <= len(raw_audit) <= 20):
        raise ValueError('Audit cần từ 1 đến 20 bước.')

    files: dict[str, bytes] = {}
    audit_steps_spec: list[dict[str, Any]] = []
    audit_codes: list[str] = []

    for index, entry in enumerate(raw_audit, start=1):
        label = f'Audit bước {index}'
        if not isinstance(entry, dict):
            raise ValueError(f'{label}: dữ liệu không hợp lệ.')
        code = sanitize_bash_code(str(entry.get('code', '')))
        validate_bash_syntax(code, label)
        timeout = entry.get('timeout', 30)
        if type(timeout) is not int or not (1 <= timeout <= 300):
            raise ValueError(f'{label}: timeout phải từ 1 đến 300 giây.')
        execution, evaluation = validate_step_evaluation(
            entry.get('execution'), entry.get('evaluation'), label, is_manual
        )
        filename = f'{index:02d}-audit.sh'
        payload = (code.rstrip('\n') + '\n').encode('utf-8')
        files[filename] = payload
        audit_codes.append(code)
        audit_steps_spec.append({
            'file': filename,
            'sha256': hashlib.sha256(payload).hexdigest(),
            'timeout': timeout,
            'execution': execution,
            'evaluation': evaluation,
        })

    if not is_manual and all(step['evaluation']['mode'] == 'evidence' for step in audit_steps_spec):
        raise ValueError('Chỉ tiêu Automated cần ít nhất 1 bước có chế độ đánh giá PASS/FAIL (không thể toàn bộ là evidence).')

    warnings: list[str] = []
    remediation_spec: dict[str, Any]
    if is_manual:
        raw_rem = data.get('remediation') or {}
        if isinstance(raw_rem, dict) and raw_rem.get('steps'):
            raise ValueError('Chỉ tiêu Manual không có bước Remediation tự động.')
        remediation_spec = {
            'enabled': False,
            'risk': 'low',
            'requires_approval': False,
            'steps': [],
            'rollback_notes': '',
        }
    else:
        raw_rem = data.get('remediation')
        if not isinstance(raw_rem, dict):
            raise ValueError('Thiếu cấu hình remediation cho chỉ tiêu Automated.')
        enabled = bool(raw_rem.get('enabled', True))
        risk = str(raw_rem.get('risk', 'low')).strip()
        if risk not in RISKS:
            raise ValueError('Mức rủi ro remediation phải là low, medium hoặc high.')
        requires_approval = bool(raw_rem.get('requires_approval', risk == 'high'))
        rollback_notes = str(raw_rem.get('rollback_notes', '')).strip()
        raw_rem_steps = raw_rem.get('steps', [])
        if enabled:
            if not isinstance(raw_rem_steps, list) or not (1 <= len(raw_rem_steps) <= 20):
                raise ValueError('Remediation đang bật nên cần từ 1 đến 20 bước Bash.')
        else:
            if not isinstance(raw_rem_steps, list):
                raise ValueError('Danh sách bước remediation không hợp lệ.')
            raw_rem_steps = []

        rem_steps_spec: list[dict[str, Any]] = []
        rem_codes: list[str] = []
        for index, entry in enumerate(raw_rem_steps, start=1):
            label = f'Remediation bước {index}'
            if not isinstance(entry, dict):
                raise ValueError(f'{label}: dữ liệu không hợp lệ.')
            code = sanitize_bash_code(str(entry.get('code', '')))
            validate_bash_syntax(code, label)
            timeout = entry.get('timeout', 120)
            if type(timeout) is not int or not (1 <= timeout <= 600):
                raise ValueError(f'{label}: timeout phải từ 1 đến 600 giây.')
            rem_allowed_rc = _validate_allowed_rc(entry.get('allowed_rc', [0]), label)
            filename = f'{index:02d}-remediate.sh'
            payload = (code.rstrip('\n') + '\n').encode('utf-8')
            files[filename] = payload
            rem_codes.append(code)
            rem_steps_spec.append({
                'file': filename,
                'sha256': hashlib.sha256(payload).hexdigest(),
                'timeout': timeout,
                'allowed_rc': rem_allowed_rc,
                'non_interactive': True,
            })

        if enabled:
            analysis = analyze_remediation_steps(rem_codes, audit_steps_spec, audit_codes)
            if analysis['errors']:
                raise ValueError(' | '.join(analysis['errors']))
            warnings.extend(analysis['warnings'])
            if analysis['suggested_risk'] == 'high' and risk != 'high':
                warnings.append(
                    'Phát hiện thao tác rủi ro cao (' + '; '.join(analysis['risk_reasons'])
                    + '). Khuyến nghị chọn risk="high", bật requires_approval và ghi rollback_notes.'
                )
            if risk == 'high' and not rollback_notes:
                warnings.append('Chỉ tiêu rủi ro cao (high) nên có ghi chú phương án rollback.')

        remediation_spec = {
            'enabled': enabled,
            'risk': risk,
            'requires_approval': requires_approval,
            'steps': rem_steps_spec,
            'rollback_notes': rollback_notes,
        }

    expected_summary = (
        manual_criteria
        if is_manual
        else ' | '.join(
            f"Bước {i}: {describe_evaluation(s['execution'], s['evaluation'])}"
            for i, s in enumerate(audit_steps_spec, start=1)
        )
    )

    spec = {
        'schema_version': SCHEMA_VERSION,
        'id': rule_id,
        'member': member,
        'type': control_type,
        'title': title,
        'profiles': profiles,
        'benchmark_version': '2.0.0',
        'description': description,
        'expected_summary': expected_summary,
        'manual_criteria': manual_criteria if is_manual else '',
        'audit': {'steps': audit_steps_spec},
        'remediation': remediation_spec,
    }
    files['spec.json'] = json_bytes(spec)
    return spec, files, warnings


def _validate_sample(sample: Any, label: str) -> dict[str, Any]:
    if not isinstance(sample, dict):
        raise ValueError(f'{label}: mẫu kiểm thử không hợp lệ.')
    rc = sample.get('rc', 0)
    if isinstance(rc, str) and rc.strip().isdigit():
        rc = int(rc.strip())
    if type(rc) is not int or not (0 <= rc <= 255):
        raise ValueError(f'{label}: mã thoát mẫu phải là số nguyên 0–255.')
    stdout = sample.get('stdout', '')
    stderr = sample.get('stderr', '')
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise ValueError(f'{label}: stdout/stderr mẫu phải là văn bản.')
    return {'rc': rc, 'stdout': stdout, 'stderr': stderr}


def preview_control(data: dict[str, Any]) -> dict[str, Any]:
    """Validate draft, analyze remediation, and evaluate PASS/FAIL samples."""
    spec, _files, warnings = build_control(data)
    is_manual = spec['type'] == 'Manual'
    step_previews = []
    sample_errors = []

    for index, (step_spec, raw_entry) in enumerate(zip(spec['audit']['steps'], data['audit']), start=1):
        mode = step_spec['evaluation']['mode']
        info: dict[str, Any] = {
            'step': index,
            'mode': mode,
            'expected': describe_evaluation(step_spec['execution'], step_spec['evaluation']),
            'samples': {},
        }
        for key, wanted in (('pass_sample', 'PASS'), ('fail_sample', 'FAIL')):
            raw_sample = raw_entry.get(key)
            if raw_sample is None or raw_sample == {}:
                continue
            sample = _validate_sample(raw_sample, f'Audit bước {index} ({key})')
            try:
                outcome = evaluate_step(step_spec, sample['rc'], sample['stdout'], sample['stderr'])
                verdict = outcome['status']
                ok = (verdict == 'EVIDENCE') if (is_manual or mode == 'evidence') else (verdict == wanted)
                info['samples'][key] = {
                    'verdict': verdict,
                    'expected_verdict': 'EVIDENCE' if (is_manual or mode == 'evidence') else wanted,
                    'ok': ok,
                    'actual': outcome['actual'],
                    'rule_results': outcome['rule_results'],
                }
                if not ok:
                    sample_errors.append(
                        f'Audit bước {index} ({key}): mong đợi ra {wanted} nhưng bộ luật lại đánh giá ra {verdict}.'
                    )
            except MeasurementError as exc:
                info['samples'][key] = {
                    'verdict': 'ERROR',
                    'expected_verdict': 'EVIDENCE' if (is_manual or mode == 'evidence') else wanted,
                    'ok': False,
                    'detail': str(exc),
                }
                sample_errors.append(f'Audit bước {index} ({key}): lỗi đo (ERROR) — {exc}')
        step_previews.append(info)

    return {
        'id': spec['id'],
        'type': spec['type'],
        'expected_summary': spec['expected_summary'],
        'audit': step_previews,
        'remediation_steps': len(spec['remediation']['steps']),
        'warnings': warnings,
        'sample_errors': sample_errors,
        'ready_to_save': len(sample_errors) == 0,
    }


def custom_controls_root(repo_root: Path) -> Path:
    return repo_root.resolve() / 'controls' / 'custom'


def manifest_path(repo_root: Path) -> Path:
    return custom_controls_root(repo_root) / 'manifest.json'


def load_manifest(repo_root: Path) -> list[dict[str, Any]]:
    path = manifest_path(repo_root)
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding='utf-8'))
    controls = data.get('controls', [])
    return controls if isinstance(controls, list) else []


def load_custom_control(repo_root: Path, rule_id: str) -> dict[str, Any]:
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', rule_id):
        raise ValueError('Mã chỉ tiêu không hợp lệ.')
    folder = custom_controls_root(repo_root) / rule_id
    spec_file = folder / 'spec.json'
    if not spec_file.is_file():
        raise FileNotFoundError(f'Không tìm thấy chỉ tiêu custom {rule_id}.')
    spec = json.loads(spec_file.read_text(encoding='utf-8'))
    audit_entries = []
    for step in spec['audit']['steps']:
        code = (folder / step['file']).read_text(encoding='utf-8')
        audit_entries.append({
            'code': code,
            'timeout': step.get('timeout', 30),
            'execution': step['execution'],
            'evaluation': step['evaluation'],
        })
    rem_entries = []
    for step in spec['remediation'].get('steps', []):
        code = (folder / step['file']).read_text(encoding='utf-8')
        rem_entries.append({
            'code': code,
            'timeout': step.get('timeout', 120),
            'allowed_rc': step.get('allowed_rc', [0]),
        })
    return {
        'id': spec['id'],
        'member': spec['member'],
        'type': spec['type'],
        'title': spec['title'],
        'profiles': spec.get('profiles', []),
        'description': spec.get('description', ''),
        'manual_criteria': spec.get('manual_criteria', ''),
        'audit': audit_entries,
        'remediation': {
            'enabled': spec['remediation'].get('enabled', False),
            'risk': spec['remediation'].get('risk', 'low'),
            'requires_approval': spec['remediation'].get('requires_approval', False),
            'rollback_notes': spec['remediation'].get('rollback_notes', ''),
            'steps': rem_entries,
        },
        'expected_summary': spec.get('expected_summary', ''),
    }


def _rebuild_manifest(base_dir: Path) -> dict[str, Any]:
    items = []
    if base_dir.is_dir():
        for spec_file in sorted(base_dir.glob('*/spec.json')):
            spec = json.loads(spec_file.read_text(encoding='utf-8'))
            items.append({
                'id': spec['id'],
                'member': spec['member'],
                'type': spec['type'],
                'title': spec['title'],
                'profiles': spec.get('profiles', []),
                'expected_summary': spec.get('expected_summary', ''),
                'remediation_enabled': bool(spec.get('remediation', {}).get('enabled', False)),
                'risk': spec.get('remediation', {}).get('risk', 'low'),
                'requires_approval': bool(spec.get('remediation', {}).get('requires_approval', False)),
            })
    items.sort(key=lambda item: tuple(int(part) for part in item['id'].split('.')))
    return {'schema_version': SCHEMA_VERSION, 'controls': items}


def save_custom_control(data: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    """Validate, verify samples, backup previous version if overwriting, and save atomically."""
    preview_result = preview_control(data)
    if preview_result['sample_errors']:
        raise ValueError(
            'Mẫu kiểm thử PASS/FAIL chưa khớp điều kiện đánh giá: '
            + ' | '.join(preview_result['sample_errors'])
        )

    spec, files, warnings = build_control(data)
    root = repo_root.resolve()
    base_dir = custom_controls_root(root)
    base_dir.mkdir(parents=True, exist_ok=True)
    report_dir = root / 'reports'
    report_dir.mkdir(parents=True, exist_ok=True)

    rule_id = spec['id']
    target_dir = base_dir / rule_id
    overwrite = data.get('overwrite') is True

    with (report_dir / '.control-web.lock').open('a', encoding='utf-8') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing = target_dir.exists()
        if existing and not overwrite:
            raise ValueError(f'Chỉ tiêu custom {rule_id} đã tồn tại. Bật "Ghi đè chỉ tiêu đã có" để cập nhật.')

        backup_rel = None
        if existing:
            history_dir = report_dir / 'control-history' / rule_id
            history_dir.mkdir(parents=True, exist_ok=True)
            backup_path = Path(tempfile.mkdtemp(prefix='previous-', dir=history_dir))
            shutil.copytree(target_dir, backup_path / rule_id)
            backup_rel = str(backup_path.relative_to(root))

        # Write to staging directory inside base_dir then swap
        staging_dir = Path(tempfile.mkdtemp(prefix=f'.staging-{rule_id}-', dir=base_dir))
        staging_dir.chmod(0o755)
        try:
            for name, payload in files.items():
                dest = staging_dir / name
                dest.write_bytes(payload)
                if name.endswith('.sh'):
                    dest.chmod(0o755)
            old_holder = None
            if existing:
                old_holder = Path(tempfile.mkdtemp(prefix=f'.old-{rule_id}-', dir=base_dir))
                os.replace(target_dir, old_holder / rule_id)
            try:
                os.replace(staging_dir, target_dir)
            except OSError:
                if old_holder and (old_holder / rule_id).exists():
                    os.replace(old_holder / rule_id, target_dir)
                raise
            finally:
                if old_holder and old_holder.exists():
                    shutil.rmtree(old_holder, ignore_errors=True)
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

        manifest = _rebuild_manifest(base_dir)
        tmp_manifest = base_dir / '.manifest.json.tmp'
        tmp_manifest.write_bytes(json_bytes(manifest))
        os.replace(tmp_manifest, base_dir / 'manifest.json')

    action_msg = f'Đã cập nhật chỉ tiêu custom {rule_id}.' if existing else f'Đã thêm chỉ tiêu custom {rule_id}.'
    return {
        'id': rule_id,
        'message': action_msg,
        'files': [f'controls/custom/{rule_id}/{name}' for name in sorted(files)] + ['controls/custom/manifest.json'],
        'backup': backup_rel,
        'warnings': warnings,
        'expected_summary': spec['expected_summary'],
    }


def delete_custom_control(rule_id: str, repo_root: Path) -> dict[str, Any]:
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', rule_id):
        raise ValueError('Mã chỉ tiêu không hợp lệ.')
    root = repo_root.resolve()
    base_dir = custom_controls_root(root)
    target_dir = base_dir / rule_id
    report_dir = root / 'reports'
    report_dir.mkdir(parents=True, exist_ok=True)

    with (report_dir / '.control-web.lock').open('a', encoding='utf-8') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target_dir.is_dir():
            raise FileNotFoundError(f'Không tìm thấy chỉ tiêu custom {rule_id}.')
        history_dir = report_dir / 'control-history' / rule_id
        history_dir.mkdir(parents=True, exist_ok=True)
        backup_path = Path(tempfile.mkdtemp(prefix='deleted-', dir=history_dir))
        shutil.copytree(target_dir, backup_path / rule_id)
        shutil.rmtree(target_dir)

        manifest = _rebuild_manifest(base_dir)
        tmp_manifest = base_dir / '.manifest.json.tmp'
        tmp_manifest.write_bytes(json_bytes(manifest))
        os.replace(tmp_manifest, base_dir / 'manifest.json')

    return {
        'id': rule_id,
        'message': f'Đã xóa chỉ tiêu custom {rule_id} (đã sao lưu bản cũ).',
        'backup': str(backup_path.relative_to(root)),
    }
