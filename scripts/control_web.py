#!/usr/bin/env python3
"""Local web application for authoring, testing, and saving CIS custom controls on main."""

from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))

from custom_controls import (
    BUILTIN_CONTROLS,
    MATCH_OPS,
    MEMBERS,
    PROFILES,
    delete_custom_control,
    json_bytes,
    load_custom_control,
    load_manifest,
    preview_control,
    save_custom_control,
    suggest_audit_helper,
)

LIMIT = 512 * 1024
ASSETS = {
    '/': ('index.html', 'text/html'),
    '/app.js': ('app.js', 'text/javascript'),
    '/style.css': ('style.css', 'text/css'),
}

TEMPLATES = [
    {
        'key': 'no_output',
        'label': '1. No ... should be returned (gói chưa cài)',
        'draft': {
            'id': '2.1.18',
            'member': 'member2',
            'type': 'Automated',
            'title': 'Ensure snmp services are not in use',
            'profiles': ['Level 1 - Server'],
            'description': 'Flow Bước 1: Không có kết quả nào được trả về thì PASS; có output thì FAIL.',
            'audit': [
                {
                    'code': 'dpkg-query -s snmpd &>/dev/null && echo "snmpd is installed"\n',
                    'timeout': 30,
                    'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {'mode': 'no_output', 'label': 'No snmpd package should be returned'},
                    'pass_sample': {'rc': 1, 'stdout': '', 'stderr': ''},
                    'fail_sample': {'rc': 0, 'stdout': 'snmpd is installed\n', 'stderr': ''},
                }
            ],
            'remediation': {
                'enabled': True,
                'risk': 'low',
                'requires_approval': False,
                'rollback_notes': 'Cài lại bằng: apt-get install -y snmpd',
                'steps': [{'code': 'apt-get purge -y snmpd\n', 'timeout': 120}],
            },
        },
    },
    {
        'key': 'find_output_multiline',
        'label': '2. Find output (tìm dòng hợp lý trong nhiều output)',
        'draft': {
            'id': '3.3.1.7',
            'member': 'member2',
            'type': 'Automated',
            'title': 'Ensure net.ipv4.icmp_echo_ignore_broadcasts is configured',
            'profiles': ['Level 1 - Server'],
            'description': 'Flow Bước 2: Bash in nhiều dòng output, tìm thấy dòng cấu hình hợp lý → PASS, không thấy → FAIL.',
            'audit': [
                {
                    'code': 'sysctl -a 2>/dev/null | grep icmp_echo_ignore\n',
                    'timeout': 30,
                    'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {
                        'mode': 'find_output',
                        'combinator': 'all',
                        'rules': [{'op': 'regex', 'value': r'^net\.ipv4\.icmp_echo_ignore_broadcasts\s*=\s*1$'}],
                    },
                    'pass_sample': {
                        'rc': 0,
                        'stdout': 'net.ipv4.icmp_echo_ignore_all = 0\nnet.ipv4.icmp_echo_ignore_broadcasts = 1\n',
                        'stderr': '',
                    },
                    'fail_sample': {
                        'rc': 0,
                        'stdout': 'net.ipv4.icmp_echo_ignore_all = 0\nnet.ipv4.icmp_echo_ignore_broadcasts = 0\n',
                        'stderr': '',
                    },
                }
            ],
            'remediation': {
                'enabled': True,
                'risk': 'high',
                'requires_approval': True,
                'rollback_notes': 'Xóa /etc/sysctl.d/60-cis-3.3.1.7.conf và chạy sysctl --system',
                'steps': [
                    {
                        'code': (
                            'printf "net.ipv4.icmp_echo_ignore_broadcasts = 1\\n" > /etc/sysctl.d/60-cis-3.3.1.7.conf\n'
                            'sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1\n'
                        ),
                        'timeout': 60,
                    }
                ],
            },
        },
    },
    {
        'key': 'find_pass_custom',
        'label': '3. Find "PASS" (audit custom đã có PASS / FAIL)',
        'draft': {
            'id': '1.5.3',
            'member': 'member1',
            'type': 'Automated',
            'title': 'Ensure kernel.yama.ptrace_scope is configured',
            'profiles': ['Level 1 - Server'],
            'description': 'Flow Bước 3: Script audit đã tự kết luận PASS / FAIL (hỗ trợ ** PASS **, [PASS], Status: PASS...).',
            'audit': [
                {
                    'code': (
                        'val=$(sysctl -n kernel.yama.ptrace_scope)\n'
                        'if [ "$val" -ge 1 ]; then\n'
                        '  printf "\\n- Audit Result:\\n ** PASS **\\n - kernel.yama.ptrace_scope=%s\\n" "$val"\n'
                        'else\n'
                        '  printf "\\n- Audit Result:\\n ** FAIL **\\n - kernel.yama.ptrace_scope=%s\\n" "$val"\n'
                        'fi\n'
                    ),
                    'timeout': 30,
                    'execution': {'allowed_rc': [0, 1], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {
                        'mode': 'find_pass',
                        'match_style': 'auto',
                        'pass_marker': 'PASS',
                        'fail_marker': 'FAIL',
                        'conflict_policy': 'fail_wins',
                        'missing_policy': 'error',
                    },
                    'pass_sample': {'rc': 0, 'stdout': '- Audit Result:\n ** PASS **\n - kernel.yama.ptrace_scope=1\n', 'stderr': ''},
                    'fail_sample': {'rc': 0, 'stdout': '- Audit Result:\n ** FAIL **\n - kernel.yama.ptrace_scope=0\n', 'stderr': ''},
                }
            ],
            'remediation': {
                'enabled': True,
                'risk': 'high',
                'requires_approval': True,
                'rollback_notes': 'Xóa /etc/sysctl.d/60-cis-1.5.3.conf và chạy sysctl -w kernel.yama.ptrace_scope=0',
                'steps': [
                    {
                        'code': (
                            'printf "kernel.yama.ptrace_scope = 1\\n" > /etc/sysctl.d/60-cis-1.5.3.conf\n'
                            'sysctl -w kernel.yama.ptrace_scope=1\n'
                        ),
                        'timeout': 60,
                    }
                ],
            },
        },
    },
    {
        'key': 'file_mode',
        'label': '2b. Find output — Quyền file (stat + file_mode)',
        'draft': {
            'id': '7.1.4',
            'member': 'member3',
            'type': 'Automated',
            'title': 'Ensure access to /etc/group- is configured',
            'profiles': ['Level 1 - Server'],
            'description': 'Kiểm tra quyền <= 0644 và chủ sở hữu root:root trên /etc/group-.',
            'audit': [
                {
                    'code': 'stat -Lc "%a %u %g" /etc/group-\n',
                    'timeout': 30,
                    'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {
                        'mode': 'find_output',
                        'combinator': 'all',
                        'rules': [{'op': 'file_mode', 'max_mode': '0644', 'uid': 0, 'gid': 0}],
                    },
                    'pass_sample': {'rc': 0, 'stdout': '600 0 0\n', 'stderr': ''},
                    'fail_sample': {'rc': 0, 'stdout': '666 0 0\n', 'stderr': ''},
                }
            ],
            'remediation': {
                'enabled': True,
                'risk': 'low',
                'requires_approval': False,
                'rollback_notes': 'Khôi phục quyền gốc bằng chmod/chown nếu cần.',
                'steps': [{'code': 'chmod u-x,go-wx /etc/group-\nchown root:root /etc/group-\n', 'timeout': 60}],
            },
        },
    },
    {
        'key': 'exit_contract',
        'label': 'Nâng cao: Exit Code chuẩn (0=PASS, 1=FAIL, 2=PENDING)',
        'draft': {
            'id': '1.1.1.2',
            'member': 'member1',
            'type': 'Automated',
            'title': 'Ensure freevxfs kernel module is not available',
            'profiles': ['Level 1 - Server'],
            'description': 'Script tự kiểm tra đa nhánh và trả exit code chuẩn 0/1/2 (không cần regex).',
            'audit': [
                {
                    'code': (
                        'mod="freevxfs"\n'
                        'if ! modprobe -n -v "$mod" 2>/dev/null | grep -Eq "^install /bin/(true|false)"; then\n'
                        '  echo \'{"actual":"module not blocked","expected":"install /bin/true or /bin/false"}\'\n'
                        '  exit 1\n'
                        'fi\n'
                        'if lsmod | grep -q "^${mod}\\b"; then\n'
                        '  echo \'{"actual":"module loaded","expected":"unloaded and blocked"}\'\n'
                        '  exit 1\n'
                        'fi\n'
                        'echo \'{"actual":"unloaded and blocked","expected":"unloaded and blocked"}\'\n'
                        'exit 0\n'
                    ),
                    'timeout': 30,
                    'execution': {'allowed_rc': [0, 1, 2], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {'mode': 'exit_contract'},
                    'pass_sample': {'rc': 0, 'stdout': '{"actual":"unloaded and blocked","expected":"unloaded and blocked"}\n', 'stderr': ''},
                    'fail_sample': {'rc': 1, 'stdout': '{"actual":"module not blocked","expected":"install /bin/true or /bin/false"}\n', 'stderr': ''},
                }
            ],
            'remediation': {
                'enabled': True,
                'risk': 'low',
                'requires_approval': False,
                'rollback_notes': 'Xóa /etc/modprobe.d/cis-freevxfs.conf',
                'steps': [
                    {
                        'code': (
                            'printf "install freevxfs /bin/false\\nblacklist freevxfs\\n" > /etc/modprobe.d/cis-freevxfs.conf\n'
                            'rmmod freevxfs 2>/dev/null || true\n'
                        ),
                        'timeout': 60,
                    }
                ],
            },
        },
    },
    {
        'key': 'manual',
        'label': 'Chỉ tiêu Manual (thu minh chứng → PENDING)',
        'draft': {
            'id': '1.2.1.1',
            'member': 'member1',
            'type': 'Manual',
            'title': 'Ensure the source.list and .source files use the Signed-By option',
            'profiles': ['Level 1 - Server'],
            'description': 'Liệt kê các tệp nguồn APT chưa dùng tùy chọn Signed-By để quản trị viên rà soát thủ công.',
            'manual_criteria': 'Không có tệp nào được liệt kê; mọi nguồn APT đều khai báo Signed-By theo chính sách của tổ chức.',
            'audit': [
                {
                    'code': (
                        "grep -PRiLs -- '^([^#\\n\\r]+)?\\bSigned-By\\b' /etc/apt/sources.list "
                        '/etc/apt/sources.list.d/*.{list,sources} || true\n'
                    ),
                    'timeout': 30,
                    'execution': {'allowed_rc': [0], 'allow_stderr': False, 'stderr_ignore_patterns': []},
                    'evaluation': {'mode': 'evidence'},
                }
            ],
            'remediation': {'enabled': False, 'risk': 'low', 'requires_approval': False, 'rollback_notes': '', 'steps': []},
        },
    },
]


SYNC_ITEMS = (
    'ansible.cfg',
    'controls/custom',
    'lib/custom_controls.py',
    'scripts/run_custom_control.py',
    'scripts/cis_workflow.py',
    'scripts/init_manual_results.py',
    'scripts/cis_controller_commands.sh',
    'scripts/crosscheck_probe.py',
    'scripts/crosscheck_report.py',
    'callback_plugins/cis_report.py',
    'playbooks/audit.yml',
    'playbooks/remediation.yml',
    'playbooks/re_audit.yml',
    'playbooks/verify_application.yml',
    'playbooks/verify_v3.yml',
    'roles/common',
    'roles/member1',
    'roles/member2',
    'roles/member3',
    'roles/member4',
)


def _should_exclude(rel_posix: str) -> bool:
    parts = rel_posix.split('/')
    name = parts[-1]
    if '__pycache__' in parts or 'archive' in parts:
        return True
    if name.startswith('.') or name.endswith(('.pyc', '.pyo', '.bak', '.tmp')):
        return True
    if re.fullmatch(r'manual_results(?:_test|\.[^/]+)?\.yml', name):
        return True
    return False


def build_controller_archive(root: Path) -> tuple[bytes, str, int]:
    """Create a tar.gz release of main CIS code + custom controls and return (bytes, sha256, custom_count)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for rel in SYNC_ITEMS:
            src = root / rel
            if not src.exists():
                continue
            if src.is_file():
                if not _should_exclude(rel):
                    tf.add(src, arcname=rel, recursive=False)
            elif src.is_dir():
                for item in sorted(src.rglob('*')):
                    item_rel = item.relative_to(root).as_posix()
                    if _should_exclude(item_rel):
                        continue
                    if item.is_file() and not item.is_symlink():
                        tf.add(item, arcname=item_rel, recursive=False)
    archive = buf.getvalue()
    digest = hashlib.sha256(archive).hexdigest()
    return archive, digest, len(load_manifest(root))


def controller_available(config: Path) -> None:
    if not config.is_file():
        raise ValueError(f'Chưa có file cấu hình SSH Controller: {config}')
    probe = subprocess.run(
        [
            'ssh', '-F', str(config),
            '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes',
            '-o', 'ConnectTimeout=5',
            'cis-controller-v3',
            'test -w "$HOME" && command -v bash tar gzip sha256sum python3 >/dev/null',
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if probe.returncode != 0:
        detail = probe.stderr.strip() or 'Controller chưa sẵn sàng.'
        raise ValueError('Chưa kết nối được Controller từ WSL: ' + detail)


def sync_to_controller(root: Path, config: Path, remote_project_path: str) -> dict[str, object]:
    """Verify SHA-256 and atomically sync main code + custom controls to Controller via SSH."""
    if not re.fullmatch(r'[\w./~-]+', remote_project_path) or '..' in remote_project_path:
        raise ValueError('Đường dẫn thư mục dự án trên Controller không hợp lệ.')
    controller_available(config)
    archive, digest, custom_count = build_controller_archive(root)
    if remote_project_path.startswith('~/'):
        dest_expr = '"$HOME/"' + shlex.quote(remote_project_path[2:])
    else:
        dest_expr = shlex.quote(remote_project_path)
    remote_script = (
        'set -euo pipefail; '
        f'DEST={dest_expr}; '
        'mkdir -p "$DEST" "$DEST/reports"; '
        'TMP=$(mktemp /tmp/cis-main-sync.XXXXXX.tar.gz); '
        'trap "rm -f $TMP" EXIT; '
        'cat > "$TMP"; '
        f'printf "%s  %s\\n" {shlex.quote(digest)} "$TMP" | sha256sum -c - >/dev/null; '
        'rm -rf "$DEST/controls/custom"; '
        'tar -xzf "$TMP" -C "$DEST"; '
        'chmod 750 "$DEST/reports"; '
        """IDS=$(python3 -c 'import json,sys; print(", ".join(c["id"] for c in json.load(open(sys.argv[1])).get("controls",[])) or "none")' "$DEST/controls/custom/manifest.json"); """
        'printf "SYNC_OK %s | %s\\n" "$DEST" "$IDS"'
    )
    proc = subprocess.run(
        [
            'ssh', '-F', str(config),
            '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes',
            '-o', 'ConnectTimeout=10',
            'cis-controller-v3',
            'bash -lc ' + shlex.quote(remote_script),
        ],
        input=archive,
        capture_output=True,
        timeout=120,
    )
    out = proc.stdout.decode('utf-8', errors='replace').strip()
    match = re.search(r'^SYNC_OK\s+(\S+)\s+\|\s+(.*)$', out, re.M)
    if proc.returncode != 0 or not match:
        err = proc.stderr.decode('utf-8', errors='replace').strip()
        raise ValueError('Gửi lên Controller thất bại: ' + (err or out or f'exit code {proc.returncode}'))
    verified_ids = match.group(2).strip()
    return {
        'message': (
            f'Đã gửi đồng bộ nhánh main + {custom_count} chỉ tiêu custom lên Controller '
            f'({remote_project_path}, sha256: {digest[:12]}).\n'
            f'Controller xác nhận đang có: {verified_ids}'
        ),
        'sha256': digest,
        'custom_count': custom_count,
        'verified_ids': verified_ids,
        'remote_path': remote_project_path,
    }


def export_custom_bundle(root: Path) -> tuple[str, bytes]:
    archive, digest, _ = build_controller_archive(root)
    archive_name = f'cis-main-sync-{digest[:12]}.tar.gz'
    installer = (
        '#!/usr/bin/env bash\n'
        'set -euo pipefail\n'
        'DEST="${1:-$HOME/projects/cis-benchmark-unified}"\n'
        f'sha256sum -c "{archive_name}.sha256"\n'
        'mkdir -p "$DEST" "$DEST/reports"\n'
        'rm -rf "$DEST/controls/custom"\n'
        f'tar -xzf "{archive_name}" -C "$DEST"\n'
        'echo "Installed CIS main bundle into $DEST"\n'
    ).encode('utf-8')
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(archive_name, archive)
        zf.writestr(archive_name + '.sha256', f'{digest}  {archive_name}\n'.encode('utf-8'))
        zf.writestr('install-on-controller.sh', installer)
    return f'cis-main-controller-{digest[:12]}.zip', bundle.getvalue()


class Handler(BaseHTTPRequestHandler):
    def reply(self, payload: bytes, media: str, status: int = 200, filename: str | None = None) -> None:
        self.send_response(status)
        if media.startswith('text/') or media == 'application/json':
            self.send_header('Content-Type', media + '; charset=utf-8')
        else:
            self.send_header('Content-Type', media)
        self.send_header('Content-Length', str(len(payload)))
        if filename:
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'",
        )
        self.end_headers()
        self.wfile.write(payload)

    def _valid_host(self) -> bool:
        return self.headers.get('Host') == self.server.authority

    def _valid_mutation_headers(self) -> bool:
        return (
            self._valid_host()
            and self.headers.get('Origin') == 'http://' + self.server.authority
        )

    def do_GET(self) -> None:
        if not self._valid_host():
            self.send_error(403)
            return
        if self.path in ASSETS:
            name, media = ASSETS[self.path]
            self.reply((ROOT / 'web' / name).read_bytes(), media)
            return
        if self.path == '/api/controls':
            payload = {
                'builtin': BUILTIN_CONTROLS,
                'custom': load_manifest(ROOT),
                'members': list(MEMBERS),
                'profiles': list(PROFILES),
                'match_ops': list(MATCH_OPS),
                'templates': TEMPLATES,
            }
            self.reply(json_bytes(payload), 'application/json')
            return
        match = re.fullmatch(r'/api/controls/([0-9]+(?:\.[0-9]+)+)', self.path)
        if match:
            try:
                control = load_custom_control(ROOT, match.group(1))
            except FileNotFoundError as exc:
                self.reply(json_bytes({'error': str(exc)}), 'application/json', 404)
                return
            except ValueError as exc:
                self.reply(json_bytes({'error': str(exc)}), 'application/json', 400)
                return
            self.reply(json_bytes(control), 'application/json')
            return
        self.send_error(404)

    def do_DELETE(self) -> None:
        if not self._valid_mutation_headers():
            self.send_error(403)
            return
        match = re.fullmatch(r'/api/controls/([0-9]+(?:\.[0-9]+)+)', self.path)
        if not match:
            self.send_error(404)
            return
        try:
            result = delete_custom_control(match.group(1), ROOT)
        except FileNotFoundError as exc:
            self.reply(json_bytes({'error': str(exc)}), 'application/json', 404)
            return
        except (OSError, ValueError) as exc:
            self.reply(json_bytes({'error': str(exc)}), 'application/json', 400)
            return
        self.reply(json_bytes(result), 'application/json', 200)

    def do_POST(self) -> None:
        allowed_paths = (
            '/api/control',
            '/api/preview',
            '/api/suggest-audit',
            '/api/controller/check',
            '/api/controller/send',
            '/api/controller/export',
        )
        if (
            self.path not in allowed_paths
            or not self._valid_mutation_headers()
            or self.headers.get_content_type() != 'application/json'
        ):
            self.send_error(403)
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not (0 < length <= LIMIT):
                raise ValueError('Nội dung gửi lên rỗng hoặc vượt giới hạn 512 KB.')
            data = json.loads(self.rfile.read(length))
            if self.path == '/api/controller/export':
                filename, bundle = export_custom_bundle(ROOT)
                self.reply(bundle, 'application/zip', 200, filename=filename)
                return
            if self.path == '/api/controller/check':
                controller_available(self.server.controller_ssh_config)
                self.reply(json_bytes({'message': 'Controller sẵn sàng (SSH + bash/tar/sha256sum/python3 OK).'}), 'application/json')
                return
            if self.path == '/api/controller/send':
                res = sync_to_controller(
                    ROOT,
                    self.server.controller_ssh_config,
                    self.server.controller_project_path,
                )
                self.reply(json_bytes(res), 'application/json')
                return
            if self.path == '/api/suggest-audit':
                if not isinstance(data, dict):
                    raise ValueError('Dữ liệu không hợp lệ.')
                self.reply(json_bytes(suggest_audit_helper(data.get('code', ''))), 'application/json')
                return
            if self.path == '/api/preview':
                self.reply(json_bytes(preview_control(data)), 'application/json')
                return
            result = save_custom_control(data, ROOT)
        except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            self.reply(json_bytes({'error': str(exc)}), 'application/json', 400)
            return
        self.reply(json_bytes(result), 'application/json', 200 if result['backup'] else 201)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument(
        '--controller-ssh-config',
        type=Path,
        default=ROOT / 'deployment/ssh_config.v3.local',
    )
    parser.add_argument(
        '--controller-project-path',
        default='~/projects/cis-benchmark-unified',
    )
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('Hãy chạy bằng tài khoản thường, không dùng root.')
    with HTTPServer(('127.0.0.1', args.port), Handler) as server:
        server.authority = f'127.0.0.1:{server.server_port}'
        server.controller_ssh_config = args.controller_ssh_config.expanduser().resolve()
        server.controller_project_path = args.controller_project_path
        print('http://' + server.authority, flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
