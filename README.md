# CIS Benchmark Automation — Ubuntu 24.04 LTS (v2.0.0)

Tự động hóa quy trình **Audit → Remediation → Re-audit → Verify** theo chuẩn **CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0** bằng **Ansible** trên AWS Academy Learner Lab (nhóm 4 thành viên).

> [!IMPORTANT]
> Nhánh `main` là hệ thống **Ansible thuần** với **34 chỉ tiêu** (28 chỉ tiêu gốc + 6 chỉ tiêu custom nạp qua Web local `cis-web`), vận hành trên hạ tầng **Lab v3** gồm 3 node EC2 (`Controller-v3`, `Victim-v3`, `Logger-v3`). Hai công cụ **Goss** và **OpenSCAP SCE** được tách độc lập ở các nhánh riêng để không trộn chuẩn.

## 1. Kiến trúc 3 nhánh Git

| Nhánh | Công cụ / Mục đích | Nhóm lệnh |
|---|---|---|
| **`main`** *(nhánh này)* | Hệ thống chính dùng **Ansible thuần** + State Machine + Web local nạp chỉ tiêu động (`cis-web`) | `cis-*` |
| **`feat/ansible-goss-workflow`** | Tích hợp kiểm thử bằng **Goss** (chạy từ WSL qua ProxyJump) | `cis-goss-*` |
| **`feat/openscap-sce-audit`** | Tích hợp kiểm thử bằng **OpenSCAP SCE** + lab rollback | `cis-SCAP-*` |

## 2. Phạm vi chỉ tiêu trên nhánh `main` (34 chỉ tiêu)

- **28 chỉ tiêu gốc** cài đặt trong `roles/member1..4` (20 Automated + 8 Manual).
- **6 chỉ tiêu custom** nạp qua Web local, lưu trong `controls/custom/` và đăng ký tại `controls/custom/manifest.json`.

| Thành viên | Nhóm chức năng | Automated gốc (20) | Manual gốc (8) | Custom Automated (6) |
|---|---|---|---|---|
| **Member 1** | Baseline | `1.1.1.1`, `1.1.2.2.4`, `1.2.1.2`, `1.2.1.4`, `1.5.7` | `1.2.2.1`, `6.2.3.30` | `1.5.12`, `1.6.8` |
| **Member 2** | Network / Firewall / SSH | `3.3.1.1`, `3.3.1.2`, `3.3.1.3`, `4.1.4`, `5.1.24` | `2.1.4`, `3.1.1` | `2.1.18`, `3.3.1.8` |
| **Member 3** | File / Account | `5.4.3.1`, `5.4.3.2`, `7.1.1`, `7.1.2`, `7.1.3` | `7.1.13`, `1.1.1.11` | `5.4.1.3` |
| **Member 4** | Logging | `6.1.1.1.1`, `6.1.2.1`, `6.1.2.2`, `6.1.2.8`, `6.1.2.9` | `6.1.1.1.4`, `6.1.1.1.5` | `6.2.2.3` |

## 3. Kiến trúc hạ tầng Lab v3

```mermaid
flowchart LR
    L["Local WSL / Ubuntu<br/>(Git, cis-web, SSH)"] -->|SSH TCP 22| C["EC2 Controller-v3<br/>(Ansible 2.17.14)"]
    C -->|SSH nội bộ TCP 22| V["EC2 Victim-v3<br/>(Ubuntu 24.04 + Nginx/WP/MariaDB)"]
    C -->|SSH nội bộ TCP 22| G["EC2 Logger-v3<br/>(rsyslog TLS receiver)"]
    V -->|Syslog TLS TCP 6514| G
```

- **Local (WSL/Ubuntu)**: quản lý source Git, chạy Web local `cis-web` (`127.0.0.1:8765`), kiểm tra Security Group (`cis-refresh`), đồng bộ code và SSH lên Controller (`cis-connect`).
- **Controller-v3 (`cis-controller-v3`)**: chạy Ansible tại `~/projects/cis-benchmark-unified` với venv `~/.venvs/ansible` (`ansible-core==2.17.14`), quản lý trạng thái workflow trong `reports/workflow/<host>/state.json`.
- **Victim-v3 (`cis-victim-v3`)**: đối tượng kiểm thử CIS, chạy ứng dụng mẫu (`cis-nginx-v3`, `cis-wordpress-v3`, `cis-mariadb-v3`, HTTP nội bộ `127.0.0.1:8080`). Không lưu source CIS cố định; script custom chỉ chép tạm vào `/tmp/cis-custom-*` và tự dọn sạch sau khi chạy.
- **Logger-v3 (`cis-logger-v3`)**: máy thu log rsyslog qua TLS cổng `6514` tách riêng khỏi Controller.

## 4. Cấu trúc project

```text
CIS-Benchmark-Ubuntu-24.04/
├── ansible.cfg                        # Cấu hình Ansible, roles_path, callback_plugins
├── callback_plugins/cis_report.py     # Plugin in kết quả CIS có màu (PASS/FAIL/ERROR/SKIP)
├── controls/custom/                   # 6 chỉ tiêu custom (manifest.json + spec.json + script)
├── deployment/
│   └── ssh_config.v3.example          # Mẫu SSH config kết nối Controller-v3
├── docs/
│   ├── main-workflow.md               # Chi tiết state machine 3 cờ & quy trình vận hành
│   └── PROJECT_CONTEXT.txt            # Tài liệu bàn giao đầy đủ cho thành viên mới
├── inventory/
│   └── v3.yml.example                 # Mẫu Ansible inventory cho Lab v3
├── lib/custom_controls.py             # Contract đánh giá 2 tầng & bộ kiểm tra chỉ tiêu custom
├── playbooks/
│   ├── audit.yml                      # Playbook Audit (28 gốc + custom)
│   ├── remediation.yml                # Playbook Remediation (thứ tự an toàn: m1→m3→m4→m2)
│   ├── re_audit.yml                   # Playbook Re-audit & đối chiếu baseline
│   └── verify_v3.yml                  # Xác nhận dịch vụ Victim-v3 & TLS Logger-v3
├── roles/
│   ├── common/                        # Preflight, summary, state machine, custom_audit/remediation
│   └── member1..4/                    # 28 chỉ tiêu CIS gốc
├── scripts/
│   ├── cis_commands.sh                # Alias trên máy Local (WSL)
│   ├── cis_controller_commands.sh     # Alias trên EC2 Controller-v3
│   ├── cis_workflow.py                # State machine (failSystem, remediate, failRemediate)
│   ├── control_web.py                 # Server Web local nạp chỉ tiêu (127.0.0.1:8765)
│   └── run_custom_control.py          # Runner xác minh SHA-256 & chạy chỉ tiêu custom
├── tests/                             # Unit tests (test_control_web.py, test_remediation_recording.py)
└── web/                               # Giao diện Web local (index.html, app.js, style.css)
```

## 5. Lệnh vận hành & Quy trình chuẩn

### A. Trên Local (WSL) — nạp từ `scripts/cis_commands.sh`
```bash
cis-refresh --check          # Kiểm tra IP & Security Group SSH tới Controller-v3
cis-web                      # Mở Web local nạp chỉ tiêu tại http://127.0.0.1:8765
cis-connect                  # SSH lên cis-controller-v3
```
*(Các lệnh `cis-audit`, `cis-remediate`, `cis-reaudit`, `cis-verify`, `cis-status`, `cis-resetWKFL`, `cis-ssh` bị chặn trên Local để tránh chạy nhầm máy.)*

### B. Trên Controller-v3 — nạp từ `scripts/cis_controller_commands.sh`
```bash
cis-status                   # Xem trạng thái state.json (3 cờ workflow)
cis-verify                   # Kiểm tra Victim-v3 (nginx/wp/mariadb) & Logger-v3 (TLS 6514)
cis-audit all                # Chạy Audit toàn bộ 34 chỉ tiêu (hoặc member1..member4)
cis-remediate all            # Chạy Remediation các mục FAIL
cis-reaudit all              # Chạy Re-audit, so sánh với baseline & xuất comparison.csv
cis-verify                   # Bắt buộc xác nhận lại dịch vụ sau khi harden
cis-resetWKFL                # Reset 3 cờ workflow để bắt đầu vòng mới (giữ nguyên báo cáo cũ)
cis-ssh                      # SSH trực tiếp từ Controller sang Victim-v3
```

**Duyệt các chỉ tiêu rủi ro cao** (mặc định đều `false` để tránh ngắt SSH/mạng ngoài ý muốn):
```bash
CIS_APPROVE_CUSTOM_HIGH_RISK=true cis-remediate all
# Các biến khác: CIS_APPROVE_UFW=true | CIS_APPROVE_SSH=true | CIS_APPROVE_TLS=true
```

> Xem sơ đồ state machine 3 cờ (`failSystem`, `remediate`, `failRemediate`) tại [docs/main-workflow.md](docs/main-workflow.md).

## 6. Web local nạp chỉ tiêu động (`cis-web`)

Chạy `cis-web` (hoặc `python3 scripts/control_web.py`) trên máy cá nhân rồi mở `http://127.0.0.1:8765`:
- **2 tab giao diện**: *Nhập chỉ tiêu* và *Hướng dẫn chọn Option*.
- **Hợp đồng đánh giá 2 tầng**:
  1. *Execution*: kiểm tra `allowed_rc` (`[0]`, `[0,1]`, `[0,1,3,4]`) và `stderr` — lỗi thực thi luôn ra `ERROR`, không bao giờ báo nhầm thành `FAIL`.
  2. *Evaluation (Flow 3 bước)*: `1. No ... should be returned` → `2. Find output` (`include`, `regex`, `exact`, `exclude`, `file_mode`, `numeric_range`, hỗ trợ `AND/OR`) → `3. Find "PASS"`.
- **Hỗ trợ Remediation**: dán nguyên bản lệnh từ sách CIS (hỗ trợ `allowed_rc` cho từng bước) hoặc dùng công cụ *Tạo lệnh từ khối Example CIS (thay nano)*.
- **Đồng bộ Controller**: nút **Gửi lên Controller** đóng gói `.tar.gz`, xác minh SHA-256 trên Controller và đọc kiểm ngược `manifest.json`.

## 7. Cài đặt nhanh cho thành viên mới

```bash
mkdir -p ~/projects
git clone https://github.com/UniVniLo5c6/CIS-Benchmark-Ubuntu-24.04.git ~/projects/CIS-Benchmark-Ubuntu-24.04
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
echo 'source "$HOME/projects/CIS-Benchmark-Ubuntu-24.04/scripts/cis_commands.sh"' >> ~/.bashrc
source ~/.bashrc
```

- **Chỉ soạn & test chỉ tiêu custom** (không cần AWS/SSH): chạy `cis-web`, lưu vào `controls/custom/`, sau đó `git commit` và `git push`.
- **Kết nối trực tiếp Controller-v3**: nhận key `vockey.pem` (`chmod 600 ~/.ssh/vockey.pem`), tạo `deployment/ssh_config.v3.local` từ `deployment/ssh_config.v3.example` và điền Public IP của Controller-v3.

> Hướng dẫn chi tiết (bao gồm cách chạy 2 nhánh Goss & OpenSCAP) xem tại [docs/PROJECT_CONTEXT.txt](docs/PROJECT_CONTEXT.txt).

## 8. Kiểm thử tự động & Lưu ý bảo mật

```bash
python3 -m unittest discover -s tests -v
ansible-playbook --syntax-check -i inventory/v3.yml.example \
  playbooks/audit.yml playbooks/remediation.yml playbooks/re_audit.yml playbooks/verify_v3.yml
```

- **Không commit file nhạy cảm**: `*.pem`, `*.key`, `group_vars/aws.yml`, `deployment/*.local`, `inventory/v3.yml`, `reports/`, `manual_results.*.yml` (đều đã được cấu hình trong `.gitignore`).
- **Không chạy `cis-web` trên EC2 Controller**: chỉ chạy cục bộ trên `127.0.0.1`.
