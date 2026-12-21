# Hướng dẫn vận hành hệ thống CIS Ubuntu 24.04 — v3

Tài liệu hướng dẫn hiện hành cho nhánh `refactor/layout-and-shell-contract` (mốc commit `1ad172d`, **28 mục CIS Ubuntu 24.04 v2.0.0**: 20 Automated + 8 Manual).

---

## 1. Topo hạ tầng & vị trí thư mục trên các máy

| Máy | IP | Đường dẫn chính | Vai trò |
|---|---|---|---|
| **Local** *(WSL/Ubuntu)* | OVPN mặc định `103.232.121.60` *(có thể khác tùy profile)* | `~/projects/CIS-Benchmark-Ubuntu-24.04/`<br>`deployment/{ssh_config,lab.env}.v3.local`<br>`reports/cis-victim-v3/<RUN_ID>/` | Giữ mã nguồn Git, đóng gói release theo commit, điều khiển từ xa và đọc báo cáo |
| **`cis-controller-v3`** | Public `3.210.95.96`<br>Private `172.31.93.154` | `~/cis-project-v3/`<br>`~/cis-reports/cis-victim-v3/<RUN_ID>/report.tar.gz` | Trạm SSH `ProxyJump` duy nhất và kho lưu trữ bản sao báo cáo |
| **`cis-victim-v3`** | Private `172.31.97.46` | `~/cis-assessment-releases/<COMMIT>/source/`<br>`~/cis-assessment-releases/<COMMIT>/lab.env`<br>`~/cis-assessment-releases/<COMMIT>/reports/<RUN_ID>/`<br>`/var/backups/cis-layout/<RUN_ID>/<ID>/` | Máy mục tiêu chạy `audit`/`remediate`/`reaudit` bằng `sudo`, chạy Docker demo (`cis-nginx-v3`, `cis-wordpress-v3`, `cis-mariadb-v3`) |
| **`cis-logger-v3`** | Private `172.31.98.74` | TCP `6514` (rsyslog mTLS receiver) | Nhận log từ Victim qua TLS (`6.1.2.9`) |

---

## 2. Luồng hoạt động tổng thể

```text
Local (OVPN + aliases.sh)
  │  1. `commands/remote.py` gọi `deployment/package-release.sh` đóng gói đúng commit HEAD (.tar.gz + SHA-256)
  │  2. SSH ProxyJump qua `cis-controller-v3` → giải nén vào `cis-victim-v3:~/cis-assessment-releases/<COMMIT>/source/`
  │     và copy riêng `lab.env` (quyền 600)
  ▼
cis-victim-v3 (sudo)
  │  3. `commands/{audit,remediate,reaudit}.sh` → `lib/run.sh` đọc danh mục từ `defaults/controls.csv`,
  │     ngưỡng khóa cứng từ `defaults/expected.env` và cấu hình máy từ `lab.env`
  │  4. Audit: `audit/<ID>.sh` → `lib/audit.sh` → `lib/audit.py`
  │     • Xác minh SHA-256 từng bước trong `cis-original/audit/<ID>/` theo `expected/<ID>.json`
  │     • Chạy trực tiếp 41 bước Bash/lệnh trích từ CIS (bắt PIPESTATUS qua `lib/pipe-status.sh`)
  │     • Chấm bằng `lib/expected.py` + kiểm tra chéo chính sách lab bằng `lib/checks.sh` (12 mục GUARDS)
  │  5. Remediate (chỉ 20 mục Automated khi pre-check FAIL + có `--apply`):
  │     • Khóa `/run/lock/cis-remediation.lock` (flock), backup vào `/var/backups/cis-layout/<RUN>/<ID>/`
  │     • `lib/fix.py` xác minh SHA-256 trong `cis-original/remediation/<ID>/` theo `plan.json`
  │     • Gọi adapter `remediation/<ID>.sh` (dùng `cis_step` để skip idempotent nếu đã thỏa)
  │     • Luôn chạy lại `audit/<ID>.sh` làm post-check → `FIXED`, `FAILED` hoặc `PENDING_CONFIRMATION`
  │  6. `lib/report.py` ghi `results.csv`, `metadata.json` kèm `evidence_sha256` và `steps_sha256`
  ▼
Local & cis-controller-v3
  │  7. `remote.py` kéo `report.tar.gz` về Local, kiểm tra an toàn tar, xác minh lại SHA-256 của
  │     `evidence/` & `steps/`, đẩy bản sao lên `cis-controller-v3:~/cis-reports/` và in tóm tắt màu
```

---

## 3. Chuẩn bị trên máy Local

```bash
# Bật OVPN trước, sau đó mở terminal Ubuntu/WSL:
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
source ~/.bashrc

# Kiểm tra nhánh & commit
git branch --show-current
git rev-parse --short HEAD

# Kiểm tra IP public hiện tại của profile OVPN và quyền SSH vào cis-controller-v3
curl -4s https://checkip.amazonaws.com
cis-refresh --check
```

> **Lưu ý quan trọng về OVPN & ACL/SG trên AWS Learner Lab:**
> Security Group của `cis-controller-v3` đang cấu hình sẵn IP OVPN mặc định **`103.232.121.60/32`**. Vì các thành viên dùng chung phiên AWS Learner Lab nhưng mỗi profile OVPN có thể cấp một IP public khác nhau, **ACL / Security Group của AWS sẽ từ chối SSH** nếu IP của bạn khác `103.232.121.60`.
>
> Trước khi chạy, hãy kiểm tra IP hiện tại (`curl -4s https://checkip.amazonaws.com`) và chạy `cis-refresh --check`. Nếu báo `MISSING` (IP đã đổi ở phiên của bạn), hãy tự mở thêm IP `/32` cho phiên hiện tại trước khi SSH *(đã nạp AWS credentials của phiên Learner Lab)*:
> ```bash
> cis-refresh --allow-new-ip          # tự thêm IP public hiện tại (/32) vào SG Controller-v3
> # Hoặc đặt rõ IP trong phiên của bạn:
> CIS_OVPN_IP="$(curl -4s https://checkip.amazonaws.com)" cis-refresh
> ```
> *(Nếu không có AWS CLI trên máy local, cần nhờ chủ phiên Learner Lab thêm IP `/32` đó vào Inbound SSH port 22 của SG `cis-controller-v3` trên AWS Console.)* Sau đó chạy `cis-ip` để xác nhận lại trạng thái 3 EC2.

> **Lưu ý quan trọng:** `commands/remote.py` luôn đóng gói **commit đã lưu (`HEAD`)**. Nếu bạn vừa sửa code/config trong repo, hãy chạy `bash tests/run.sh` và `git commit` trước khi chạy `cis-audit`/`cis-remediate`.

---

## 4. Quy trình chạy từng bước

### Bước 1 — Audit lấy baseline
```bash
# Chạy đủ 28 mục trên cis-victim-v3
cis-audit

# Hoặc chạy nhanh 1 mục
cis-audit --rule 3.3.1.1

# Xem kết quả mới nhất và soi chi tiết từng bước của 1 mục
cis-show
cis-show 3.3.1.1
```
Ghi lại `Run ID` vừa in ra (ví dụ `20261220T081933Z-13819-23741`) làm biến `baseline`:
```bash
baseline="20261220T081933Z-13819-23741"
```

### Bước 2 — Remediate (chỉ áp dụng cho 20 mục Automated)
```bash
# 1) Luôn dry-run trước (không thay đổi hệ thống)
cis-remediate --baseline "$baseline"
cis-remediate --baseline "$baseline" --rule 1.1.1.1

# 2) Áp dụng thật (--apply) theo nhóm rủi ro:
# Nhóm thường (không cần cờ --approve-* riêng)
cis-remediate --baseline "$baseline" --rule 1.1.1.1 --apply
cis-remediate --baseline "$baseline" --rule 5.4.3.2 --apply

# Nhóm /dev/shm noexec
cis-remediate --baseline "$baseline" --rule 1.1.2.2.4 --apply --approve-shm

# Nhóm IPv4 forwarding 3.3.1.1 - 3.3.1.3 (có rollback timer 5 phút; remote.py tự mở phiên SSH mới xác nhận)
cis-remediate --baseline "$baseline" --rule 3.3.1.1 --apply --approve-forwarding
cis-remediate --baseline "$baseline" --rule 3.3.1.2 --apply --approve-forwarding
cis-remediate --baseline "$baseline" --rule 3.3.1.3 --apply --approve-forwarding

# Nhóm rsyslog TLS
cis-remediate --baseline "$baseline" --rule 6.1.2.9 --apply --approve-tls

# Nhóm UFW / SSH (BẮT BUỘC tự mở phiên SSH mới xác nhận trong 5 phút)
cis-remediate --baseline "$baseline" --rule 4.1.4 --apply --approve-firewall
cis-remediate --baseline "$baseline" --rule 5.1.24 --apply --approve-ssh
```

Nếu vừa sửa `4.1.4` hoặc `5.1.24` (trạng thái `PENDING_CONFIRMATION`), mở **phiên SSH mới** vào Victim để hủy rollback timer:
```bash
cis-ssh
# Bên trong cis-victim-v3:
sudo env CIS_CONFIG=/home/ubuntu/cis-assessment-releases/<COMMIT>/lab.env   bash /home/ubuntu/cis-assessment-releases/<COMMIT>/source/commands/confirm.sh   --run /home/ubuntu/cis-assessment-releases/<COMMIT>/reports/<REMED_RUN_ID>
```

### Bước 3 — Re-audit độc lập & so sánh Before/After
```bash
cis-reaudit --baseline "$baseline"
cis-show

# Xem bảng so sánh Before/After (comparison.csv)
cat reports/cis-victim-v3/<REAUDIT_RUN_ID>/<REAUDIT_RUN_ID>/comparison.csv
```

### Bước 4 — Duyệt 8 mục Manual (`PENDING` → `PASS` / `FAIL`)
1. Đọc minh chứng gốc của từng mục trên Local bằng `cis-show <ID>` (`1.2.2.1`, `6.2.3.30`, `2.1.4`, `3.1.1`, `7.1.13`, `1.1.1.11`, `6.1.1.1.4`, `6.1.1.1.5`).
2. SSH vào `cis-victim-v3` và chạy `commands/review.sh` *(bắt buộc chạy bằng `sudo` trên đúng Victim, không sửa tay `results.csv`)*:
```bash
cis-ssh
# Bên trong cis-victim-v3:
COMMIT="1ad172dfc7a8e6d14fc77eb101af2c45e08923ad"
RUN_ID="20261220T082109Z-21022-27359"
BASE="/home/ubuntu/cis-assessment-releases/$COMMIT"

sudo env CIS_CONFIG="$BASE/lab.env"   bash "$BASE/source/commands/review.sh"   --run "$BASE/reports/$RUN_ID"   --rule 2.1.4   --status PASS   --reviewer "Ho ten"   --reason "Chi nghe 22/tcp (sshd) va 68/udp (DHCP) ngoai loopback theo evidence/2.1.4.txt"

# Xem tổng kết sau khi duyệt xong:
sudo env CIS_CONFIG="$BASE/lab.env"   bash "$BASE/source/commands/summary.sh" --run "$BASE/reports/$RUN_ID"
```
3. Kéo bản đã duyệt (có `reviews.csv` và `results.csv` mới) từ Victim về Local & Controller:
```bash
# Chạy trên Local:
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
COMMIT="1ad172dfc7a8e6d14fc77eb101af2c45e08923ad"
RUN_ID="20261220T082109Z-21022-27359"

ssh -F deployment/ssh_config.v3.local cis-victim-v3   "sudo -n tar -czf - -C /home/ubuntu/cis-assessment-releases/$COMMIT/reports $RUN_ID"   > "reports/cis-victim-v3/$RUN_ID/report.tar.gz"
tar -xzf "reports/cis-victim-v3/$RUN_ID/report.tar.gz" -C "reports/cis-victim-v3/$RUN_ID"
scp -F deployment/ssh_config.v3.local "reports/cis-victim-v3/$RUN_ID/report.tar.gz"   "cis-controller-v3:/home/ubuntu/cis-reports/cis-victim-v3/$RUN_ID/report.tar.gz"
```

### Bước 5 — Đính kèm ảnh & mô tả Manual để đẩy lên GitHub
- Bỏ ảnh (`*.png`, `*.jpg`) và cập nhật mô tả vào **`docs/manual-evidence/<ID>/README.md`** (không đẩy thư mục `reports/` lên GitHub).
- **Tuyệt đối không** sửa file trong `evidence/<ID>.txt` hoặc thêm file vào `steps/` vì sẽ làm sai lệch `evidence_sha256` / `steps_sha256`.

---

## 5. Kết quả đối chiếu Trước / Sau trên `cis-victim-v3` (commit `1ad172d`)

| Mốc | Run ID | Action | Kết quả |
|---|---|---|---|
| **Trước Remediation** | `20261220T081933Z-13819-23741` | `audit` (28 mục) | `PASS=14, FAIL=6, PENDING=8, ERROR=0` |
| **Áp dụng sửa** | `20261220T081956Z-16175-31567` | `remediation` (20 Auto) | `FIXED=6, SKIPPED=14` |
| **Kiểm tra Idempotent** | `20261220T082044Z-19692-8407` | `remediation` (20 Auto) | `SKIPPED=20` (`exit=0`) |
| **Sau Remediation** | `20261220T082109Z-21022-27359` | `reaudit` (28 mục) | `PASS=20/20 Automated, FAIL=0, PENDING=8 Manual` |

---

## 6. Mã thoát & Kiểm thử offline

- **Exit code**: `0` = toàn bộ mục đạt (hoặc remediate toàn `FIXED`/`SKIPPED` do đã đạt); `1` = có `FAIL`/`FAILED`; `2` = có `ERROR` / lỗi thực thi / sai toàn vẹn; `3` = còn `PENDING` / `SKIPPED` (chưa apply/chưa approve) / `NOT_APPLICABLE` / `PENDING_CONFIRMATION`.
- **Chạy bộ test hồi quy offline (không đụng hệ thống thật)**:
  ```bash
  bash tests/run.sh   # 57/57 tests OK
  ```
