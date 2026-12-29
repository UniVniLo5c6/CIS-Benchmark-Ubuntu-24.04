# Quy trình CIS trên nhánh main

Nhánh `main` là hệ thống Ansible tự xây cho 28 tiêu chí có sẵn kèm bộ nạp chỉ tiêu động (`cis-web` → `controls/custom/`). Goss và OpenSCAP có quy trình riêng ở các nhánh công cụ (`cis-goss-*`, `cis-SCAP-*`).

## Trạng thái theo từng Victim

Controller lưu `reports/workflow/<host>/state.json` cùng ba cờ dễ quan sát: `failSystem.flag`, `remediate.flag` và `failRemediate.flag`. Mỗi lần chạy có thư mục báo cáo riêng. Không commit `reports/`.

| Bước | Điều kiện được chạy | Cờ sau khi hoàn tất |
|---|---|---|
| Audit | `failSystem` đang tắt | Nếu có FAIL/ERROR hoặc thiếu kết quả: bật `failSystem`, tắt `remediate`. Nếu chỉ còn Manual PENDING: trạng thái REVIEW, cả hai cờ tắt. Nếu tất cả PASS: cả hai cờ tắt. |
| Remediation | `failSystem` đang bật; quản trị viên đã xem báo cáo và quyết định sửa | Nếu thao tác hoàn tất mà không có FAILED/ERROR: bật `remediate`. Nếu sửa lỗi thất bại: giữ `failSystem`, tắt `remediate`. |
| Re-audit | Cả `failSystem` và `remediate` đang bật | Nếu tất cả PASS: hạ cả hai cờ và xuất `pass-report.json`. Nếu chỉ còn Manual PENDING (`REVIEW`, 0 FAIL/ERROR): hạ cả hai cờ. Nếu còn FAIL/ERROR: giữ `failSystem`, hạ `remediate`, xuất `comparison.csv` và `summary.json`. |

`failRemediate` bật khi remediation báo FAILED/ERROR hoặc khi chỉ tiêu đã thực sự được sửa mà trước sửa FAIL và re-audit vẫn FAIL. Mục SKIP hoặc chưa được chọn không bị gán lỗi sửa thất bại. Cờ giữ danh sách chỉ tiêu chưa giải quyết và được hạ khi các chỉ tiêu đó được xác nhận PASS trong lượt re-audit sau. `comparison.csv` và console hiển thị mã cùng trạng thái trước/sau; so sánh trong CSV dùng baseline audit ban đầu. Trạng thái PENDING và ERROR cần được kiểm tra riêng.

Lúc `failSystem` đang bật, audit mới bị chặn. Lúc `remediate` chưa bật, re-audit bị chặn. Các cờ không tự chạy lệnh sửa; chúng chỉ kiểm soát thứ tự thao tác. Các mục Manual PENDING cần người đánh giá xem minh chứng và cập nhật kết luận, không tự chuyển thành PASS.

```mermaid
flowchart TD
    A[Kiểm tra Controller, Victim và ứng dụng] --> B[Audit 28 tiêu chí]
    B --> C[Lưu results.json, summary.json]
    C --> D{FAIL, ERROR hoặc thiếu kết quả?}
    D -- Không --> E{Manual PENDING?}
    E -- Có --> F[REVIEW thủ công; chưa bật failSystem]
    E -- Không --> G[Xuất pass-report.json]
    D -- Có --> H[Bật failSystem; quản trị viên xem lỗi]
    H --> I[Chạy remediation đã duyệt]
    I --> J{Remediation hoàn tất?}
    J -- Không --> H
    J -- Có --> K[Bật remediate]
    K --> L[Re-audit, đo lại toàn bộ tiêu chí]
    L --> M[So sánh từng ID với audit gốc]
    M --> N{Tất cả PASS?}
    N -- Có --> O[Hạ cả hai cờ; báo cáo cuối]
    N -- Không --> P[Giữ failSystem, hạ remediate; xuất lỗi còn lại]
    P --> H
```

## Lệnh vận hành (Local WSL & Controller-v3)

Trên **WSL (Local)**:
```bash
cis-refresh --check          # kiểm tra IP & SG trước khi SSH
cis-web                      # mở Web local (http://127.0.0.1:8765) để thêm/sửa chỉ tiêu và gửi lên Controller
cis-connect                  # SSH vào cis-controller-v3
```

Trên **Controller-v3** (`cis-audit`, `cis-remediate`, `cis-reaudit`, `cis-verify`, `cis-status`, `cis-resetWKFL`, `cis-ssh`):
```bash
cis-status                   # xem trạng thái state.json (3 cờ)
cis-verify                   # kiểm tra Victim-v3 (nginx/wp/mariadb) và Logger-v3 (TLS 6514)
cis-audit all                # chạy audit (28 mục có sẵn + chỉ tiêu custom trong controls/custom/)
```

Sau khi xem báo cáo (`summary.json`, `results.json`), chạy remediation:
```bash
cis-remediate all            # thêm CIS_APPROVE_CUSTOM_HIGH_RISK=true / CIS_APPROVE_SSH=true / ... khi đã duyệt
```

Sau khi remediation hoàn tất (`"remediate": true`), chạy re-audit rồi xác nhận lại dịch vụ:
```bash
cis-reaudit all
cis-verify
```

Nếu cần bắt đầu lại vòng workflow mới (giữ nguyên toàn bộ báo cáo lịch sử):
```bash
cis-resetWKFL
```

## Đối chứng kết quả audit

`cis-crosscheck` đo lại 26 mục Automated bằng `scripts/crosscheck_probe.py` rồi ghép với `results.json` của lần audit mới nhất theo mã CIS. Script này chỉ đọc, chạy qua SSH và không để lại tệp trên Victim.

```bash
cis-audit all
cis-crosscheck               # hoặc: cis-crosscheck reports/workflow/<máy>/<lần chạy>/results.json
```

Chạy ngay sau audit để hai lần đo thấy cùng một trạng thái. Báo cáo nằm ở `reports/crosscheck/<máy>/<thời điểm>/` gồm `crosscheck.md`, `crosscheck.csv` và `probe.json`. Mã thoát là 0 khi mọi mục khớp, 1 khi có mục lệch hoặc không so được, 2 khi không lấy được dữ liệu.

| | Audit chính | Đối chứng |
|---|---|---|
| Gói đã cài | `dpkg-query` | `/var/lib/dpkg/status` |
| Dịch vụ | `systemctl` | cgroup và liên kết `.wants` |
| Tham số nhân | `sysctl`, `systemd-sysctl --cat-config` | `/proc/sys`, tự sắp thứ tự `sysctl.d` |
| SSH | `sshd -T`, `ss` | `sshd_config`, `/proc/net/tcp` |
| UFW | `ufw status verbose` | `/etc/default/ufw`, chính sách chuỗi OUTPUT |
| TMOUT | tìm chuỗi trong tệp | mở một login shell mới rồi đọc biến |

Hai script đo theo hai cách khác nhau nhưng đều do nhóm viết từ cùng tài liệu CIS. Kết quả khớp giúp loại lỗi đọc và phân tích dữ liệu; nó không thay cho công cụ của bên thứ ba khi nhóm hiểu sai chính yêu cầu.

Khi có mục lệch, đọc cột "Đối chứng đo được" cùng giá trị `actual` trong CSV, chạy lại lệnh trong tài liệu CIS trên Victim, rồi mới kết luận bên nào sai.

## Dịch vụ nguồn mở

Kết quả CIS và khả năng hoạt động của ứng dụng là hai phép đo riêng. Hệ hiện tại dùng Controller-v3, Victim-v3 (`cis-nginx-v3`, `cis-wordpress-v3`, `cis-mariadb-v3`) và Logger-v3 (nhận log TLS 6514 riêng). Lệnh `cis-verify` (mặc định `v3`, gọi `playbooks/verify_v3.yml`) kiểm tra đồng thời cả Victim-v3 và Logger-v3. Chưa chạy `cis-verify` sau khi harden thì ghi `UNVERIFIED`; 100% PASS CIS không thay thế cho bước xác nhận dịch vụ.

## Kiểm thử ghi kết quả remediation

20 mục Automated ghi mã, trạng thái remediation và trạng thái trước/sau vào `results.json`. Tám mục Manual chờ người đánh giá. Chạy kiểm thử biểu thức bằng môi trường dự án:

```bash
source ~/.venvs/ansible/bin/activate
python tests/test_remediation_recording.py
```

Kiểm thử này dùng trạng thái mẫu. Để kiểm chứng từng script trên Victim cần kiểm thử thực tế riêng; đặc biệt forwarding, SSH, firewall, TLS và remount cần kế hoạch khôi phục phù hợp.
