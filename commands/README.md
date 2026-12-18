# Lệnh dành cho thành viên nhóm

| Lệnh | Đọc gì | Ghi gì | Kết quả console |
|---|---|---|---|
| `audit.sh` | `defaults/`, `audit/<ID>.sh`, trạng thái Victim | run mới: CSV, evidence, stderr, metadata | ID, trạng thái, RUN_DIR |
| `remediate.sh` | baseline audit, `remediation/<ID>.sh`, approval | snapshot và run sửa, pre/post evidence | ALREADY_COMPLIANT / SKIPPED / FIXED / FAILED / ERROR |
| `reaudit.sh` | baseline và **cùng** `audit/<ID>.sh` | run mới + comparison.csv | trạng thái trước/sau |
| `review.sh` | evidence của mục Manual | reviews.csv | quyết định và người duyệt |
| `summary.sh` | run trên đúng Victim | không ghi | kiểm tra toàn vẹn, số trạng thái |
| `confirm.sh` | run sửa network còn pending | confirmation.json | xác nhận đường SSH/dịch vụ mới |
| `remote.py` | SSH inventory, cấu hình lab, commit | triển khai lên Victim; sao report về Controller/local | output Victim nguyên dạng |
| `show.py` | bản sao run đã thu | không ghi | bảng kết quả hoặc output một ID |

Ví dụ trên Victim: `sudo bash commands/audit.sh --rule 7.1.3`.
Ví dụ trên local: `python3 commands/remote.py audit --rule 7.1.3 --ssh-config ... --config ... --output ...`.
Xem [hướng dẫn chạy từ xa](../deployment/REMOTE_WORKFLOW.md).

Muốn dùng lại tên lệnh cũ trong terminal local: `source commands/aliases.sh`.
Các hàm `cis-audit`, `cis-reaudit`, `cis-remediate`, `cis-show`, `cis-connect`,
`cis-ssh`, `cis-ip` gọi workflow Bash mới. `cis-ip` chỉ xem IP AWS hiện tại;
không sửa security group. `cis-remediate` là dry-run trừ khi thêm `--apply`.

Mã thoát wrapper: 0 đạt hết, 1 có FAIL, 2 có ERROR/report lỗi, 3 còn
PENDING/SKIPPED/NOT_APPLICABLE. Manual thu được dữ liệu chỉ là PENDING.
