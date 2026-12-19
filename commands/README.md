# Lệnh dành cho thành viên nhóm

| Lệnh | Đọc gì | Ghi gì | Kết quả console |
|---|---|---|---|
| `audit.sh` | `defaults/`, `audit/<ID>.sh`, trạng thái Victim | run mới: CSV, evidence, stderr, metadata | ID, trạng thái, RUN_DIR |
| `remediate.sh` | baseline audit, `remediation/<ID>.sh`, approval | snapshot và run sửa, pre/post evidence | ALREADY_COMPLIANT / SKIPPED / FIXED / FAILED / ERROR |
| `reaudit.sh` | baseline và **cùng** `audit/<ID>.sh` | run mới + comparison.csv | trạng thái trước/sau |
| `review.sh` | evidence của mục Manual | reviews.csv | quyết định và người duyệt |
| `summary.sh` | run trên đúng Victim | không ghi | kiểm tra toàn vẹn, số trạng thái |
| `confirm.sh` | run sửa network còn pending | confirmation.json | xác nhận đường SSH/dịch vụ mới |
| `remote.py` | SSH inventory, cấu hình lab, commit | triển khai lên Victim; sao report về Controller/local | trạng thái, ID, tên tiêu chí, tổng kết; `--verbose` hiện log đầy đủ |
| `show.py` | bản sao run đã thu | không ghi | bảng kết quả hoặc output một ID |

Với mỗi ID Automated, `expected/<ID>.json` chứa criterion và các mẫu output
phải xuất hiện khi audit script trả mã 0. `cis-show ID` in cả điều kiện đó,
output gốc và stderr. `FIXED` chỉ là post-check sau sửa; `SKIPPED` là chưa sửa;
reaudit `PASS` mới là phép đo riêng sau sửa.
Console in `Running ...` ngay khi bắt đầu và hiển thị mỗi tiêu chí thành hai
hoặc ba dòng tùy chiều rộng terminal. `Output` thực tế và `Expected` dài
được rút gọn trên màn hình, còn bản đầy đủ nằm trong report. Trạng thái và hai
nhãn Output/Expected tự tô màu trong terminal; `NO_COLOR=1`
tắt màu. Thêm `--verbose` để hiện log đầy đủ. Report luôn giữ stdout/stderr gốc.

Ví dụ trên Victim: `sudo bash commands/audit.sh --rule 7.1.3`.
Ví dụ trên local: `python3 commands/remote.py audit --rule 7.1.3 --ssh-config ... --config ... --output ...`.
Xem [hướng dẫn chạy từ xa](../deployment/REMOTE_WORKFLOW.md).

Muốn dùng tên lệnh ngắn trên local hoặc Controller-v3:
`source commands/aliases.sh`. Mặc định alias chọn `cis-victim-v3`,
`cis-controller-v3`, `cis-logger-v3`. Trên local, cấu hình riêng nằm ở
`deployment/ssh_config.v3.local` và `deployment/lab.env.v3.local`; trên
Controller, `~/.bashrc` đặt đường dẫn cấu hình ở `~/.ssh/cis-v3.conf` và
`~/cis-v3-lab.env`. Các hàm `cis-audit`, `cis-reaudit`, `cis-remediate`,
`cis-show`, `cis-connect`, `cis-ssh`, `cis-logger`, `cis-ip` dùng cùng workflow.
`cis-ip` chỉ gọi AWS CLI nếu máy có cài; `cis-remediate` là dry-run trừ khi
thêm `--apply`. Muốn chọn lab `-02`, đặt lại `CIS_ALIAS_HOST`,
`CIS_ALIAS_CONTROLLER`, `CIS_ALIAS_SSH_CONFIG` và `CIS_ALIAS_LAB_CONFIG`
trước khi source file.
`cis-refresh` chạy **trên máy local có AWS credential**, lấy IPv4 public hiện
tại và chỉ thêm SSH 22 vào Security Group của `cis-controller-v3` khi thiếu.
Mặc định chỉ chấp nhận IP OVPN `103.232.121.60`; `cis-refresh --check` chỉ xem,
`cis-refresh --allow-new-ip` cho phép IP khác khi OVPN đổi. Lệnh không xóa
rule cũ. Không chạy trên Controller vì IP xuất phát từ đó không phải IP OVPN
của thành viên.
`cis-show` không đối số chọn lượt audit/reaudit đầy đủ mới nhất; `cis-show ID`
chọn lượt audit/reaudit mới nhất có ID đó. Đưa đường dẫn run cụ thể để xem
kết quả remediation.

Mã thoát wrapper: 0 đạt hết, 1 có FAIL, 2 có ERROR/report lỗi, 3 còn
PENDING/SKIPPED/NOT_APPLICABLE. Manual thu được dữ liệu chỉ là PENDING.
