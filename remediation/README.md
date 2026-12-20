# Remediation và kiểm chứng theo ID

Từ Ubuntu local hoặc Controller đã có alias, chạy `cis-audit` để lấy Run ID mới. Lưu ID đó vào biến `baseline` bằng cách dán khi được nhắc.

```bash
read -rp "Run ID audit: " baseline
cis-remediate --baseline "$baseline" --rule 5.4.3.2
cis-remediate --baseline "$baseline" --rule 5.4.3.2 --apply
cis-reaudit --baseline "$baseline"
cis-show 5.4.3.2
```

`cis-show ID` chọn phép đo audit hoặc reaudit. Để xem bằng chứng sửa, dùng `cis-show "$run" --rule 5.4.3.2` với biến run trỏ tới thư mục in sau Collected của remediation.

## Luồng chạy trên Victim

1. `lib/run.sh` xác thực host, phạm vi, cấu hình và baseline. Đo lại bằng chính wrapper Audit. Chỉ FAIL tại thời điểm này mới được xét sửa.
2. Với `--apply`, kiểm tra các phê duyệt liên quan và lưu bản sao dưới `/var/backups/cis-layout/<run>/<ID>/`. Không khôi phục được mọi thay đổi dịch vụ hay gói chỉ bằng cách chép file.
3. `lib/fix.py` kiểm tra SHA-256 theo [kế hoạch từng ID](../cis-original/remediation/). Wrapper trong thư mục này gọi từng đoạn đã trích bằng `cis_step`. Bản gốc lưu độc lập, không chạy trực tiếp vì có lệnh thay thế, bước điều kiện và lệnh ghi hệ thống.
4. Đo lại ngay sau lần chạy sửa. Xem `steps/<ID>/before/`, `fix/`, `current/` trong báo cáo. Mỗi thư mục có result.json, stdout và stderr theo bước. Thư mục evidence lưu thêm output gộp. Lần reaudit độc lập tạo comparison.csv với baseline gốc.

| Kết quả | Cách đọc |
|---|---|
| SKIPPED | Đã đạt trước khi sửa, chạy thử, chưa phê duyệt hoặc chưa rõ phạm vi. Xem reason để phân biệt |
| FIXED | Pre-check FAIL, bước sửa thành công, post-check PASS và đã xác nhận mạng khi cần |
| FAILED | Bước sửa đã chạy thành công nhưng phép đo vẫn FAIL |
| ERROR | Không đo được, lỗi kiểm tra mã nguồn, sao lưu hoặc thực thi |
| PENDING_CONFIRMATION | Đang đợi xác nhận từ phiên SSH mới trước khi hủy hẹn giờ khôi phục |

Nếu chỉ có FIXED và SKIPPED do đã đạt, mã thoát là 0. Nếu còn bước bị hoãn hoặc chạy thử trên FAIL, mã thoát là 3. FAILED trả 1 và ERROR ưu tiên trả 2. Tám mục Manual không được sửa tự động.

## Thay đổi có tác động đến lab

- `--approve-shm` cho phép sửa fstab và remount /dev/shm. Kiểm tra ứng dụng dùng bộ nhớ chia sẻ trước.
- `--approve-forwarding` cho phép ba mục IPv4 dùng sysctl --system, có thể nạp lại thông số khác và ảnh hưởng Docker. Dùng một lượt riêng cho nhóm này. Trước khi sửa, lưu cấu hình và trạng thái forwarding rồi đặt hẹn giờ khôi phục 5 phút. Khi chạy từ xa, nếu không kèm phê duyệt SSH/UFW, công cụ mở phiên SSH mới để xác minh lại dịch vụ và kết quả trước khi hủy hẹn giờ. Nếu không xác nhận được, kiểm tra timer và chạy lại audit sau khôi phục. Hẹn giờ bảo vệ các tệp đã lưu và giá trị forwarding, không hoàn tác tất cả các sysctl khác. Không tự khởi động lại Docker. Kiểm tra lại khi Docker hoặc máy khởi động lại.
- `--approve-ssh`, `--approve-firewall`, `--approve-tls` tiếp tục yêu cầu đồng ý riêng. SSH và UFW cần xác nhận thủ công từ phiên SSH mới.
- TMOUT áp dụng cho Bash đăng nhập mới, giới hạn chờ lệnh 900 giây. Wrapper bảo vệ shell dash khỏi lệnh typeset. Apport chọn nhánh dừng và mask, không dùng apt purge.
