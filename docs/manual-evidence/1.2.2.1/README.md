# CIS 1.2.2.1 — Updates, patches and security software reviewed

- **Phụ trách**: `member1`
- **Trang PDF CIS v2.0.0**: 147
- **Yêu cầu kiểm tra**: Kiểm tra gói chờ nâng cấp (`apt -s upgrade`), gói hold, gói bảo mật và dấu hiệu reboot.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: Tại lượt reaudit `20261220T082109Z-21022-27359`: `0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded` (bỏ qua `apt update` để audit read-only).
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/1.2.2.1/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 1.2.2.1](evidence-1.2.2.1.png) -->
