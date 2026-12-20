# CIS 6.2.3.30 — Running and on-disk audit configuration reviewed

- **Phụ trách**: `member1`
- **Trang PDF CIS v2.0.0**: 877
- **Yêu cầu kiểm tra**: Đối chiếu `augenrules --check` và danh sách luật runtime (`auditctl -l`) với `/etc/audit/audit.rules`.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: `/usr/sbin/augenrules: No change`; cấu hình runtime và on-disk đồng nhất.
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/6.2.3.30/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 6.2.3.30](evidence-6.2.3.30.png) -->
