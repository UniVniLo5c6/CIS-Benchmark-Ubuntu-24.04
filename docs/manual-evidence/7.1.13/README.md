# CIS 7.1.13 — SUID and SGID files reviewed

- **Phụ trách**: `member3`
- **Trang PDF CIS v2.0.0**: 951
- **Yêu cầu kiểm tra**: Rà soát danh sách file có bit SUID/SGID, xác minh không có chương trình lạ.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: Thu được 42 file SUID (thuộc hệ điều hành chuẩn, `/snap/` và `/var/lib/containerd/`).
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/7.1.13/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 7.1.13](evidence-7.1.13.png) -->
