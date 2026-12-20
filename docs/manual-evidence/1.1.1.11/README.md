# CIS 1.1.1.11 — Unused filesystem modules reviewed

- **Phụ trách**: `member3`
- **Trang PDF CIS v2.0.0**: 62
- **Yêu cầu kiểm tra**: Rà soát các module filesystem còn nạp được nhưng không sử dụng trước khi quyết định tắt.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: Còn một số module FS kernel AWS chưa blacklist ngoài `cramfs` (`hfs`, `udf`, `ocfs2`...). Cần ghi rõ quyết định theo chính sách lab.
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/1.1.1.11/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 1.1.1.11](evidence-1.1.1.11.png) -->
