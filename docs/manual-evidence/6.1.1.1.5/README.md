# CIS 6.1.1.1.5 — Journald rotation reviewed

- **Phụ trách**: `member4`
- **Trang PDF CIS v2.0.0**: 743
- **Yêu cầu kiểm tra**: Đối chiếu cấu hình xoay vòng journald (`SystemMaxUse`, `SystemKeepFree`, `RuntimeMaxUse`, `RuntimeKeepFree`, `MaxFileSec`) với chính sách nội bộ.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: Các tham số trong cấu hình hiện đang ở trạng thái comment mặc định (`#MaxFileSec=1month`, `#SystemMaxUse=`...). Cần ghi rõ quyết định theo chính sách lab.
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/6.1.1.1.5/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 6.1.1.1.5](evidence-6.1.1.1.5.png) -->
