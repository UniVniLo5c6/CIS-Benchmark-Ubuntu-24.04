# CIS 2.1.4 — Listening services reviewed

- **Phụ trách**: `member2`
- **Trang PDF CIS v2.0.0**: 268
- **Yêu cầu kiểm tra**: Rà soát toàn bộ socket TCP/UDP đang nghe (`ss -lntup`) so với mục đích sử dụng của máy Victim.
- **Kết quả quan sát (`cis-victim-v3`, commit `1ad172d`)**: Ngoài loopback (`127.0.0.1:8080`, `:53`, `:323`, `:34113`) chỉ nghe `172.31.97.46:22` (`sshd`) và `172.31.97.46%ens5:68` (DHCP).
- **Quyết định đánh giá (`commands/review.sh`)**: `PENDING` *(cập nhật thành `PASS` hoặc `FAIL`)*
- **Người duyệt (`--reviewer`)**: 
- **Lý do (`--reason`)**: 

## Ảnh minh chứng
Thả ảnh chụp màn hình (`*.png`, `*.jpg`) vào thư mục này (`docs/manual-evidence/2.1.4/`) và chèn link Markdown bên dưới:

<!-- Ví dụ: ![Minh chứng 2.1.4](evidence-2.1.4.png) -->
