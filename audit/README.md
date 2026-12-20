# Wrapper Audit theo ID

`commands/audit.sh` và `commands/reaudit.sh` dùng chung các wrapper `audit/<ID>.sh`. Mỗi wrapper gọi `lib/audit.sh` rồi `lib/audit.py` trên máy được đánh giá.

- [Bash trích từ PDF](../cis-original/README.md) nằm ở `cis-original/audit/<ID>/`.
- [Điều kiện đối chiếu](../expected/README.md) nằm ở `expected/<ID>.json`.
- Mã trả về của wrapper là 0 khi đạt hoặc thu xong Manual, 1 khi FAIL, 2 khi ERROR và 4 khi cần xem phạm vi áp dụng. Runner gán PENDING cho Manual thu thành công.
- Xem kết quả với `cis-show 1.2.1.2`. Mở `steps/1.2.1.2/current/` trong thư mục Collected để xem từng luồng và mã thoát.
