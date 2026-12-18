# Audit theo CIS ID

Mỗi `<ID>.sh` đọc trạng thái host hoặc thu minh chứng. `commands/audit.sh` gọi
chúng theo danh sách trong `defaults/controls.csv`; `commands/reaudit.sh` gọi
lại **chính các file này**. Automated dùng rc 0 PASS, 1 FAIL, 2 ERROR, 4 cần
xét applicability. Manual thu thành công vẫn PENDING cho người đánh giá.

Stdout đi vào `evidence/<ID>.txt`, stderr đi vào `stderr/<ID>.log` của run;
`results.csv` ghi trạng thái, lý do và SHA-256 evidence. Xem toàn bộ output
bằng `python3 commands/show.py RUN_DIR --rule <ID>` trên bản report đã thu.

Nguồn và giới hạn mã: [reference/README.md](../reference/README.md).
