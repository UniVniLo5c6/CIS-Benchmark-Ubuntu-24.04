# Remediation theo CIS ID

Chỉ có script cho Automated. Người dùng gọi `commands/remediate.sh` với một
baseline audit hợp lệ. Mặc định dry-run; `--apply` mới có quyền sửa. Wrapper
kiểm tra trước, snapshot, gọi `<ID>.sh`, rồi gọi lại audit để kiểm tra sau.

Run chứa evidence trước/sau, `evidence/<ID>.fix.txt` và
`stderr/<ID>.fix.log`; snapshot ở `/var/backups/cis-layout/<run>/<ID>/`.
`commands/show.py` hiển thị cả output sửa. SSH/UFW/TLS có approval riêng;
không chạy sửa toàn hệ thống chỉ vì một mục FAIL.

Script hiện tại là bản triển khai của nhóm, xem [nguồn](../reference/README.md).
