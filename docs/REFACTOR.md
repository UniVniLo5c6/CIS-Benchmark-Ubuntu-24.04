# Refactor từ upstream 0dfd3fe

Mục tiêu đã chốt: Bash assessment, console + CSV, defaults riêng, audit/re-audit dùng chung logic, remediation riêng, Manual thu minh chứng và con người kết luận. Không chuyển POSIX sh, không push tự động, không tác động EC2 trong phiên phát triển.

## Đường đi mới

`commands/audit.sh → lib/run.sh:cis_run → audit/<ID>.sh → lib/audit.py → cis-original/audit/<ID>/ → lib/expected.py và kiểm tra lab → lib/report.py:append/finish`.

`commands/remediate.sh → cis_run → remediate_one → pre-check → guard/phê duyệt/snapshot → remediation/<ID>.sh → post-check → CSV`.

`commands/review.sh → report.py:review`: khóa ghi, xác minh run/host/catalog/evidence, ghi reviews.csv và cập nhật Manual trong results.csv.

`commands/reaudit.sh → cùng audit scripts → lượt mới → report.py:compare`. Không chuyển trực tiếp trạng thái cũ thành PASS.

## Những điều giữ lại

- Phạm vi 20 Automated + 8 Manual, đúng danh sách gốc (không dùng danh sách khác của NT542).
- Tất cả source Ansible, bash gốc, template và README cũ trong legacy/ansible.
- Các remediation gốc được giữ khi phù hợp; audit tổng hợp các phép đo trước đây nằm rải trong YAML vào entrypoint Bash độc lập.
- `docs/original-scripts.json` giữ hash của 40 script gốc để truy nguồn.

## Thay đổi hành vi có chủ đích

- ERROR không được coi là FAIL để gọi sửa; mã lỗi cuối không bị xuất CSV che mất.
- Manual collector thành công là PENDING; quyết định PASS/FAIL cần tên người duyệt, lý do, host/run và hash đúng. Không có tự động chấm PASS cho SUID, dịch vụ hoặc journal policy.
- Chạy sai host/fixture, thiếu bản ghi, thay expected/config hay sửa evidence khiến baseline/review bị từ chối.
- Audit module không đọc được cây module là ERROR thay vì suy đoán module vắng. Module builtin được đưa ra FAIL để xem chính sách, không tự PASS vì không có .ko.
- /dev/shm không có mount riêng được ghi NOT_APPLICABLE chờ đối chiếu, không ẩn dưới PASS.
- Account permissions dùng bitmask, không so số đơn giản; remediation chỉ loại quyền dư, không nới 0600 lên 0644.
- Audit APT không thay dữ liệu effective bị thiếu bằng giá trị reference.
- TMOUT bỏ việc nhận chuỗi echo như cấu hình; cú pháp điều kiện/compound chưa hỗ trợ trả ERROR. Đây vẫn là phân tích tĩnh, không chứng minh timeout mọi shell/app.
- TLS audit đọc file include được nạp và action gtls, không lấy một comment hoặc file không include làm PASS. Cú pháp global/legacy chưa hỗ trợ được trả ERROR để xem lại.
- UFW bổ sung preflight, snapshot, timer và xác nhận phiên SSH mới. Bản gốc không có timer cho rule này.
- Report chứa commit và tree hash/dirty để không nhầm code chưa commit với bản HEAD nguyên trạng.

## Ranh giới kiểm chứng

Không khẳng định tất cả rule đã được tái chứng nhận theo CIS v2.0.0; đợt kiểm tra Bash trên EC2 không bao gồm thay đổi gói, dịch vụ hoặc thử rollback thật. Các fixture kiểm tra hợp đồng, phân loại lỗi, CSV, Manual, tính nguyên vẹn và một số parser. Legacy giữ để đối chiếu chứ không phải đường chạy song song được bảo đảm tích hợp sau refactor.

Ưu tiên thử trên lab riêng: audit 28 mục; review đủ tám Manual; thử một FAIL có snapshot; thử timeout rollback UFW/SSH; thử mất kết nối; xác minh Nginx/mTLS/log sau đổi; kiểm tra persist sau reboot. Luôn ghi actual, phạm vi và phần bị bỏ qua.
