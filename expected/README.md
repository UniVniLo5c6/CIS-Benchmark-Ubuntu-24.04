# Cách đọc expected/<ID>.json

Mỗi ID có một JSON với trang in bắt đầu, điều kiện hiển thị (`criterion`), công cụ cần có, danh sách `steps` theo thứ tự kèm SHA-256 và tên phép so sánh (`matcher`). Dữ liệu được đọc trong [lib/audit.py](../lib/audit.py) và [lib/expected.py](../lib/expected.py). Bản chụp JSON tại thời điểm chạy nằm trong `steps/<ID>/<phase>/result.json`.

| Matcher | Cách đánh giá |
|---|---|
| apt | Kiểm tra đủ và duy nhất hai giá trị trong values |
| empty | Từng bước phải không in gì. Kiểm tra mã thoát và lỗi riêng |
| lines | Mỗi bước khớp toàn bộ mẫu tương ứng trong fullmatch |
| access | Phân tích stat, loại file, UID/GID 0 và quyền theo mặt nạ max_mode |
| sysctl | Giá trị đang chạy, dòng cấu hình ưu tiên và xung đột trong /etc |
| listen | Đúng IP, cổng đã duyệt và socket thực tế |
| cramfs | Vắng mặt hoặc không nạp, có blacklist và install chặn module |
| tmout | Đọc chính xác một dòng kết luận từ Bash rồi kiểm tra thêm cấu hình |
| tls | Tìm gtls, kiểm tra include, action omfwd và cú pháp rsyslog |
| manual | Thu thành công là PENDING. Người duyệt ghi quyết định kèm lý do |

`lib/checks.sh` kiểm tra chéo một số mục theo chính sách lab, bao gồm dịch vụ, trạng thái gói, IP SSH, UFW, sysctl, module, TLS và TMOUT. Kết quả bổ sung có thể chặn PASS. Khi Bash không khớp nhưng parser của lab lại đạt ở SSH, TMOUT hoặc TLS thì ERROR để tránh sửa nhầm. Xem riêng `cis_output_matches`, `lab_check_rc` và `lab-check.out` nếu có.

Script gốc có thể kết thúc với mã 1 sau khi đã in kết quả do phép thử điều kiện cuối khối. Chỉ nhận trường hợp đã biết theo ID và kiểm tra nội dung. Ví dụ 5.4.3.2 phải có dòng **FAIL** và 7.1.13 phải có đủ phần báo cáo trước khi chấp nhận mã 1. Lỗi công cụ, sai hash, quá thời gian, lỗi đọc hoặc dữ liệu không phân tích được là ERROR. Chỉ FAIL kết luận được ở bước pre-check mới cho phép xét sửa.
