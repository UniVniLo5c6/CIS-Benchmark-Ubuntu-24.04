# Đối chiếu với CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0

Tài liệu người dùng cung cấp: SHA-256 `9486caebef04f5d3fbe534930ec4f88506ef6deb292d270ee578488cbc991736`. `controls.csv` ghi trang in
trong PDF cho đủ 28 ID, loại Automated/Manual và đường dẫn script nhóm đang chạy.

**Trạng thái mã:** Các script ở `audit/` và `remediation/` là bản triển khai
của nhóm. Không phải bản chép nguyên văn từ PDF, chưa được xác minh tương đương
từng điều kiện. Không sửa chúng hoặc đổi nhãn thành mã CIS gốc chỉ dựa vào việc
cùng ID. Bản PDF là nguồn có thẩm quyền cho việc đối chiếu.

Muốn có `cis-original/`, cần trích và soát thủ công từng khối lệnh với PDF:
kiểm tra dấu nháy, phép nối dòng, biến, Example/Note/Default Value và điều kiện
áp dụng. Sau đó lưu SHA-256 từng script nguyên văn, để adapter riêng xử lý output
và exit code. Bản trích văn bản tự động từ PDF có thể làm mất xuống dòng/escape,
không thể dùng trực tiếp làm shell script đáng tin cậy.

Điểm khác biệt đã xác nhận: mục **6.1.2.9**, trang 766, Audit trong PDF tìm
`StreamDriver="gtls"` trong cấu hình rsyslog; script nhóm dùng parser kiểm tra
action `omfwd` đang được include và chạy `rsyslogd -N1`. Đây là phép đánh giá
mở rộng, không phải mã nguyên văn. Ví dụ Remediation trong PDF dùng auth mode
`anon`; lab nhóm dùng `x509/name`. Nêu rõ khi báo cáo, không gộp hai chính sách.
