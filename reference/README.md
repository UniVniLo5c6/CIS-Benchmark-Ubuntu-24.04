# Đối chiếu với CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0

Tài liệu người dùng cung cấp: SHA-256 `9486caebef04f5d3fbe534930ec4f88506ef6deb292d270ee578488cbc991736`. `controls.csv` ghi trang in
trong PDF cho đủ 28 ID, loại Automated/Manual và đường dẫn script nhóm đang chạy.

Mở [Bash theo ID](../cis-original/README.md) để xem các lệnh đã trích.
Các wrapper trong `audit/`, phép chấm và các bước kiểm tra bổ sung là mã của nhóm.
Wrapper `remediation/` gọi [lệnh trích từ phần Remediation](../cis-original/remediation/README.md) khi có lệnh cụ thể. Trang in trong bảng là trang mở đầu
của mục, phần Audit có thể bắt đầu ở trang tiếp theo.

Mục TLS 6.1.2.9 tìm StreamDriver bằng grep, sau đó lab còn kiểm tra cấu hình được
nạp. Kết quả PASS chưa xác nhận được việc Logger đã nhận log qua mTLS.
