# Nguồn và trạng thái của script

Đã có CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 do người dùng cung cấp.
[`reference/controls.csv`](../reference/controls.csv) chỉ rõ trang in trong PDF
cho đủ 28 ID và SHA-256 file nguồn. Bảng này xác nhận vị trí/loại mục, **không
xác nhận mã repo là bản chép nguyên văn**.

[Bản trích Bash](../cis-original/README.md) gồm 41 tệp. Mã tra cứu SHA-256 của từng
tệp nằm trong [expected](../expected/README.md). `docs/original-scripts.json` chỉ
truy nguồn 40 script Ansible cũ. Các wrapper, parser và mã remediation là phần
triển khai của repo. Không có bước AI sinh hoặc sửa lệnh trong khi audit.
