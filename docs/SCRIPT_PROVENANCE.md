# Nguồn và trạng thái của script

Đã có CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 do người dùng cung cấp.
[`reference/controls.csv`](../reference/controls.csv) chỉ rõ trang in trong PDF
cho đủ 28 ID và SHA-256 file nguồn. Bảng này xác nhận vị trí/loại mục, **không
xác nhận mã repo là bản chép nguyên văn**.

`audit/` và `remediation/` hiện là mã vận hành do nhóm tổng hợp từ repo Ansible
trước đây rồi refactor. Chúng **chưa được xác minh là bản chép nguyên văn** từ
CIS Ubuntu 24.04 Benchmark. Không đổi nhãn thành `cis-original/` hoặc tuyên bố
verbatim chỉ dựa vào tên ID, output PASS hay file nguồn trong `legacy/`.

Khi đối chiếu từng ID: số mục,
loại Automated/Manual, đoạn audit/remediation gốc, biến cần thay, phần Example,
Note, Default Value và điều kiện applicability. Lưu bản nguyên văn bất biến và
hash riêng. Mọi chỉnh sửa để chạy trên lab phải nằm ở adapter/wrapper, cùng
giải thích cách chuyển output/exit code thành PASS, FAIL, ERROR hoặc PENDING.

Cho đến khi việc đối chiếu hoàn tất, `commands/remote.py` dùng chính bộ
script đã kiểm thử trên Victim-02; nó giữ stdout/stderr và CSV đầy đủ nhưng
không biến các script này thành bằng chứng đã đạt nguyên văn CIS.
