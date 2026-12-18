# Nguồn và trạng thái của script

`audit/` và `remediation/` hiện là mã vận hành do nhóm tổng hợp từ repo Ansible
trước đây rồi refactor. Chúng **chưa được xác minh là bản chép nguyên văn** từ
CIS Ubuntu 24.04 Benchmark. Không đổi nhãn thành `cis-original/` hoặc tuyên bố
verbatim chỉ dựa vào tên ID, output PASS hay file nguồn trong `legacy/`.

Khi có tài liệu Benchmark đúng edition/profile, đối chiếu cho từng ID: số mục,
loại Automated/Manual, đoạn audit/remediation gốc, biến cần thay, phần Example,
Note, Default Value và điều kiện applicability. Lưu bản nguyên văn bất biến và
hash riêng. Mọi chỉnh sửa để chạy trên lab phải nằm ở adapter/wrapper, cùng
giải thích cách chuyển output/exit code thành PASS, FAIL, ERROR hoặc PENDING.

Cho đến khi việc đối chiếu hoàn tất, `deployment/remote.py` dùng chính bộ
script đã kiểm thử trên Victim-02; nó giữ stdout/stderr và CSV đầy đủ nhưng
không biến các script này thành bằng chứng đã đạt nguyên văn CIS.
