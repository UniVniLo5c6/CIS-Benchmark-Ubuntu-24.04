# Ý nghĩa của default value

Một thư mục chứa các loại dữ liệu khác nhau, tách rõ vai trò:

| File | Vai trò | Được dùng để kết luận PASS? |
|---|---|---|
| expected.env | Các giá trị số mong đợi được chuyển từ task/script repo gốc | Có, qua hàm kiểm tra tương ứng |
| ../expected/<ID>.json | Điều kiện output của mỗi mục Automated | Có, kết hợp mã thoát audit; vẫn là bản diễn giải repo |
| controls.csv | ID, member, loại, tên, expected mô tả và provenance | Phạm vi/báo cáo; không thực thi chuỗi expected như code |
| lab.env.example → lab.env | IP, TLS peer, port, DNS và ghi chú chính sách lab | Chỉ với điều kiện cần bối cảnh tương ứng |
| ubuntu-reference.csv | Giá trị “default” được nguồn gốc khai báo | Không; đây không phải baseline đã đo hay tài liệu AMI đã xác minh |

Phần Example thường đưa một phương án cấu hình. Phần Note có thể chỉ ra ngoại lệ hoặc tác động. Phần Default Value mô tả trạng thái mặc định của sản phẩm. Điều kiện đánh giá phải lấy từ Audit cùng profile/applicability, không suy ra rằng mọi giá trị trong Example đều bắt buộc, hoặc giống default là PASS.

Ví dụ: Recommends=1 có thể là reference Ubuntu được nguồn khai báo, còn expected của rule đang xét là 0. Journald SystemMaxUse/MaxFileSec là ví dụ chính sách; người duyệt phải đối chiếu nhu cầu lưu trữ, không hardcode ví dụ thành PASS cho Manual.

Không có PDF Benchmark chính thức trong checkout để xác minh lại tất cả nhãn/default. `provenance` chỉ ra file nguồn trong legacy; `verification` của ubuntu-reference.csv ghi rõ chưa đo/xác minh. Nên bổ sung cột tài liệu/mục/trang/phiên bản đã đối chiếu khi nhóm có tài liệu gốc, không tự bịa giá trị còn thiếu.

Expected constants không thể bị lab.env ghi đè. Đổi expected.env là thay đổi định nghĩa đánh giá, cần code review và test; baseline cũ sẽ không được dùng để so sánh âm thầm với định nghĩa mới.
