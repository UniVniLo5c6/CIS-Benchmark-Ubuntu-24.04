# Đề xuất topo tách vùng cho CIS Ubuntu 24.04

Đây là phương án **Controller private ban đầu**, được giữ để đối chiếu thiết kế.
Bộ máy `-v3` hiện dùng Controller public cho nhóm SSH qua OVPN; xem
[network-v3.mmd](network-v3.mmd) và [AWS_V3.md](../deployment/AWS_V3.md).
Xem
[network-current.mmd](network-current.mmd) cho hiện trạng 2 EC2 cùng public
subnet và [network-target.mmd](network-target.mmd) để đưa vào slide. IP public
có thể đổi; dùng vai trò và SG trong sơ đồ, không dùng IP làm danh tính lâu dài.

## Vì sao cần tách

Hiện Controller-02 và Victim-02 cùng public subnet, cùng SG. Inbound SSH của SG
có 0.0.0.0/0; Victim giảm phơi nhiễm bằng ListenAddress private và UFW nhưng
SG không thể hiện ranh giới vai trò. Controller vừa làm jump host vừa nhận log
và báo cáo, nên nếu nó bị chiếm quyền, attacker có đường tới Victim và bằng
chứng. Ba container demo dùng Docker host networking: không có network namespace
riêng cho Nginx/WordPress/MariaDB; port mapping Docker không có hiệu lực.
Những điều này tăng bề mặt tấn công, nhưng không đủ dữ liệu để định lượng xác
suất tấn công thành công.

## Các vùng và vai trò đích

| Vùng | Thành phần | Inbound tối thiểu | Dữ liệu đi ra |
|---|---|---|---|
| Quản trị private | Controller; SSH/Ansible chỉ điều phối, Git và CSV | Session Manager hoặc VPN; SSH từ admin khi thật cần | SSH 22 tới Victim, nhận CSV qua phiên SSH |
| Workload private | Victim Ubuntu 24.04; Bash runner, UFW, Docker demo | SSH 22 chỉ từ SG Controller | TLS 6514 tới log collector, DNS, cập nhật gói |
| Logging private | EC2 rsyslog collector riêng | TCP 6514 chỉ từ SG Victim | Lưu/backup log theo chính sách |
| Egress | NAT gateway hoặc proxy/endpoint phù hợp | Không nhận kết nối ứng dụng | Apt/security updates có kiểm soát |

Controller không là router/NAT. Victim và log collector không cần public IP.
Nếu dùng Session Manager để quản trị private, phải xác nhận IAM role, agent,
đường tới dịch vụ SSM qua NAT hoặc VPC endpoints và policy phiên. Nếu Learner
Lab không hỗ trợ hoặc chi phí cao, phương án trung gian là Controller ở public
subnet với SSH 22 chỉ từ IP quản trị /32; Victim và logger ở private subnet.
Không chuyển subnet trước khi chứng minh đường SSH, DNS, apt và TLS mới hoạt
động. SG theo vai trò hỗ trợ tham chiếu SG cùng VPC qua private IP.

Ứng dụng demo có thể ở Victim để kiểm tra tác động hardening, nhưng chuyển ba
container sang Docker bridge riêng: Nginx là lối vào, WordPress chỉ nhận từ
Nginx, MariaDB chỉ nhận từ WordPress. Trong lab không mở cổng ứng dụng ra
Internet; dùng SSH tunnel hoặc luồng kiểm thử có allowlist. Host networking
hiện tại cần đổi cấu hình ứng dụng và kiểm tra health, không chỉ sửa sơ đồ.

## Luồng vận hành và điểm kiểm chứng

1. Local chọn commit; `commands/remote.py` đưa release tới Victim qua Controller.
2. Victim chạy `commands/audit.sh`, đọc package/service/file/kernel/network;
   stdout, stderr, mã thoát được ghi vào run riêng.
3. `lib/report.py` ghi metadata, results.csv và hash evidence; report được
   chép về Controller/local qua SSH. Manual thu dữ liệu rồi để PENDING.
4. Remediation yêu cầu baseline hợp lệ, dry-run mặc định; precheck → snapshot
   → sửa khi `--apply` và approval tương ứng → postcheck. Snapshot file ở
   `/var/backups/cis-layout`, không tự rollback package/service.
5. Reaudit gọi **cùng** `audit/<ID>.sh`, ghi run mới và comparison.csv. Người
   đánh giá đọc cả trạng thái và evidence, không chỉ tổng số PASS.
6. Rsyslog của Victim dùng omfwd/gtls gửi log tới collector; xác nhận cấu hình
   và TLS handshake chưa thay cho thử gửi marker và thấy nó trong file nhận.

## Triển khai theo giai đoạn

1. Thu hẹp SSH SG hiện có bằng SG riêng Controller/Victim, kiểm tra kết nối
   mới trước khi gỡ SG cũ. Giữ hai EC2 và đường report hiện tại.
2. Tách log collector khỏi Controller, kiểm chứng TLS và giao log end-to-end.
3. Chuyển Victim/logger sang private subnet, chuẩn bị egress apt và đường quản
   trị phù hợp, rồi bỏ public IP.
4. Chuyển demo sang Docker bridge, giới hạn luồng Nginx → WordPress → MariaDB.
5. Khi thật sự vận hành, cân nhắc AZ dự phòng, backup/retention, quản lý secret,
   patching và kiểm tra phục hồi. Không cần OpenTofu trong giai đoạn lab này.

## Giới hạn khẳng định CIS

`reference/controls.csv` xác định trang của 28 mục CIS v2.0.0; các script
hiện là bản nhóm biên soạn, chưa được xác minh nguyên văn/tương đương từng
điều kiện. PASS của runner có nghĩa đạt điều kiện đang được triển khai trong
repo. Muốn khẳng định mapping CIS cần đối chiếu audit, remediation, profile,
applicability và output từng mục với PDF, rồi thử PASS/FAIL/ERROR trên fixture
và Ubuntu 24.04 thực. AI chỉ hỗ trợ soạn/so sánh; người đánh giá ký quyết định.
