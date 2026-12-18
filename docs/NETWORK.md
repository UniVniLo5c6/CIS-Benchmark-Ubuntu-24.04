# Sơ đồ mạng và định hướng hạ tầng

Đối chiếu trực tiếp bằng AWS API, SSH, UFW, socket và Docker inspect ngày
18/12/2026. Chỉ hai máy có hậu tố **-02** thuộc cặp đang sử dụng. Các tài nguyên
Controller/Victim cũ và Victim test không nằm trong luồng triển khai này.

## Hiện trạng đã xác minh

| Thành phần | Cấu hình thực tế |
|---|---|
| Region / AZ | us-east-1 / us-east-1a |
| VPC | vpc-0ff496fbbefc05ef0, default VPC, 172.31.0.0/16 |
| Subnet của cả hai máy | subnet-048ffb32f2f453bbd, 172.31.80.0/20 |
| Route table | rtb-0dbcd07f78b2d97f7, main table; subnet không có association riêng |
| Routes | 172.31.0.0/16 → local; 0.0.0.0/0 → igw-0f2b212258d33568b |
| Controller-02 | i-076a5900d0fddf25d; private 172.31.90.33; public 13.220.157.220 |
| Victim-02 | i-0d9a9e5b58300f662; private 172.31.82.222; public 18.207.210.56 |
| EC2 | Cả hai t3.small, Ubuntu 24.04.5 LTS, key pair vockey |
| SG hiện tại | Cả hai dùng sg-028e9bbc7de7f690b, cis-benchmark-fresh-sg |
| Network ACL | acl-01ca12b6aa36703d3; IPv4 allow all inbound/outbound trước implicit deny |
| DNS của Victim | 172.31.0.2 qua systemd-resolved |

**Cả hai máy đang ở public subnet.** Không gọi Victim là máy trong private
subnet chỉ vì SSH sử dụng private IP. Phân loại public subnet dựa vào route
tới Internet Gateway; tiếp cận được một cổng hay không còn tùy SG và host.
Xem [AWS: route table](https://docs.aws.amazon.com/vpc/latest/userguide/route-table-options.html).

Public IPv4 có thể đổi sau stop/start. Dùng instance ID và tag để tra IP trước
mỗi phiên lab; không lấy IP trong slide hoặc file ví dụ làm cấu hình lâu dài.

### Security group và firewall trên host

- SG inbound TCP 22 có nguồn 0.0.0.0/0, các /32 quản trị và self-reference.
  Các /32 hiện tại không làm rule 0.0.0.0/0 hẹp lại.
- SG inbound TCP 6514 chỉ từ cùng SG; egress SG cho phép mọi IPv4.
- Controller đang nghe SSH 0.0.0.0:22 / [::]:22, rsyslog ở 172.31.90.33:6514;
  UFW trên Controller inactive. Đây là nơi cần ưu tiên thu hẹp nguồn SSH.
- Victim chỉ nghe SSH 172.31.82.222:22; UFW active, deny incoming/outgoing,
  cho SSH từ 172.31.90.33 và cho egress TLS, DNS, HTTP/HTTPS, NTP, DHCP đã thấy.
- TCP 6514 cho phép trong SG không có nghĩa hai máy đều là receiver; socket
  receiver chỉ được xác minh trên Controller.

SSH public vào Victim không thành công trong kiểm tra trước, nhưng SSH private
qua Controller thành công. Điều đó phù hợp với ListenAddress và UFW của Victim;
không được suy ra SG đã giới hạn SSH đúng theo vai trò.

### Luồng thực thi và luồng dữ liệu

| Nguồn → đích | Giao thức | Mục đích |
|---|---|---|
| Local → Controller public IP | TCP 22 | SSH jump, quản lý và truyền source |
| Controller private IP → Victim private IP | TCP 22 | SSH chạy Bash và truyền dữ liệu |
| Victim → Controller | Dữ liệu trả về trong phiên SSH | CSV, metadata, evidence, stderr |
| Victim → Controller private IP | TCP 6514, TLS | Rsyslog chuyển log tag cis-nginx |
| Victim → 172.31.0.2 | UDP/TCP 53 | DNS |
| EC2 → package repositories | TCP 80/443, qua IGW | Cập nhật metadata và cài dependency |
| Browser local → SSH tunnel → Victim loopback | Local 18080 → 127.0.0.1:8080 | Xem demo mà không mở inbound 8080 |

Controller là SSH jump host và nơi nhận log, **không phải router/NAT**.
Luồng cập nhật package của Victim đi theo route table tới IGW. Không bật
ip_forward trên Controller hoặc Victim để phục vụ ProxyJump.

Không mở thêm inbound port để nhận CSV: SSH dùng kết nối TCP đã thiết lập;
SG là stateful. Tham khảo [AWS: security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html).

### Ứng dụng thực tế trên Victim

Docker inspect xác nhận ba container `cis-nginx`, `cis-wordpress`,
`cis-mariadb` đều dùng **network=host**, không có port mapping Docker.
Socket đã thấy: Nginx 127.0.0.1:8080, Apache 127.0.0.1:8081 và MariaDB
127.0.0.1:13306. Các port này nghe loopback của host. Không biểu diễn chúng
thành ba máy EC2 hoặc ba subnet riêng trong topo. Việc thấy container không
đồng nghĩa đã kiểm chứng mọi chức năng của WordPress/database.

Rsyslog hiện chỉ forward khi programname=cis-nginx, đích 172.31.90.33:6514,
peer cis-controller-02. Receiver dùng peer cis-victim-02 và ghi vào
`/var/log/cis-remote/nginx.log`. Không tuyên bố toàn bộ log hệ thống được chuyển
đi khi mới kiểm chứng cấu hình này.

### Mermaid hiện trạng

File nguồn để đưa vào slide: [network-current.mmd](network-current.mmd).

```mermaid
flowchart LR
    L["Local"] -->|"SSH 22 / public IP"| C
    subgraph AWS["us-east-1 · VPC 172.31.0.0/16"]
        subgraph S["Public subnet 172.31.80.0/20 · SG đang dùng chung"]
            C["Controller-02<br/>13.220.157.220 / 172.31.90.33<br/>SSH, nhận log, lưu báo cáo"]
            V["Victim-02<br/>18.207.210.56 / 172.31.82.222<br/>Bash assessment + ứng dụng loopback"]
        end
        I["IGW · route 0.0.0.0/0"]
    end
    C -->|"SSH 22 / private IP"| V
    V -->|"CSV + evidence trong SSH"| C
    V -->|"Log cis-nginx / TLS 6514"| C
    C --> I
    V --> I
```

## Đích đề xuất cho giai đoạn ổn định

Giữ hai EC2, VPC, subnet và IGW hiện có. Không thêm OpenTofu, NAT gateway,
load balancer hoặc Kubernetes trong bước này. Chuẩn hóa source/config/report
theo [hướng dẫn triển khai](../deployment/README.md) trước khi tăng quy mô.

Thay đổi mạng đề xuất, **chưa áp dụng**:

| SG theo vai trò | Inbound đề xuất |
|---|---|
| Controller | TCP 22 từ public IP quản trị /32 được duyệt; TCP 6514 từ SG Victim |
| Victim | TCP 22 từ SG Controller; không mở inbound cổng ứng dụng |

SG reference cho phép liên lạc theo private IP giữa các instance mang SG phù
hợp; xem [AWS: security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).
Giữ egress SG hiện tại trong giai đoạn chuyển đổi, đo lại DNS/package/TLS và
allowlist UFW trước khi tính chuyện thu hẹp tiếp. Phải bỏ SG cũ khỏi NIC đích
sau khi xác nhận SG mới, vì gắn đồng thời SG cũ rộng sẽ vẫn cho phép lưu lượng
theo hợp các rule. SG cũ đang được chia sẻ; không sửa hoặc xóa nó hàng loạt.

Giữ public IP cho egress qua IGW ở bước này. Nếu bỏ public IP hoặc chuyển
Victim sang private subnet, phải thiết kế lại đường ra repository; Controller
không tự cung cấp đường ra Internet. Chưa cần thực hiện chuyển subnet để đạt
mốc hệ thống audit ổn định.

Thứ tự khi triển khai rule mới: thêm SG theo vai trò → xác nhận phiên SSH mới
và TLS → gỡ SG cũ trên đúng hai NIC → kiểm tra lại. Không đóng phiên quản trị
đang hoạt động trước khi kiểm chứng đường vào mới.

File sơ đồ đề xuất riêng: [network-proposed.mmd](network-proposed.mmd).
