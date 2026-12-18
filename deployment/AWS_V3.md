# AWS CIS lab v3

Kiểm kê và triển khai ngày 18/12/2026 tại `us-east-1`, tài khoản Learner Lab.
Giữ nguyên các EC2 cũ; chỉ tài nguyên có tag `Project=NT542-CIS-v3` thuộc bộ
máy này. Đây là lab một AZ, chưa có dự phòng hay backup ngoài EBS. Xem
[hướng dẫn làm lại ngắn gọn](LAM_LAI_V3.md) và [sơ đồ thực tế](../docs/network-v3.mmd).

## Tài nguyên đã tạo

| Vai trò | Tên EC2 | Instance ID | Private IP | Public IP / subnet |
|---|---|---|---|---|
| Điều phối/báo cáo | `cis-controller-v3` | `i-05b80d8652b1a7b9e` | `172.31.93.154` | `3.210.95.96` / public `172.31.80.0/20` |
| Đánh giá CIS/ứng dụng | `cis-victim-v3` | `i-049969c38b998f732` | `172.31.97.46` | Không có / private `172.31.97.0/24` |
| Nhận log | `cis-logger-v3` | `i-0ca319404a8cb8222` | `172.31.98.74` | Không có / private `172.31.98.0/24` |

Ba máy Ubuntu 24.04, `t3.small`, EBS 20 GiB gp3, cùng `us-east-1a`.
Controller ở public subnet, có Elastic IP cố định và route ra Internet Gateway.
Victim và Logger không có public IP. Mỗi máy dùng `LabInstanceProfile` có
SSM Agent. Route table `rtb-09048fad8ea91d604` của hai subnet private đi ra qua NAT
`nat-0bf426cd63b917c19`; NAT dùng EIP `eipalloc-0d1a70d241cd76215` ở
public subnet sẵn có. NAT và EC2/EBS phát sinh chi phí khi còn hoạt động.

SG riêng: Controller `sg-0d6565db31344b105` nhận SSH 22 chỉ từ IP OVPN
`103.232.121.60/32`; Victim `sg-0cc175530655b8b95` chỉ nhận SSH 22 từ
SG Controller; Logger `sg-0cec5d191d080a3f5` nhận SSH 22 từ SG Controller
và TLS syslog 6514 từ SG Victim. Egress SG
hiện vẫn mặc định allow all; UFW trên Victim đang deny incoming/outgoing với
allowlist SSH Controller, TLS Logger, DNS, HTTP(S), NTP và metadata EC2. Không
diễn giải đây là mạng production đã khóa egress hoàn toàn.

## Phần mềm và đường dữ liệu

- Local giữ key `vockey.pem` và kết nối OVPN. SSH tới Controller qua Elastic
  IP; SSH tới Victim/Logger qua Controller bằng `ProxyJump`, cùng key local.
  Không chép private key lên Controller. Session Manager còn là đường quản trị
  dự phòng, không bắt buộc cho các thành viên.
- Controller cài SSH, Git, Python 3, tar, rsync; nhận archive báo cáo tại
  `/home/ubuntu/cis-reports/cis-victim-v3/<RUN_ID>/report.tar.gz`. Repo release
  `dc3fa6b` đã được cài ở `~/cis-project-v3`; alias được nạp từ `~/.bashrc`.
  Controller dùng key nội bộ `~/.ssh/cis-v3-internal` (0600) để SSH tới
  Victim/Logger, không giữ `vockey.pem` của nhóm.
- Victim cài Bash, Python 3, SSH, `acl`, `auditd`, `ufw`, `rsyslog`,
  `rsyslog-gnutls`, OpenSSL, Docker và các công cụ Ubuntu mà 28 script dùng.
  Source chạy từ một commit trong `/home/ubuntu/cis-assessment-releases/`.
  CSV, stdout, stderr và evidence được tạo trên Victim rồi chép về local và
  Controller.
- Demo trên Victim dùng hai Docker bridge: Nginx ↔ WordPress qua `cis-web-v3`,
  WordPress ↔ MariaDB qua `cis-db-v3` (`--internal`). Chỉ Nginx publish lên
  host loopback `127.0.0.1:8080`. WordPress mới ở trang cài đặt, chưa cấu hình
  site/admin; không gọi đây là ứng dụng đã hoàn tất vận hành.
- Victim gửi log có tag `cis-nginx` qua rsyslog `omfwd/gtls`, xác thực chứng
  chỉ hai chiều tới Logger. Logger ghi `/var/log/cis-remote/victim.log`.
  CA key chỉ nằm trên Logger, client key chỉ nằm trên Victim. Đây mới là luồng
  log Nginx, chưa phải toàn bộ system log. Logger có logrotate daily, giữ bảy
  bản; chưa có backup ra nơi lưu trữ khác.

## Chạy và xem báo cáo từ local

File `ssh_config`, `known_hosts.public` và `lab.env` nằm ở
`/home/ansible/Documents/Codex/2026-12-15/gi-p-t-i-h-th/aws-v3/`. Những file
này là cấu hình của phiên lab, không commit cùng repo. Nếu IP hoặc instance ID
đổi, cập nhật file trước khi chạy. SSH host key đã được lấy qua SSM và pin ở
`known_hosts.public` của lab. File mẫu để nhóm sao chép vào máy riêng là
[`ssh_config.v3.example`](ssh_config.v3.example).

```bash
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
v3=/home/ansible/Documents/Codex/2026-12-15/gi-p-t-i-h-th/aws-v3
aws ec2 describe-instances --region us-east-1 \
  --filters Name=tag:Project,Values=NT542-CIS-v3 \
  --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,State:State.Name,Private:PrivateIpAddress}' \
  --output table
ssh -F "$v3/ssh_config" cis-controller-v3 'hostname'
ssh -F "$v3/ssh_config" cis-victim-v3 'hostname; sudo -n true'
ssh -F "$v3/ssh_config" cis-logger-v3 'hostname'

python3 commands/remote.py audit --host cis-victim-v3 --controller cis-controller-v3 \
  --ssh-config "$v3/ssh_config" --config "$v3/lab.env" --output "$v3/reports"
run_id=20261218T161251Z-10717-26967
python3 commands/show.py "$v3/reports/cis-victim-v3/$run_id/$run_id"
python3 commands/show.py "$v3/reports/cis-victim-v3/$run_id/$run_id" --rule 6.1.2.9
```

Lấy `RUN_ID` từ dòng `Run directory` hoặc `Collected`, không gõ nguyên
`<RUN_ID>`. Exit 1 do có FAIL vẫn có thể là audit hoàn chỉnh; exit 2 là ERROR
cần chẩn đoán. Chạy dry-run remediation trước `--apply`, dùng cùng baseline,
commit và cấu hình. Lệnh ví dụ:

```bash
python3 commands/remote.py remediate --host cis-victim-v3 --controller cis-controller-v3 \
  --baseline '<RUN_ID>' --rule 1.5.7 \
  --ssh-config "$v3/ssh_config" --config "$v3/lab.env" --output "$v3/reports"
python3 commands/remote.py reaudit --host cis-victim-v3 --controller cis-controller-v3 \
  --baseline '<RUN_ID>' \
  --ssh-config "$v3/ssh_config" --config "$v3/lab.env" --output "$v3/reports"
```

`remote.py` đóng gói **commit đã lưu**, không lấy nội dung chưa commit. Baseline
trên Victim nằm dưới đường dẫn của commit đã chạy; khi dùng lại run
`20261218T161251Z-10717-26967`, truyền thêm
`--commit e42b491cf0bc7f22deb08166286d57af4789fd78` vào lệnh
remediate/reaudit. Khi chọn HEAD mới, hãy audit lại để tạo baseline ở release
mới. Review
Manual phải ghi trên Victim; tool remote chưa điều phối review và chưa tự
đồng bộ lại report local sau quyết định đó. Nếu sửa network bằng wrapper,
phải kiểm tra SSH mới và `commands/confirm.sh` trước khi timer rollback chạy.

## Kết quả baseline đầu tiên

Commit `49e4e47f9bb7bdc05e85960db0287ea9fc955449`, run
`20261218T154424Z-3216-26978`: **28/28 bản ghi, PASS=10, FAIL=10,
PENDING=8, ERROR=0**. Đây là Ubuntu mới, chưa remediate các FAIL. Rule
`6.1.2.9` PASS về cấu hình `gtls`; marker `cis-v3-tls-marker-20261218-a` đã
được thấy trên Logger. Nginx qua WordPress trả HTTP 200 tại loopback và log
truy cập thực đã tới Logger. PASS của runner chỉ nói đúng điều kiện đã code;
đối chiếu từng mục với PDF CIS còn là việc riêng.

Sau khi áp dụng và xác nhận hai mục network `4.1.4` (UFW) và `5.1.24`
(ListenAddress SSH), audit toàn bộ từ commit `d5ac697` có run
`20261218T160355Z-9523-24268`: **28/28 bản ghi, PASS=12, FAIL=8,
PENDING=8, ERROR=0**. Bản sao đầy đủ nằm trong thư mục `reports/` ở local
và archive trên Controller. Hai marker trước/sau UFW cùng log truy cập Nginx
đã được tìm thấy trên Logger; cả ba máy vẫn online trong SSM. Các FAIL còn lại
chưa được remediate và tám Manual chưa được người đánh giá quyết định.

Ngày 18/12/2026, Controller được chuyển sang public subnet để nhóm SSH qua
OVPN. Máy Controller private trước đó (`i-0f2b1baa680494fc1`) được đổi tên
`cis-controller-archive-v3` và **stop**, chưa xóa. Bốn archive báo cáo của nó
đã được sao sang Controller mới. Audit qua đường SSH public mới, commit
`e42b491`, run `20261218T161251Z-10717-26967` vẫn có **PASS=12,
FAIL=8, PENDING=8, ERROR=0** và bản sao đã tới Controller mới. UFW trên
Victim nay chỉ cho SSH từ private IP Controller mới `172.31.93.154`.

Trên Controller mới, alias `cis-audit` đã chạy đầy đủ, commit `da7d85e`, run
`20261218T163247Z-12735-30027`: **28/28, PASS=12, FAIL=8, PENDING=8,
ERROR=0**. `cis-show 6.1.2.9` đọc được output gốc; `cis-remediate --baseline
20261218T163247Z-12735-30027 --rule 1.5.7` đã chạy dry-run và trả SKIPPED,
không sửa Victim. Bản sao archive cũng đã được ghi trên Controller.

Sau khi cập nhật cách `cis-show` chọn report, Controller chạy lại full audit
ở commit `dc3fa6b`, run `20261218T163537Z-14144-2151`: **28/28,
PASS=12, FAIL=8, PENDING=8, ERROR=0**. Đây là baseline phù hợp với release
đang cài trên Controller để dry-run remediation và reaudit tiếp theo.
