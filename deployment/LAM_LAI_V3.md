# Đồ án CIS v3: hiểu mô hình và tự làm lại

[Sơ đồ đúng với AWS đang chạy](../docs/network-v3.mmd) ·
[Thông số tài nguyên đã tạo](AWS_V3.md)

## Chỉ cần nhớ ba máy

1. **Controller-v3 là cửa vào**: có public IP `3.210.95.96`. Bốn thành viên
   bật OVPN rồi SSH bằng `vockey.pem`. Máy này làm SSH jump và giữ bản sao
   báo cáo; hiện chương trình `remote.py` được gọi từ máy local có repo.
2. **Victim-v3 là máy được đánh giá**: Ubuntu 24.04, chỉ có private IP.
   Script Bash đọc cấu hình của chính Victim, ghi `results.csv`, output gốc và
   minh chứng. Remediate thay đổi Victim; reaudit đo lại trên Victim.
3. **Logger-v3 là máy nhận log**: chỉ có private IP. Victim gửi log Nginx qua
   TLS 6514; Logger ghi file. Logger không chạy thay audit.

Máy cá nhân của thành viên là nơi giữ `vockey.pem`. `ProxyJump` cho phép dùng
key ở máy cá nhân để SSH tới Victim/Logger qua Controller; không cần chép key
lên Controller. Repo Git chứa code; CSV được sinh ở Victim rồi chép về local
và Controller. **PASS/FAIL/PENDING là kết quả đo của các script**, không phải
chứng nhận toàn bộ CIS Benchmark.

Nếu nhóm đăng nhập **Controller** để chạy, repo đã được chép vào
`~/cis-project-v3`; `~/.bashrc` nạp sẵn alias. Controller dùng một SSH key
nội bộ riêng để gọi Victim và Logger. Bốn thành viên vẫn dùng `vockey.pem`
trên máy cá nhân để vào Controller; key chung đó không được chép lên server.
Các lệnh trên Controller: `cis-audit`, `cis-show`, `cis-show 6.1.2.9`,
`cis-ssh`, `cis-logger`. `cis-remediate --baseline RUN_ID --rule ID` là
dry-run; `cis-reaudit --baseline RUN_ID` đo lại. Trên local có cùng các alias
khi source `commands/aliases.sh`.

Để thử ngay sau khi SSH vào Controller:

```bash
cis-show 6.1.2.9
cis-audit
# Lấy RUN_ID từ dòng Run directory vừa in, rồi dùng:
cis-remediate --baseline RUN_ID --rule 1.5.7
cis-reaudit --baseline RUN_ID
```

## Lặp lại thao tác trên hệ thống đã dựng

Mỗi người bật OVPN và kiểm tra IP; kết quả cần là `103.232.121.60`:
Nếu khác IP này, Controller sẽ từ chối SSH ở security group; người điều phối
cần kiểm tra và cập nhật IP VPN được phép trước khi thành viên thử lại.

```bash
curl -4 https://checkip.amazonaws.com
install -d -m 700 ~/.ssh
chmod 600 ~/.ssh/vockey.pem
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
cp deployment/ssh_config.v3.example ~/.ssh/cis-v3.config
chmod 600 ~/.ssh/cis-v3.config
ssh -F ~/.ssh/cis-v3.config cis-controller-v3 'hostname'
ssh -F ~/.ssh/cis-v3.config cis-victim-v3 'hostname'
ssh -F ~/.ssh/cis-v3.config cis-logger-v3 'hostname'
```

Muốn tải bản sao báo cáo đã có trên Controller về máy cá nhân:

```bash
scp -F ~/.ssh/cis-v3.config \
  cis-controller-v3:/home/ubuntu/cis-reports/cis-victim-v3/20261218T161251Z-10717-26967/report.tar.gz \
  ./cis-v3-report.tar.gz
tar -tzf ./cis-v3-report.tar.gz >/dev/null && echo 'archive OK'
```

Lần kết nối đầu, đối chiếu fingerprint ED25519 trước khi nhận host key:

| Máy | SHA256 fingerprint |
|---|---|
| Controller | `SHA256:gmTSBy3f/azCR009ocU1h1gy83Uruuhrao+OwZNOcyc` |
| Victim | `SHA256:bNS97I210CDUikRtHqZutMWu0uy7dFy7k3xSWqnHgl0` |
| Logger | `SHA256:bJf/kO1rqk+nsdKiW+M6GcMTnWxOm3lvcmhFcFCXuYc` |

Trên máy có repo (sau khi nhánh này được push), mỗi thành viên có thể tạo
cấu hình riêng và chạy audit. Dùng đúng commit và IP của lab đang hoạt động:

```bash
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
install -d -m 700 ~/.config/cis-v3
cp deployment/lab.env.v3.example ~/.config/cis-v3/lab.env
chmod 600 ~/.config/cis-v3/lab.env
python3 commands/remote.py audit --host cis-victim-v3 --controller cis-controller-v3 \
  --ssh-config ~/.ssh/cis-v3.config --config ~/.config/cis-v3/lab.env \
  --output ~/cis-v3-reports
# Thay RUN_ID bằng tên in ở dòng Collected sau khi chạy audit.
run=RUN_ID
python3 commands/show.py "$HOME/cis-v3-reports/cis-victim-v3/$run/$run"
python3 commands/show.py "$HOME/cis-v3-reports/cis-victim-v3/$run/$run" --rule 6.1.2.9
```

Thứ tự khi nhóm trình bày: **baseline audit → đọc FAIL và evidence → dry-run
remediate một ID → duyệt tác động → apply khi phù hợp → reaudit → so sánh CSV**.
Manual được người đánh giá xem minh chứng rồi kết luận; không tự tính PASS.
Nếu code đổi commit, chạy audit baseline mới ở commit đó. Run mẫu trên cho
12 PASS, 8 FAIL, 8 PENDING và 0 ERROR; đây là kết quả đo thật, không cần sửa
cho đẹp số.

Ví dụ tiếp theo với `run` vừa lấy từ audit (dry-run không đổi Victim):

```bash
python3 commands/remote.py remediate --host cis-victim-v3 --controller cis-controller-v3 \
  --baseline "$run" --rule 1.5.7 \
  --ssh-config ~/.ssh/cis-v3.config --config ~/.config/cis-v3/lab.env \
  --output ~/cis-v3-reports
# Sau khi nhóm xem tác động, thêm --apply nếu quyết định sửa rule đó.
python3 commands/remote.py reaudit --host cis-victim-v3 --controller cis-controller-v3 \
  --baseline "$run" \
  --ssh-config ~/.ssh/cis-v3.config --config ~/.config/cis-v3/lab.env \
  --output ~/cis-v3-reports
```

## Dựng lại hạ tầng từ đầu bằng AWS Console

Làm theo đúng thứ tự sau; không cần OpenTofu hay Kubernetes cho đồ án:

1. Dùng VPC `172.31.0.0/16`. Tạo/giữ **1 public subnet** có route Internet
   Gateway cho Controller, **2 private subnet** cho Victim và Logger; private
   subnet có route NAT để cài gói/cập nhật.
2. Tạo ba security group: Controller nhận SSH 22 từ IP OVPN
   `103.232.121.60/32`; Victim nhận SSH 22 từ SG Controller; Logger nhận
   SSH 22 từ SG Controller và TLS 6514 từ SG Victim. Không mở SSH public cho
   Victim hoặc Logger.
3. Tạo ba EC2 Ubuntu 24.04, cùng AZ, `t3.small`, EBS 20 GiB; đặt tên
   `cis-controller-v3`, `cis-victim-v3`, `cis-logger-v3`, chọn cùng key pair
   `vockey`. Gắn Elastic IP cho Controller để IP SSH ổn định. Ghi lại private
   IP mới để sửa SSH config và `lab.env`.
4. Controller cần SSH, Git, Python 3, tar. Victim cần Bash, Python 3, SSH,
   `acl`, `auditd`, `ufw`, `rsyslog`, `rsyslog-gnutls`; Docker chỉ phục vụ
   ứng dụng demo. Logger cần `rsyslog`, `rsyslog-gnutls`, OpenSSL. Cấu hình
   cặp chứng chỉ CA/server/client cho rsyslog TLS, rồi gửi marker và **thấy
   marker trong file log trên Logger** trước khi coi đường log là hoạt động.
5. Chạy audit 28 ID, lưu `RUN_ID`, kiểm tra CSV/evidence và mã thoát. Chỉ
   remediate các ID đã xem tác động; chạy reaudit cùng commit/config. Ghi rõ
   mục nào PASS, FAIL, ERROR hay PENDING Manual.

Hệ thống v3 hiện đã qua các bước này. Danh sách ID/IP, file cấu hình và lượt
audit đã kiểm chứng nằm trong [AWS_V3.md](AWS_V3.md). Vì dùng chung `vockey`,
nhóm cần giữ file đó ngoài Git và cấp cho đúng bốn thành viên qua kênh riêng;
không thể phân biệt ai đã SSH chỉ bằng key chung.
