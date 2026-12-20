# Triển khai Bash assessment trên cặp EC2 hiện có

Mục tiêu là triển khai lặp lại được cùng một commit, cấu hình đúng host, chạy
audit trên Victim và thu báo cáo về Controller. Giữ hai EC2 Controller-02 và
Victim-02; không provision lại AWS. [Sơ đồ mạng](../docs/NETWORK.md) phân biệt
hiện trạng đã đo với thay đổi SG được đề xuất.

## Vai trò và cấu trúc

| Nơi chạy | Công việc |
|---|---|
| Local | Git, test, đóng gói commit, giữ SSH private key, điều phối SSH |
| Controller-02 | SSH jump, rsyslog TLS receiver, lưu bản source và bản sao báo cáo |
| Victim-02 | Chạy Bash với sudo, đọc dữ liệu host, ghi báo cáo; remediation chỉ khi được giao |

Đường runtime: Bash + Python 3 standard library + công cụ Ubuntu. Ansible cũ
chỉ để truy nguồn ở legacy. CSV được tạo trên Victim, không phải Controller.
ProxyJump không cần chép private key lên Controller hoặc bật agent forwarding.

Cấu trúc đích cho những lần triển khai tiếp theo:

```text
Local repo/
  defaults/ audit/ remediation/ commands/ lib/
  deployment/                 SSH inventory mẫu, đóng gói release và runbook
Victim/
  /opt/cis-assessment/releases/<commit>/source/   Source + .git, thuộc root
  /etc/cis-assessment/lab.env                    Cấu hình root:root 0600
  /var/lib/cis-assessment/reports/<run>/          CSV, metadata, evidence
Controller/
  ~/cis-reports/cis-victim-02/<run>/             Bản sao để đọc và tổng hợp
  /var/log/cis-remote/nginx.log                  Log ứng dụng nhận qua TLS
```

Các lượt đã thực hiện vẫn nằm ở `/home/ubuntu/cis-assessment-<timestamp>/`.
Không di chuyển/ghi đè baseline cũ để khớp cấu trúc đề xuất. Chưa có automation
provision EC2 hay script tự động thay SG trong thư mục này.

## 1. Inventory và kết nối

Tra tag/instance ID để lấy IP hiện tại. Bản ví dụ dùng địa chỉ đã kiểm tra ngày
18/12/2026, có thể đổi sau stop/start.

```bash
cp deployment/ssh_config.example deployment/ssh_config.local
chmod 600 deployment/ssh_config.local
# Sửa HostName và IdentityFile nếu lab thay đổi.
ssh -F deployment/ssh_config.local cis-controller-02
ssh -F deployment/ssh_config.local cis-victim-02
```

Xác minh fingerprint host khi kết nối lần đầu; không tắt host-key checking.
`ssh_config.local` không được commit. Khóa vockey chỉ nằm ở local, không đóng
gói vào release và không gửi lên GitHub.

Để xem Nginx từ trình duyệt local:

```bash
ssh -F deployment/ssh_config.local -N \
  -L 127.0.0.1:18080:127.0.0.1:8080 cis-victim-02
# Mở http://127.0.0.1:18080 trên máy local.
```

## 2. Preflight và dependency

Trên Victim, xác nhận `/etc/os-release` là Ubuntu 24.04, `sudo -n true` thành
công, PID 1 là systemd, đủ dung lượng và đường DNS/HTTP/HTTPS đang hoạt động.
Kiểm tra `systemctl is-active ssh auditd rsyslog` và `rsyslogd -N1` bằng sudo.
Thiếu điều kiện là lỗi setup cần giải quyết, không được coi là compliance FAIL.

| Vai trò | Dependency cần chuẩn bị |
|---|---|
| Local | Bash, Git, OpenSSH client/scp, tar, sha256sum; Python 3 để chạy test |
| Controller | OpenSSH server/client, Git, Python 3, tar; rsyslog, rsyslog-gnutls, OpenSSL cho receiver |
| Victim | Bash, Python 3, Git, coreutils, findutils, util-linux, procps, iproute2, kmod, apt, openssh-server, ufw, auditd, **acl**, rsyslog, rsyslog-gnutls, OpenSSL, curl, ca-certificates |

Chỉ cài các gói thiếu trên đúng vai trò. Không chạy upgrade toàn bộ, khởi tạo
firewall hay ghi đè SSH/rsyslog như một tác dụng phụ của deploy source.
Ví dụ gói thiếu đã xử lý trong phiên này trên Victim-02:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends acl
getfacl --version
```

Setup PKI/receiver/ứng dụng và audit là hai việc riêng. Trên lab hiện tại các
dịch vụ này đã có; kiểm chứng trước khi dùng lại. Khi dựng máy mới, cần một
bước setup được duyệt riêng cho CA, server/client certificate, quyền đọc key,
receiver 6514 và ứng dụng. Không dùng nguyên setup Ansible legacy như đường
triển khai mới hoặc tự bật các flag remediation để thay bước setup.

## 3. Đóng gói một commit đã kiểm tra

Trên local:

```bash
git status --short
bash tests/run.sh
# Commit thay đổi đã kiểm tra trước khi đóng gói.
bash deployment/package-release.sh "$HOME/cis-releases"
```

Helper nhận thêm COMMIT_OR_REF nếu cần triển khai lại bản cụ thể. Nó tạo
archive `source/` cùng .git shallow để metadata nhận đúng commit, và file
SHA-256. Không lấy untracked lab.env, credential hoặc báo cáo. Chỉ nội dung
đã commit được đưa vào release; không cần push để triển khai thử lên lab.
Helper không ghi đè archive cũ.

## 4. Chuyển và cài release

Trên local, lấy đúng tên archive từ đầu ra helper:

```bash
release_commit=$(git rev-parse HEAD)
release_file="cis-assessment-$release_commit.tar.gz"
for target in cis-controller-02 cis-victim-02; do
  scp -F deployment/ssh_config.local \
    "$HOME/cis-releases/$release_file" \
    "$HOME/cis-releases/$release_file.sha256" "$target:/home/ubuntu/"
done
```

Đăng nhập từng host, thay giá trị `<commit>` bên dưới bằng hash thật. Chọn
thư mục release mới; nếu đã tồn tại thì kiểm tra trước, không giải nén đè:

```bash
release_commit='<commit>'
cd /home/ubuntu
sha256sum -c "cis-assessment-$release_commit.tar.gz.sha256"
sudo install -d -m 0755 /opt/cis-assessment/releases
sudo mkdir "/opt/cis-assessment/releases/$release_commit"
sudo tar --no-same-owner -xzf "cis-assessment-$release_commit.tar.gz" \
  -C "/opt/cis-assessment/releases/$release_commit"
sudo git -C "/opt/cis-assessment/releases/$release_commit/source" rev-parse HEAD
```

Không dùng symlink `current` để làm mất dấu source đã chạy. Ghi commit và đường
dẫn release vào biên bản; metadata audit tự ghi thêm source tree hash.

## 5. Cấu hình riêng cho Victim

Tạo `/etc/cis-assessment/lab.env` ở lần setup đầu, root:root 0600; không ghi đè
cấu hình đang được baseline dùng. Nội dung hiện phù hợp cho cặp -02:

```bash
CIS_VICTIM_IP=172.31.82.222
CIS_CONTROLLER_IP=172.31.90.33
CIS_TLS_PEER=cis-controller-02
CIS_TLS_PORT=6514
CIS_DNS_SERVERS='172.31.0.2'
CIS_JOURNAL_POLICY_NOTE='Chua co phe duyet retention; nguoi danh gia can doi chieu'
```

Không để địa chỉ cũ vào config. Expected values vẫn ở defaults/expected.env.
Config là Bash đáng tin cậy, không source file nhận từ người khác. Nếu đổi
config, phải tạo baseline mới: report.py ràng buộc definition/config fingerprint.

## 6. Audit, review và reaudit trên Victim

Trên Victim, đặt hash release thật và chạy:

```bash
release_commit='<commit>'
release_root="/opt/cis-assessment/releases/$release_commit/source"
sudo install -d -m 0700 /var/lib/cis-assessment/reports
sudo env CIS_CONFIG=/etc/cis-assessment/lab.env \
  bash "$release_root/commands/audit.sh" \
  --reports-dir /var/lib/cis-assessment/reports
```

Lưu RUN_DIR in trên console. Đọc stderr/evidence của ERROR; chỉ dùng dữ liệu
đo được để kết luận FAIL. Manual thu thành công vẫn PENDING. Review phải chạy
trên đúng Victim, cùng config/host, với reviewer và lý do; Controller chỉ có
bản sao báo cáo nên không dùng wrapper review tại đó.

Audit lại baseline cùng config và host:

```bash
sudo env CIS_CONFIG=/etc/cis-assessment/lab.env \
  bash "$release_root/commands/reaudit.sh" --baseline '<RUN_DIR>' \
  --reports-dir /var/lib/cis-assessment/reports
```

Nếu source thay đổi, ghi rõ hai commit trong phân tích: cải thiện kết quả do
sửa công cụ không được trình bày như hardening host. Remediation là thao tác
riêng với baseline và approvals như README gốc; deploy không tự chạy nó.

## 7. Thu báo cáo và tiêu chí hoàn tất

Từ local, dùng SSH qua cùng inventory để `sudo tar` đúng thư mục run trên
Victim ra stdout, lưu archive private rồi chuyển về Controller bằng scp.
Giải nén vào `~/cis-reports/cis-victim-02/<run>` với mode thư mục 0700 và file
0600. Thu cả results.csv, metadata.json, evidence/, stderr/, reviews.csv nếu
có, comparison.csv ở lượt reaudit; không chỉ lấy bảng tổng hợp.

Không chuyển private key TLS hoặc CA key cùng gói báo cáo. Dùng summary ngay
trên Victim để kiểm tra tính toàn vẹn, sau đó đối chiếu 28 ID và SHA-256 của
evidence khi nhận bản sao. Không sửa CSV gốc để làm đẹp kết quả.

Mốc ổn định: SSH qua Controller hoạt động, dependency đủ, audit đủ 28 mục và
không ERROR, các FAIL có minh chứng, mọi Manual có dữ liệu để người duyệt
quyết định, app còn HTTP 200 và có kế hoạch kiểm chứng giao log end-to-end.
Không yêu cầu ép mọi mục thành PASS để gọi quá trình chạy thành công.

## Kết quả đã xác minh ngày 18/12/2026

| Lượt | Source | PASS | FAIL | ERROR | PENDING |
|---|---|---:|---:|---:|---:|
| Baseline | 4b6ae68 | 16 | 3 | 2 | 7 |
| Sau sửa parser + cài acl | 3d3dafd | 17 | 3 | 0 | 8 |

Run mới: `20261218T103316Z-3880-23373`, nằm trong
`/home/ubuntu/cis-assessment-20261218T103047Z/reports/` trên cả Victim và
Controller. Exit 1 do ba FAIL còn lại: noexec của /dev/shm, APT Recommends,
Apport enabled. Lượt này không harden ba mục đó và không quyết định Manual.
