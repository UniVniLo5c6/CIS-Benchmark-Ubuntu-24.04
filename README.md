# CIS Ubuntu 24.04 — Bash assessment

[Bash Audit theo ID](cis-original/README.md) nằm ở `cis-original/audit/<ID>/`.

**Tìm nhanh** [commands/](commands/README.md) là lệnh chạy/hiển thị;
[audit/](audit/README.md) là phép đo theo ID;
[remediation/](remediation/README.md) là sửa theo ID;
[reports/](reports/README.md) là định dạng output;
[reference/](reference/README.md) là trang và trạng thái đối chiếu PDF CIS v2.0.0.
[expected/](expected/README.md) lưu các bước và cách chấm cho 28 ID,
đây là bản diễn giải của repo, chưa xác nhận nguyên văn CIS.
Topo `-v3` đang chạy ở [network-v3.mmd](docs/network-v3.mmd); cách hiểu và
làm lại cho đồ án ở [LAM_LAI_V3.md](deployment/LAM_LAI_V3.md). Thông số AWS
và kết quả kiểm chứng ở [AWS_V3.md](deployment/AWS_V3.md).

Môi trường Bash để audit/re-audit 28 mục đã chọn của repo gốc, sửa 20 mục Automated có kiểm soát, và thu minh chứng cho 8 mục Manual. Kết quả được in ra console và lưu CSV. Không cần Ansible để chạy đường đánh giá mới; Python 3 standard library hỗ trợ CSV, metadata và một số parser, không cần pip.

Phạm vi lấy từ upstream `0dfd3fe`. Giữ các mục Member 1 **1.1.1.1, 1.1.2.2.4, 1.2.1.2, 1.2.1.4, 1.5.7**; không thay bằng danh sách khác của repo NT542. Đây là refactor và tăng kiểm tra hợp đồng dữ liệu, chưa phải chứng nhận cả 28 mục khớp toàn bộ CIS Benchmark.

## Cấu trúc

```text
defaults/       Giá trị mong đợi, cấu hình lab mẫu, reference và nguồn
cis-original/audit/  41 file Bash được trích theo ID
expected/       Điều kiện, thứ tự bước và mã kiểm tra từng file
audit/          20 script kiểm tra + 8 script thu minh chứng Manual
remediation/    20 script sửa Automated, có guard khi chạy trực tiếp
commands/       audit, reaudit, remediate, review, summary, confirm
lib/            Điều phối dùng chung, parser, CSV và ràng buộc minh chứng
tests/          Fixture/offline regression tests
reports/        Một thư mục riêng cho mỗi lượt chạy, không commit
legacy/ansible/ Bản Ansible gốc để truy nguồn; không nằm trên đường chạy mới
legacy/v2/      Tài liệu, sơ đồ và cấu hình lịch sử của topo v2 (Controller-02/Victim-02)
```

Giữ wrapper trong một thư mục là phù hợp: wrapper chọn phạm vi, gọi engine và trả exit code; không nhét phép kiểm tra của từng rule vào wrapper. Re-audit gọi lại đúng script trong `audit/`, không có bản sao logic.

## Một control đi qua ba bước

Với `1.5.7`, Victim chạy hai lệnh trong `cis-original/audit/1.5.7/`.
`lib/audit.py` ghi stdout, stderr và mã thoát theo bước.
`lib/expected.py` đối chiếu theo `expected/1.5.7.json`. Cả hai lệnh phải
trả stdout rỗng và kiểm tra bổ sung về dịch vụ phải đạt. Các mục Manual
thu thành công sẽ ở trạng thái PENDING. Mục 1.2.2.1 bỏ qua apt update để
tránh thay đổi bộ nhớ đệm APT. Sau khi đổi bản mã hãy audit lấy baseline mới.

`remediation/1.5.7.sh` chỉ được gọi khi pre-check FAIL và có `--apply`.
Dry run và pre-check đã đạt đều là SKIPPED, phân biệt bằng reason. Sau sửa,
runner gọi lại chính script audit: đạt thì FIXED, còn FAIL thì FAILED.
`reaudit` tạo lượt đo độc lập và `comparison.csv`; PASS của lượt này là kết
quả đánh giá sau sửa. Xem cả điều kiện, stdout và stderr bằng `cis-show 1.5.7`.

## Triển khai lên AWS (topo v3)

Luồng hiện hành dùng topo **v3** gồm 3 máy: `cis-controller-v3` (public SSH jump,
lưu archive), `cis-victim-v3` (private subnet, chạy Bash assessment + Docker demo)
và `cis-logger-v3` (private subnet, nhận rsyslog TLS 6514). Xem
[deployment/README.md](deployment/README.md), [deployment/AWS_V3.md](deployment/AWS_V3.md),
[deployment/LAM_LAI_V3.md](deployment/LAM_LAI_V3.md) và sơ đồ [docs/network-v3.mmd](docs/network-v3.mmd).
Nguồn script hiện tại và giới hạn đối chiếu CIS được ghi ở
[docs/SCRIPT_PROVENANCE.md](docs/SCRIPT_PROVENANCE.md).

`deployment/package-release.sh` đóng gói một commit và SHA-256, giữ Git identity,
không mang cấu hình local hoặc credential. Dùng `deployment/ssh_config.v3.example`
và `deployment/lab.env.v3.example` làm mẫu cấu hình local (chép sang `*.v3.local`,
quyền `600`, không commit). Tài liệu topo v2 cũ được lưu tại `legacy/v2/`.

## Chuẩn bị

Chạy trên Ubuntu 24.04, Bash 4+ và Python 3. Các phép đo còn cần công cụ hệ thống tương ứng: `stat`, `findmnt`, `sysctl`, `systemctl`, `ss`, `apt-config`, `dpkg-query`, `modprobe`, `getfacl`, `auditctl`… Thiếu công cụ/quyền đọc phải là ERROR, không phải PASS.

```bash
cp defaults/lab.env.example defaults/lab.env
chmod 600 defaults/lab.env
# Sửa IP và tên TLS peer theo môi trường thật trước khi đánh giá network/SSH.
bash tests/run.sh
```

`defaults/lab.env` là cấu hình Bash đáng tin cậy, không phải file dữ liệu nhận từ người khác. Loader từ chối cấu hình group/world writable hoặc không thuộc người chạy/root. Expected values được giữ riêng và không cho lab config ghi đè các biến `CIS_EXPECT_*`.

## Audit và đầu ra

```bash
bash commands/audit.sh --rule 7.1.3
bash commands/audit.sh --member member3
sudo bash commands/audit.sh
```

Audit có thể chạy không root khi dữ liệu cho phép; các collector cần quyền đặc biệt sẽ báo ERROR nếu không đọc được. Audit không sửa cấu hình, nhưng ghi kết quả/minh chứng trong thư mục reports. Có thể dùng `--reports-dir /path/private/reports`.

Console hiển thị đường dẫn RUN_DIR. Ví dụ bố cục:

```text
reports/<UTC-pid-random>/
  metadata.json       Host ID, action, danh sách mục, commit, dirty/tree hash, definition hash
  results.csv         run_id,host_id,host,action,member,id,type,status,actual,expected,reason,evidence,evidence_sha256
  evidence/<ID>.txt   Dữ liệu thật, không chỉnh để làm đẹp kết quả
  stderr/<ID>.log    Chẩn đoán thực thi
  steps/<ID>/current/  Từng file .out, .err và result.json lưu expected, rc và pipeline
  steps/<ID>/before/   Bản đo trước khi xét remediation
  reviews.csv         Chỉ có sau khi người duyệt ghi quyết định Manual
  comparison.csv      Chỉ có ở lượt re-audit
```

CSV được ghi atomic, escape dấu phẩy/ngoặc kép/xuống dòng bằng thư viện CSV; file 0600 và thư mục run 0700. Console rút gọn dòng dài; evidence giữ toàn bộ output. `Complete: true` nói đủ bản ghi, không đồng nghĩa mọi mục PASS.

## PASS, FAIL và mã thoát

| Trạng thái | Ý nghĩa |
|---|---|
| PASS | Phép kiểm tra đọc được dữ liệu và đạt điều kiện đã triển khai |
| FAIL | Phép kiểm tra kết luận không đạt |
| ERROR | Không thực thi/đọc/đánh giá được; không được tự sửa như FAIL |
| PENDING | Manual đã thu dữ liệu nhưng chưa có quyết định người duyệt |
| NOT_APPLICABLE | Có tình huống cần xác minh phạm vi, không tự tính PASS |
| SKIPPED | Đã đạt trước khi sửa hoặc chưa áp dụng. Xem lý do |
| FIXED / FAILED | Sau sửa đã đạt / vẫn không đạt |
| PENDING_CONFIRMATION | Network post-check đạt nhưng còn chờ SSH mới và xác nhận rollback |

Exit code của wrapper: **0** khi toàn bộ kết quả đã giải quyết đạt; **1** nếu có FAIL/FAILED; **2** nếu có ERROR, báo cáo hỏng/thiếu hoặc lỗi thực thi; **3** nếu còn PENDING/SKIPPED chưa giải quyết/NOT_APPLICABLE/PENDING_CONFIRMATION mà không có lỗi ưu tiên cao hơn. Không để lệnh xuất CSV ghi đè mã lỗi.

Script audit Automated dùng rc 0/1/2; rc 4 dành cho applicability. Collector Manual trả 0 nghĩa là thu dữ liệu thành công, **không phải compliance PASS**; wrapper chuyển thành PENDING.

## Manual: người đánh giá quyết định

```bash
sudo bash commands/audit.sh --rule 6.2.3.30
# Đọc evidence/6.2.3.30.txt, kiểm tra nội dung runtime/on-disk theo Benchmark.
sudo bash commands/review.sh --run RUN_DIR --rule 6.2.3.30 \
  --status PASS --reviewer 'Ho ten' --reason 'Ly do dua tren du lieu da doi chieu'
sudo bash commands/summary.sh --run RUN_DIR
```

Thay RUN_DIR bằng đường dẫn thật vừa in trên console. Người duyệt phải đọc và chịu trách nhiệm về lý do; công cụ không chứng minh quyết định đó đúng. Review bị từ chối nếu sai host, evidence thay đổi, collector ERROR, mục không phải Manual hoặc đã có quyết định. Khi đánh giá lại, thu lượt mới thay vì sửa tệp cũ. Re-audit thu dữ liệu Manual mới và để PENDING; không tự sao chép PASS cũ sang trạng thái mới.

## Re-audit

```bash
sudo bash commands/reaudit.sh --baseline RUN_DIR_AUDIT
```

Re-audit kế thừa đúng danh sách ID của baseline, đo lại rồi tạo comparison.csv. Baseline phải hoàn tất, cùng host, còn nguyên evidence và cùng definitions/config. Không chọn baseline tự động theo tên file hoặc giờ sửa; không ghi đè baseline.

## Remediation

Xem [các lệnh CIS](cis-original/remediation/README.md) và [hướng dẫn wrapper](remediation/README.md). Mục /dev/shm yêu cầu `--approve-shm`. Các mục IPv4 yêu cầu `--approve-forwarding` và có hẹn giờ khôi phục. Phải kiểm tra tác động lên Docker.

```bash
# Mặc định dry-run: có check trước, không sửa; SKIPPED và exit 3 là bình thường.
sudo bash commands/remediate.sh --baseline RUN_DIR_AUDIT --rule 7.1.3

# Thực sự apply trên đúng host đã có baseline:
sudo bash commands/remediate.sh --baseline RUN_DIR_AUDIT --rule 7.1.3 --apply
```

Pre-check PASS → SKIPPED (exit 0 nếu không còn mục cần xử lý). pre-check ERROR → ERROR và không gọi fix. Chỉ pre-check FAIL mới được sửa. Sau sửa check lại; rc khác 0/1 vẫn là ERROR. Các mục Manual không nằm trong wrapper sửa tự động.

File snapshot ở `/var/backups/cis-layout/<remediation-run>/<ID>/`. Các script gốc có thể tạo thêm backup riêng và in đường dẫn trong fix log. Không phải mọi thay đổi package/service/runtime đều có thể hoàn nguyên bằng cách chép file; README trong snapshot ghi rõ giới hạn. Không tự động restore hàng loạt khi chưa biết tác động.

UFW/SSH/TLS yêu cầu riêng `--approve-firewall`, `--approve-ssh`, `--approve-tls`. Network sửa sau cùng. Đường standalone cho UFW bổ sung timer trước mọi thay đổi firewall; SSH giữ timer từ script gốc. Network preflight yêu cầu phiên SSH từ đúng Controller, đúng IP Victim, sshd config hợp lệ, DNS, Nginx HTTP 200 và mTLS hoạt động. Cần cài/setup lab trước; assessment không tự provision EC2.

Ví dụ phê duyệt network sau khi đã xem tác động và cấu hình lab:

```bash
sudo bash commands/remediate.sh --baseline RUN_DIR_AUDIT --rule 5.1.24 --apply --approve-ssh
# Từ Controller mở một SSH session MỚI tới Victim, rồi:
sudo bash commands/confirm.sh --run RUN_DIR_REMEDIATION
```

Confirm từ chối cùng SSH session cũ, sai nguồn, timer đã chạy/hết hạn hoặc kiểm tra dịch vụ thất bại. Chỉ hủy timer của những mục pending thuộc run được chọn; sau đó cập nhật thành FIXED. Có timer không phải bằng chứng rollback đã được thử thành công; cần kiểm chứng live trên lab riêng.

## Bash, không phải POSIX sh

Các file `.sh` này chủ động dùng Bash (`[[ ]]`, mảng, `BASH_SOURCE`, `mapfile`...). Chạy bằng `bash` hoặc executable shebang; không dùng `sh script.sh`. Việc chuyển POSIX không thuộc phiên refactor này theo lựa chọn người dùng.

## Giới hạn và nguồn đối chiếu

- `defaults/README.md` giải thích Expected / Ubuntu reference / example / note. Không lấy default Ubuntu làm điều kiện PASS.
- Giá trị và danh mục được truy về bản gốc; chưa có bản Benchmark chính thức kèm theo để tái chứng nhận từng điều kiện/profile.
- Parser TMOUT chỉ nhận cú pháp literal/unconditional được hỗ trợ; cấu hình phức tạp trả ERROR để xem lại, không tự đoán PASS.
- TLS audit kiểm tra action gtls được nạp và syntax; không thay thế kiểm thử giao log end-to-end hay xác nhận peer/certificate runtime.
- Unit test/fixture không thay thế chạy tích hợp trên EC2. Không chạy remediation thật để kiểm thử trên máy người dùng.
- Ansible cũ đã lưu nguyên trong legacy để so sánh. Không dùng các lệnh và đường dẫn cũ như hướng dẫn cho assessment mới.

Chi tiết thay đổi hành vi: `docs/REFACTOR.md`. Chạy `bash tests/run.sh` trước commit. Làm việc trên nhánh `refactor/layout-and-shell-contract`; push là bước người dùng chủ động thực hiện.
