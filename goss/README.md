# Audit, sửa và kiểm tra lại CIS với Ansible và Goss

## Xem lệnh Goss trước khi chạy Victim

Từ Ubuntu điều phối, chạy `cis-goss-generate` để tạo [goss/generated/goss.yaml](generated/goss.yaml) với đủ 28 chỉ tiêu từ commit CIS đã ghim. Lệnh này chỉ đọc Git và tạo file cục bộ. Mở bằng `less goss/generated/goss.yaml`. Dùng `cis-goss-generate --rule 7.1.3` hoặc `--member member2` nếu muốn xem một phần. Hai lệnh này tạo `goss/generated/7.1.3.yaml` và `goss/generated/member2.yaml`, giữ nguyên bản đủ 28 chỉ tiêu. Mỗi lần chạy playbook, Ansible sinh bộ lệnh theo phạm vi đã chọn trên Ubuntu điều phối, sao chép sang Victim và kiểm tra nội dung file trước khi Goss chạy. File `goss/goss.yaml` cũ ở gốc thư mục Goss không thuộc quy trình này.

Điểm vào là `ansible/playbooks/goss.yml`. Playbook này dùng `goss/cis.py`, tách biệt với bản thử nghiệm `playbooks/audit_goss.yml` và các tệp YAML viết tay trong thư mục này. Đừng dùng `parse_report.py` cũ để chấm kết quả mới.

## Chạy từ máy điều phối

Dùng Ubuntu có Git, tar, Python 3.10+ và Ansible Core. Máy của nhóm đã có môi trường Ansible Core 2.17.14. Bản hệ thống 2.10 gặp lỗi six.moves khi gọi module trên Ubuntu 24.04. Máy đích cần Linux x86_64 có Bash, Git, Python 3.10+, tar và các công cụ mà từng tiêu chí yêu cầu.

Khi đã nạp `commands/aliases.sh` từ `~/.bashrc`, dùng lệnh sau từ bất kỳ thư mục nào. Hàm `cis-goss` ưu tiên Ansible trong `~/.venvs/ansible` và chuyển tiếp mọi tham số cho playbook. Không cần export ANSIBLE_CONFIG.

```bash
source ~/projects/CIS-Benchmark-Ubuntu-24.04/commands/aliases.sh
cis-goss --list-hosts
cis-goss --limit cis-victim-v3
```

Nếu chạy trực tiếp từ gốc repo, Ansible tự đọc `ansible.cfg` và inventory `ansible/inventory/v3.ini`. Dùng Ansible trong môi trường ảo để tránh bản hệ thống 2.10. Nếu shell đang đặt ANSIBLE_CONFIG trỏ sang dự án khác, bỏ biến này trong phiên hiện tại trước khi chạy.

```bash
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
source ~/.venvs/ansible/bin/activate
ansible-playbook ansible/playbooks/goss.yml --list-hosts
ansible-playbook ansible/playbooks/goss.yml --limit cis-victim-v3
```

Kỳ vọng `hosts (1)` và `cis-victim-v3`. Nếu thiếu inventory, kiểm tra địa chỉ SSH rồi tạo bản local bằng `cp -n ansible/inventory/v3.ini.example ansible/inventory/v3.ini`. Cấu hình ở gốc báo lỗi khi nhóm đích không khớp thay vì bỏ qua lượt audit.

Nếu bản clone thiếu cả inventory mẫu, có thể tạo cấu hình tối thiểu từ gốc repo. Lệnh này giữ nguyên inventory đã có.

```bash
mkdir -p ansible/inventory
if [[ ! -e ansible/inventory/v3.ini ]]; then
    cat > ansible/inventory/v3.ini <<'INI'
[victim]
cis-victim-v3

[victim:vars]
ansible_user=ubuntu
ansible_python_interpreter=/usr/bin/python3
ansible_ssh_common_args=-F deployment/ssh_config.v3.local -o BatchMode=yes
INI
fi
cis-goss --list-hosts
```

Nếu dựng lại máy điều phối, cần có `ansible.cfg`, inventory `ansible/inventory/v3.ini` (xem bản .example), SSH đã xác thực host key và `deployment/lab.env.v3.local` có quyền 0600. Tệp lab là mã Bash được nạp với quyền root, chỉ dùng cấu hình do người quản trị kiểm soát. Xác minh CIS_VICTIM_IP ứng với đúng máy. Với nhiều máy, đặt `lab_env_src` riêng trong host_vars. Máy đích cần quyền sudo. Goss v0.4.9 linux-amd64 được kiểm tra SHA-256 cả hai đầu. Nếu thiếu `goss/goss`, máy điều phối tải từ [bản phát hành Goss](https://github.com/goss-org/goss/releases/tag/v0.4.9) vào thư mục tạm.

## Chọn phạm vi

```bash
# Chạy một mục hoặc một thành viên trên Victim
ansible-playbook ansible/playbooks/goss.yml -e rule=1.5.2
ansible-playbook ansible/playbooks/goss.yml -e member=member1

# Chỉ kiểm tra trên máy điều phối, không dùng IP hay cấu hình AWS
ansible-playbook ansible/playbooks/goss.yml -e goss_local=true -e rule=7.1.1
ansible-playbook ansible/playbooks/goss.yml -e goss_local=true
```

Không kết hợp rule và member. Local mặc định chạy bằng tài khoản hiện tại. Để thử trên máy local có sudo và các phụ thuộc phù hợp, thêm `-e ansible_become=true -K` và khai báo `goss_local_ip` đúng IP riêng nếu kiểm tra SSH. Kết quả trên bản Ubuntu khác 24.04 chỉ dùng thử tích hợp.

## Nguồn và cách chấm

Playbook lấy từ Git cục bộ đúng commit [161e9ac](https://github.com/UniVniLo5c6/CIS-Benchmark-Ubuntu-24.04/tree/161e9acc3b07fd4d358d8af9f2a6a734d2a3789f) trên nhánh refactor/layout-and-shell-contract. Nếu thiếu commit, chạy `git fetch origin refactor/layout-and-shell-contract`. Khi cần đổi phiên bản, rà soát nội dung mới, cập nhật source_sha trong playbook rồi chạy lại kiểm thử. Không dùng các thay đổi chưa commit của bộ Bash để chấm.

1. Ansible đóng gói audit, cis-original/audit, expected, lib, defaults/controls.csv và defaults/expected.env. Chỉ lượt remediate đóng gói thêm remediation, cis-original/remediation, commands/remediate.sh và commands/confirm.sh.
2. Trên máy đích, cis.py sinh một tài nguyên command cho mỗi ID. Goss chạy `bash audit/<ID>.sh` với tối đa 3 lệnh song song. Các script gốc và điều kiện expected được xử lý bởi chính bộ Bash/Python của nhánh nguồn. Đây là tích hợp chạy và báo cáo, không phải phép kiểm chứng CIS độc lập.
3. So khớp kết quả exit-status với trace `steps/<ID>/result.json`. Với Automated, 0 là PASS và 1 là FAIL. Với Manual, 0 chỉ xác nhận thu bằng chứng thành công và được ghi PENDING. Lỗi thu thập, thiếu công cụ, timeout hoặc trace mâu thuẫn là ERROR. Số thành công thô của Goss có thể gồm cả Manual.
4. Ansible thu báo cáo trước khi báo lỗi kiểm tra. Có ERROR làm playbook thất bại. FAIL được báo trong CSV nhưng mặc định không làm Ansible thất bại. Thêm `-e fail_on_findings=true` nếu cần chặn cả FAIL. PENDING vẫn cần người duyệt. Dùng audit gốc nếu cần quy trình ký duyệt review.sh.

## Xem kết quả

Đường dẫn nằm sau `Collected` trong console. Mỗi lần chạy tạo một thư mục riêng dưới `reports/goss/<host>/`. Các báo cáo có thể chứa thông tin nội bộ nên không đưa lên Git.

```bash
dir=$(ls -dt reports/goss/cis-victim-v3/cis-goss-*/ | head -1)
head -n 6 "$dir/results.csv"
cat "$dir/metadata.json"
tar -xOzf "$dir/evidence.tar.gz" evidence/1.5.2.txt
tar -xOzf "$dir/evidence.tar.gz" steps/1.5.2/result.json
```

- `results.csv` có một hàng cho mỗi ID, trạng thái, expected, output rút gọn, lý do và đường dẫn minh chứng trong gói.
- `goss.yaml` được sinh theo từng thành viên. Mỗi mục có chú thích mã CIS, tiêu đề và expected, tiếp theo là lệnh Bash, exit-status và timeout. Goss dùng exit-status để chấm, còn bộ Bash đối chiếu output với expected. File này là ảnh chụp của một lượt chạy và không cần sửa thủ công.
- `metadata.json` ghi commit, host, hệ điều hành, thời điểm và thống kê. `goss.json` chứa kết quả Goss, được xuống dòng để dễ đọc. Với báo cáo cũ, dùng `python3 -m json.tool goss.json | less`.
- `evidence.tar.gz` chứa stdout, stderr và trace từng bước. Gói tạm trên máy đích được dọn cuối lượt.

Kiểm thử offline từ gốc repo bằng `python3 -B -m unittest discover -s goss -p test_cis.py -v`.

## Quy trình trên Victim-v3

Bật VPN và chạy từ Ubuntu điều phối. Các hàm bên dưới mặc định chọn cis-victim-v3. Lệnh thứ ba thay đổi máy thật. Chỉ chạy sau khi đã xem danh sách FAIL và đánh giá ảnh hưởng đến Docker.

```bash
source ~/projects/CIS-Benchmark-Ubuntu-24.04/commands/aliases.sh
cis-goss-audit
cis-goss-remediate
cis-goss-remediate --apply --approve-forwarding
cis-goss-reaudit
cis-goss-compare
```

- `cis-goss-audit` và `cis-goss` chạy Goss. Mỗi lượt `cis-goss-remediate` cũng tự chạy Goss lại ngay trước khi sửa để lấy mốc đối chiếu đúng thời điểm. Mốc này nằm ở `results.csv` của lượt remediate. Không dùng CSV do người vận hành tải lên để ra quyết định ghi.
- `cis-goss-remediate` mặc định chỉ xem trước. `--apply` cho phép sửa các mục tự động thông thường. Thêm `--approve-forwarding` mới cho phép sửa 3.3.1.1 đến 3.3.1.3. Các thay đổi SSH, UFW và TLS vẫn bị chặn trong quy trình này. Playbook chỉ cho phép remediate trên cis-victim-v3 qua SSH với sudo không cần nhập mật khẩu.
- `goss/remediate.py` chuyển bằng chứng FAIL sang định dạng báo cáo của bộ CIS cùng commit. Nếu có ERROR thì dừng trước khi sửa. Bash khóa các lượt ghi đồng thời, kiểm tra lại từng mục, sao lưu và chạy lần lượt. Sau mỗi thay đổi, Bash chạy kiểm tra lại. Manual chỉ thu bằng chứng, giữ PENDING và không có dòng trong `remediation.csv`.
- `FIXED` cần kiểm tra sau sửa đạt. `SKIPPED` có thể do đã đạt, chỉ xem trước hoặc chưa cấp quyền. Đọc cột reason. `FAILED` nghĩa là đã chạy sửa nhưng vẫn FAIL. `ERROR` là lỗi thực thi hoặc đo lường. Số changed của Ansible bao gồm cả thao tác sao chép tệp tạm nên không dùng để đếm số mục sửa.
- `cis-goss-reaudit` đo lại độc lập và tạo `comparison.csv` trong thư mục mới. Mặc định chọn lượt audit hoặc remediate gần nhất cùng máy, quyền, cấu hình, phiên bản và danh sách ID. Mốc có thể là dry-run. Dùng `--baseline` kèm tên thư mục cis-goss-... của lượt áp dụng để cố định mốc. Báo cáo cũ thiếu thông tin nhận dạng cần được đo lại. Khi chỉ kiểm tra một phần, truyền cùng `--rule` hoặc `--member` ở cả hai lần.
- `cis-goss-compare` đọc lại cặp gần nhất có bảng so sánh, chạy offline. Có thể chỉ định `--before` và `--after` với hai tên thư mục. So sánh lưu cả trạng thái và đầu ra rút gọn. FAIL chuyển sang PASS thể hiện máy đã đạt khi đo lại. PASS chuyển sang FAIL cần điều tra.

### Minh họa một mục

```bash
cis-goss-audit --rule 7.1.3
cis-goss-remediate --rule 7.1.3 --apply
cis-goss-reaudit --rule 7.1.3
cis-goss-compare
```

Nếu /etc/group đã đạt thì kết quả mong đợi là PASS → SKIPPED → PASS. Nếu ban đầu sai quyền, sửa thành công và đo lại đạt thì thấy FAIL → FIXED → PASS. Có thể thay `--rule 7.1.3` bằng `--member member3` ở cả ba bước. Dùng trực tiếp playbook với `-e goss_action=remediate -e goss_apply=true` hoặc `-e goss_action=reaudit`.

### Khi có thay đổi mạng

Việc tắt forwarding có thể làm mất đường đi giữa các mạng Docker. Bash kiểm tra trước, lưu cấu hình tại `/var/backups/cis-layout/<CIS run>/forwarding/` trên Victim và đặt hẹn giờ khôi phục sau 5 phút **chỉ cho forwarding**. Ansible dùng phiên SSH mới, yêu cầu cả ba container đang chạy rồi gọi confirm.sh để kiểm tra địa chỉ SSH, DNS, HTTP 200, kết nối TCP từ WordPress đến MariaDB, mTLS tới Logger và audit lại. Xác nhận thành công mới hủy hẹn giờ. Chưa xác nhận thì trạng thái là PENDING_CONFIRMATION. Kiểm tra rollback và ứng dụng trước khi chạy tiếp nếu kết nối lỗi.

```bash
cis-ssh 'sudo systemctl list-timers --all "cis-ipv4-*"'
cis-ssh 'sysctl net.ipv4.ip_forward net.ipv4.conf.all.forwarding net.ipv4.conf.default.forwarding'
cis-ssh 'sudo docker ps --format "{{.Names}} {{.Status}}"'
cis-ssh 'curl -LsS --max-time 10 -o /dev/null -w "%{http_code}\\n" http://127.0.0.1:8080/'
```

Tệp `remediation.tar.gz` của lượt sửa chứa bằng chứng trước và sau, nhật ký và biên nhận confirmation.json nếu đã xác nhận mạng. Bản sao lưu trên Victim nằm riêng. Cần đo lại sau khi khởi động lại Docker hoặc máy ảo vì trạng thái runtime có thể thay đổi.
