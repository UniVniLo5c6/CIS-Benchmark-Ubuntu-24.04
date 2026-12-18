# Chạy từ local qua Controller-02 tới Victim-02

`remote.py` dùng SSH ProxyJump theo `ssh_config.local`. Nó đóng gói đúng commit,
đưa source lên Victim, chép cấu hình lab, gọi wrapper có sẵn bằng sudo, rồi
chép cả thư mục run về local. Output console từ Victim được hiển thị nguyên
dạng; CSV, stdout, stderr và metadata nằm trong bản sao report. Archive cũng
được sao sang `~/cis-reports/<host>/<run>/report.tar.gz` trên Controller. Không cần
chép private key lên Controller.

```bash
cp deployment/ssh_config.example deployment/ssh_config.local
chmod 600 deployment/ssh_config.local
cp defaults/lab.env.example /path/private/lab.env
chmod 600 /path/private/lab.env
# Điền địa chỉ thật sau khi kiểm tra AWS; không dùng giá trị mẫu khi IP đã đổi.

python3 deployment/remote.py audit \
  --ssh-config deployment/ssh_config.local \
  --config /path/private/lab.env \
  --output /path/private/cis-reports

python3 deployment/show.py /path/private/cis-reports/cis-victim-02/<RUN_ID>/<RUN_ID>
python3 deployment/show.py /path/private/cis-reports/cis-victim-02/<RUN_ID>/<RUN_ID> --rule 6.1.2.9
```

Lượt tiếp theo cùng release/config, dùng **RUN_ID** trên Victim:

```bash
python3 deployment/remote.py reaudit --baseline '<RUN_ID>' \
  --ssh-config deployment/ssh_config.local \
  --config /path/private/lab.env --output /path/private/cis-reports

python3 deployment/remote.py remediate --baseline '<RUN_ID>' --rule 1.5.7 \
  --ssh-config deployment/ssh_config.local \
  --config /path/private/lab.env --output /path/private/cis-reports
```

Remediate mặc định là dry-run. `--apply` yêu cầu root trên Victim và baseline
đúng host/config. Với UFW, SSH và TLS còn cần flag `--approve-firewall`,
`--approve-ssh`, `--approve-tls` tương ứng. Chỉ dùng sau khi xem tác động.

Script triển khai giữ nguyên trạng thái source của commit; `lab.env` nằm cạnh
source và được loại khỏi Git. Archive report được giữ cùng bản giải nén để
truy vết dữ liệu nhận được. Nếu command remote có ERROR/FAIL, công cụ vẫn lấy
báo cáo rồi trả đúng exit code. Chạy `show.py` để xem output gốc từng tiêu chí.

Phiên bản này dùng script ở `audit/` và `remediation/` đang có. Xem
[`SCRIPT_PROVENANCE.md`](../docs/SCRIPT_PROVENANCE.md) về điều kiện để gọi mã
đó là nguyên văn CIS.
