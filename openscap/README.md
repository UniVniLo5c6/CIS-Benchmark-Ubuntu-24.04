# OpenSCAP SCE cho 28 chỉ tiêu CIS của nhóm

Playbook `ansible/playbooks/openscap.yml` chạy OpenSCAP với 28 Bash audit từ commit CIS đã ghim `161e9ac`. Bộ tạo `generate_sce.py` sinh XCCDF 1.2 và các wrapper SCE cho những script đó. Chế độ được hỗ trợ là audit và reaudit. Playbook không tự sửa cấu hình Victim.

Đây là một cách thực thi và báo cáo khác cho **cùng bộ Bash CIS** đang dùng với Goss. Kết quả OpenSCAP SCE và Goss không phải hai phép kiểm tra độc lập. Muốn đối chiếu độc lập, cần dùng một data stream SCAP khác, ghi rõ phiên bản benchmark, profile và mapping từng rule.

## Chuẩn bị

Victim-v3 cần Ubuntu 24.04, Python 3, quyền sudo qua SSH và `oscap` có SCE. Máy điều phối cần Ansible Core, Git, inventory v3 và `deployment/lab.env.v3.local`. Playbook sẽ báo lỗi nếu Victim chưa cài `oscap`. Việc cài đặt gói trên Victim cần được xử lý riêng trước khi chạy vì nó thay đổi trạng thái lab.

```bash
source ~/projects/CIS-Benchmark-Ubuntu-24.04/commands/aliases.sh
cis-SCAP-audit
cis-SCAP-audit --rule 7.1.3
cis-SCAP-audit --member member2
cis-SCAP-reaudit
cis-SCAP-show
cis-SCAP-compare
```

Mỗi lượt tạo `reports/openscap/cis-victim-v3/<run>/results.xml`, `report.html` và `metadata.json` trên máy điều phối. Dùng `cis-SCAP-show` để xem trạng thái theo mã CIS. Với Manual, SCE trả về `notchecked` sau khi thu bằng chứng, người đánh giá phải duyệt riêng.

Không dùng `--remediate` với cấu hình lab này. Muốn bổ sung remediation bằng OpenSCAP cần kiểm soát bản sao lưu, phiên SSH mới, dịch vụ Docker và mapping trạng thái sau sửa.
