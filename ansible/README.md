# Ansible Platform Layer + Bash CIS Engine (v3)

Nhánh `feat/ansible-platform` bổ sung lớp điều phối **Ansible** dùng làm nền tảng quản lý topo 3 máy v3 (`controller`, `victim`, `logger`), trong khi **giữ nguyên 100% lõi kiểm tra & sửa CIS bằng Bash/Python v3** (`cis-original/`, `audit/`, `remediation/`, `expected/`, `lib/`).

Thư mục `legacy/ansible/` được giữ nguyên tuyệt đối để đảm bảo toàn vẹn hash đối chiếu nguồn gốc.

## Chuẩn bị

```bash
cd ~/projects/CIS-Benchmark-Ubuntu-24.04
cp ansible/inventory/v3.ini.example ansible/inventory/v3.ini
```

Đảm bảo `deployment/ssh_config.v3.local` và `deployment/lab.env.v3.local` đã tồn tại và có quyền `600`.

## Cách chạy

```bash
export ANSIBLE_CONFIG=ansible/ansible.cfg

# 1. Kiểm tra nền tảng 3 máy (Controller, Logger mTLS 6514, Victim Docker/Nginx/UFW)
ansible-playbook ansible/playbooks/platform_check.yml

# 2. Chạy CIS Audit (đóng gói commit HEAD → đẩy lên Victim → chạy Bash audit → kéo & kiểm tra SHA-256)
ansible-playbook ansible/playbooks/audit.yml
ansible-playbook ansible/playbooks/audit.yml -e rule=3.3.1.1

# 3. Chạy CIS Remediation (mặc định dry-run; thêm -e apply=true để áp dụng thật)
ansible-playbook ansible/playbooks/remediate.yml -e baseline=<RUN_ID>
ansible-playbook ansible/playbooks/remediate.yml -e baseline=<RUN_ID> -e rule=1.1.1.1 -e apply=true
ansible-playbook ansible/playbooks/remediate.yml -e baseline=<RUN_ID> -e apply=true -e approve_shm=true -e approve_forwarding=true

# 4. Chạy Re-audit độc lập (sinh comparison.csv)
ansible-playbook ansible/playbooks/reaudit.yml -e baseline=<RUN_ID>
```

Các lệnh Bash/Python trực tiếp (`cis-audit`, `cis-remediate`, `cis-reaudit`, `cis-show`) vẫn hoạt động song song bình thường.
