# Triển khai & vận hành lab — v3

Luồng hiện hành sử dụng topo **v3** gồm 3 EC2 Ubuntu 24.04 (`cis-controller-v3`
public SSH jump, `cis-victim-v3` private subnet, `cis-logger-v3` private subnet):

- [AWS_V3.md](AWS_V3.md): Thông số AWS, Security Group, đường mạng và kết quả kiểm chứng v3.
- [LAM_LAI_V3.md](LAM_LAI_V3.md): Hướng dẫn hiểu và dựng lại topo v3 cho đồ án.
- [ssh_config.v3.example](ssh_config.v3.example): Mẫu inventory SSH (chép thành `deployment/ssh_config.v3.local`, không commit).
- [lab.env.v3.example](lab.env.v3.example): Mẫu cấu hình lab cho Victim v3 (chép thành `deployment/lab.env.v3.local`, quyền `600`, không commit).
- [package-release.sh](package-release.sh): Đóng gói một commit kèm SHA-256 để `commands/remote.py` triển khai sạch lên Victim.

Tài liệu và cấu hình mẫu của topo cũ (`Controller-02` / `Victim-02`) đã được
chuyển sang [legacy/v2/deployment/](../legacy/v2/deployment/) để lưu trữ.
