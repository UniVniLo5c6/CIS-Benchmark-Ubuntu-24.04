# Mã Audit từ CIS Ubuntu Linux 24.04 LTS v2.0.0

Trong `audit/<ID>/`, 13 file `*-bash.sh` là các khối Bash ở 12 mục. 32 file `*-cmd.sh` là lệnh shell đã bỏ dấu nhắc # và thêm shebang. Bản trích đã nối lại dòng bị ngắt khi dàn trang, nên không thể khẳng định giống từng byte trong PDF. Repo không kèm PDF. Khi cần sửa cách chấm, sửa phần đối chiếu bên ngoài thư mục này.

Mở [mapping trang in](../reference/controls.csv) và [hướng dẫn đối chiếu](../expected/README.md). Mỗi JSON lưu thứ tự bước và SHA-256. Bản đã kiểm tra trong Git là mốc để phát hiện thay đổi ngoài dự kiến.

## Ví dụ từ Ubuntu local hoặc Controller-v3 đã nạp alias

```bash
source ~/.bashrc
cis-audit --rule 1.5.2
cis-show 1.5.2
```

Ví dụ này triển khai bản đã commit qua SSH, sau đó Victim chạy [01-cmd.sh](audit/1.5.2/01-cmd.sh) và [02-bash.sh](audit/1.5.2/02-bash.sh). Giá trị mong đợi theo trang in 175 là

```text
fs.protected_symlinks = 1
```

Xem [expected/1.5.2.json](../expected/1.5.2.json). Nếu `sysctl` chạy thành công nhưng giá trị runtime hoặc cấu hình bền vững khác `1` thì FAIL. Nếu công cụ lỗi thì ERROR. Với các mục kernel module (`1.1.1.1`, `1.1.1.2`, `1.1.1.3`), bước 2 và 3 chỉ chạy khi module tồn tại trong cây kernel.

## Ngoại lệ và phạm vi

- Không chạy vòng lặp trực tiếp qua toàn bộ file. Các mục 1.1.1.1, 1.1.1.2, 1.1.1.3 chỉ cần hai bước sau nếu tìm thấy module. Mục 1.2.2.1 bỏ qua `apt update` để tránh ghi vào cache. Người duyệt cần kiểm tra độ mới của metadata APT. Mục 1.1.1.11 có cả lệnh đơn và script tổng hợp.
- Các script có thể tự bỏ qua lỗi nội bộ hoặc che stderr. Trình bao lưu mã thoát của tiến trình và pipeline cuối, không quan sát được mọi lệnh bên trong. Ví dụ 7.1.13 chuyển lỗi find vào /dev/null. Danh sách thu được cần người duyệt kiểm tra phạm vi quét.
- Mã chấm và kiểm tra bổ sung do nhóm viết. Không suy diễn kết quả 28 mục thành chứng nhận toàn bộ benchmark. Kiểm tra quyền phân phối tài liệu trước khi chia sẻ bản trích ra ngoài nhóm.
