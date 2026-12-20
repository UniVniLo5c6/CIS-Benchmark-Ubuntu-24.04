# Kiểm chứng của nhánh refactor

## Cập nhật parser TLS ngày 18/12/2026

`bash tests/run.sh`: **41 unittest đạt**. Ba test mới kiểm tra `queue.type`
không ghi đè `type`, các tham số có dấu chấm không giả dạng `type`/`StreamDriver`,
và lỗi syntax rsyslog vẫn trả ERROR. Test đã tái hiện lỗi trước khi sửa parser.

Audit live trên Victim-02 trước bản sửa đã thu đủ 28 mục: 16 PASS, 3 FAIL,
2 ERROR, 7 PENDING. Một ERROR do thiếu getfacl, một do parser đọc queue.type
thành type. Sau triển khai commit 3d3dafd và cài acl trên Victim-02, reaudit đủ
28 mục cho **17 PASS, 3 FAIL, 0 ERROR, 8 PENDING**. Kết quả và đường dẫn run được
ghi trong [runbook triển khai](../deployment/README.md). Ba FAIL chưa được sửa,
Manual chưa được người duyệt kết luận. Kết quả fixture dưới đây là lịch sử của
bản refactor ban đầu; các giới hạn ở phần cuối mô tả thời điểm kiểm chứng đó.

## Kiểm chứng ban đầu

Ngày: 15/12/2026. Nguồn: upstream `0dfd3fe`. Lệnh: `bash tests/run.sh`.

Kết quả: **38 unittest đạt**. Các phép kiểm đều chạy trên fixture/thư mục tạm hoặc hàm giả lập; không dùng sudo để sửa hệ thống thật, không gọi AWS và không triển khai lên EC2.

## Những hành vi đã được kiểm tra

- Cú pháp toàn bộ shell/Python trên đường chạy mới; đủ 28 entrypoint audit, 20 remediation, đúng danh mục gốc.
- Hash 40 script gốc trong legacy khớp bản trước refactor.
- Permission PASS/FAIL/ERROR: 0644/0600, group write, execute dù giá trị số nhỏ hơn, bit đặc biệt, sai owner, thiếu file.
- Phân biệt lỗi đọc sysctl/service với cấu hình không đạt; phát hiện persistent conflict.
- Không suy ra module vắng khi cây module không đọc được; phân biệt absence/disabled/builtin.
- Không dùng giá trị Ubuntu reference khi APT effective thiếu.
- Không chấp nhận chuỗi echo hoặc nhánh điều kiện TMOUT chưa hỗ trợ như cấu hình đạt.
- TLS comment hoặc file không include không được tính như action gtls có hiệu lực.
- CSV round-trip với dấu phẩy, ngoặc kép và xuống dòng; file/thư mục kết quả private.
- Thiếu/trùng bản ghi, sai schema/status/action, evidence bị sửa và quyết định Manual giả bị từ chối.
- Manual thu thành công vẫn PENDING; review phải có reviewer/rationale; review FAIL giữ exit 1.
- Re-audit đo lại trạng thái, không ghi đè baseline, không chuyển quyết định Manual cũ sang lần đo mới.
- Baseline sai host, config đổi, chưa hoàn tất hoặc là remediation report đều bị từ chối.
- Pre-check ERROR không gọi fix; post-check ERROR không bị hạ thành FAIL; xuất CSV không làm mất exit 2.
- Dry-run không đổi file; --apply từ chối fixture; Manual không đi vào remediation tự động.
- Không thể dùng API hoàn tất xác nhận network trong fixture để chuyển pending thành FIXED.
- Cấu hình không an toàn không được source; lab config không ghi đè Expected constants.
- Kiểm tra nội dung APT/TMOUT thực sự được khối printf sinh ra trong thư mục tạm.

## Chưa chứng minh

- Chưa chạy tích hợp 28 mục trên Ubuntu 24.04 EC2 mới hoặc môi trường lab hiện tại.
- Chưa thử thực sự các thao tác package, filesystem remount, restart service, UFW/SSH rollback/timer và mTLS confirmation.
- Chưa đối chiếu đầy đủ từng điều kiện/profile với PDF Benchmark chính thức; metadata nguồn và các thay đổi có chủ đích được ghi riêng.
- Không được dùng số test này để thay thế 28/28 compliance hoặc tuyên bố đã thử mọi nhánh lỗi.

Sau khi deploy vào lab thử, cần ghi commit/tree hash, host, baseline, cấu hình và kết quả trước/sau. Chỉ push nhánh khi người dùng chủ động quyết định.
