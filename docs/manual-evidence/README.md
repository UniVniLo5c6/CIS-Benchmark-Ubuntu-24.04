# Minh chứng & đánh giá 8 mục Manual (CIS Ubuntu 24.04 v2.0.0)

Thư mục này lưu **ảnh chụp màn hình và mô tả đối chiếu** cho 8 mục Manual để nộp/kiểm chứng cùng bộ 20 mục Automated trên GitHub (trong khi `reports/` giữ nguyên ở `.gitignore`).

| ID | Phụ trách | Trang PDF | Nội dung | Thư mục ảnh & mô tả |
|---|---|---|---|---|
| `1.2.2.1` | member1 | 147 | Updates, patches and security software reviewed | [1.2.2.1/README.md](1.2.2.1/README.md) |
| `6.2.3.30` | member1 | 877 | Running and on-disk audit configuration reviewed | [6.2.3.30/README.md](6.2.3.30/README.md) |
| `2.1.4` | member2 | 268 | Listening services reviewed | [2.1.4/README.md](2.1.4/README.md) |
| `3.1.1` | member2 | 392 | IPv6 status identified | [3.1.1/README.md](3.1.1/README.md) |
| `7.1.13` | member3 | 951 | SUID and SGID files reviewed | [7.1.13/README.md](7.1.13/README.md) |
| `1.1.1.11` | member3 | 62 | Unused filesystem modules reviewed | [1.1.1.11/README.md](1.1.1.11/README.md) |
| `6.1.1.1.4` | member4 | 740 | Journald access reviewed | [6.1.1.1.4/README.md](6.1.1.1.4/README.md) |
| `6.1.1.1.5` | member4 | 743 | Journald rotation reviewed | [6.1.1.1.5/README.md](6.1.1.1.5/README.md) |

## Quy trình kiểm chứng chung với Automated
1. Chạy `cis-audit` / `cis-reaudit` để thu thập `evidence/<ID>.txt` gốc (20 Automated tự chấm, 8 Manual ở trạng thái `PENDING`).
2. Mở từng mục bằng `cis-show <ID>`, chụp ảnh minh chứng đặt vào `docs/manual-evidence/<ID>/` và điền mô tả vào `README.md` tương ứng.
3. Ghi nhận quyết định chính thức vào báo cáo bằng `commands/review.sh --run <RUN_DIR> --rule <ID> --status <PASS|FAIL> --reviewer ... --reason ...` trên Victim.
