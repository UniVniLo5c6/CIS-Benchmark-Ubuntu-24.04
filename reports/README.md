# Báo cáo mỗi lượt chạy

Mỗi run có `metadata.json`, `results.csv`, `evidence/<ID>.txt` và
`stderr/<ID>.log`. Reaudit thêm `comparison.csv`; review Manual thêm
`reviews.csv`; remediation còn có output trước/sau và log sửa.

Console in RUN_DIR. `commands/show.py RUN_DIR` hiển thị bảng; thêm
`--rule <ID>` để xem stdout/stderr đầy đủ. Báo cáo không được chỉnh sau
khi tạo; evidence có SHA-256 trong CSV. Trên Victim, run thuộc root và
thư mục 0700/file 0600. Các run sinh ra không commit vào Git.
