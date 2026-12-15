# Checklist Công Việc — Lê Trần Nguyên Ngọc (Client App & Lead Tích hợp)

> **Trạng thái hiện tại:** Đã hoàn thành Phase 1 (Setup repo `Crypto-Lab-02`, khung `CMakeLists.txt`, bộ `docs/specs/`).
> **Nhánh làm việc:** `feature/client-app` (luôn `git pull origin main` trước khi bắt đầu Phase 2A).

---

## Phase 2A: Dựng khung Client & Nối API Auth (Ngày 3 – Ngày 5)
- [ ] **Kéo code mới nhất từ `main`:** Đảm bảo đã có `CryptoCore.h` (Minh Ngọc), `AccessControl.h` (Kiên) và CI xanh (Giang).
- [ ] **Dựng khung ứng dụng Client:** Thiết kế CLI menu (hoặc Local Daemon + Web UI nhẹ) cho các thao tác cơ bản.
- [ ] **Viết tầng HTTP Client:** Dùng `cpp-httplib` (hoặc thư viện đã chốt) để gọi các endpoint xác thực của Server:
  - [ ] `POST /api/v1/auth/register`
  - [ ] `POST /api/v1/auth/login` (lưu giữ JWT token trong phiên làm việc của Client).
  - [ ] *Lưu ý:* Nếu Server của Giang chưa xong, tạo mock response theo đúng `api-contract.yaml` để chạy thử luồng trước.
- [ ] **Cuối Ngày 5 (Checkpoint PR đợt 1):** Review nhanh PR của Minh Ngọc (AES-GCM), Giang (Auth/JWT), Kiên (URL logic) để đảm bảo không ai code lệch Spec.

---

## Phase 2B: Hoàn thiện Client & Tích hợp CryptoCore (Ngày 6 – Ngày 7)
- [ ] **Tích hợp `CryptoCore` của Minh Ngọc (OpenSSL 3.x):**
  - [ ] Đọc file bất kỳ (`.txt`, `.pdf`, `.docx`,...) ở chế độ nhị phân (`std::ios::binary`).
  - [ ] Gọi `encrypt_aes_gcm` (với `aad = {}` mặc định như đã chốt) sinh DEK + Nonce riêng cho từng file trước khi upload.
  - [ ] Gọi `decrypt_aes_gcm` để giải mã file khi tải về máy.
- [ ] **Hoàn thiện đầy đủ các lệnh/chức năng trên Client:**
  - [ ] Upload file ghi chú đã mã hóa lên Server.
  - [ ] Liệt kê danh sách ghi chú của người dùng.
  - [ ] Chia sẻ ghi chú: tạo URL tạm thời (gắn TTL, giới hạn lượt xem, cờ yêu cầu xác thực) và chia sẻ E2EE (trao đổi khóa X25519).
  - [ ] Hủy chia sẻ (`Revoke`) và xóa ghi chú.
- [ ] **Mở PR nhánh `feature/client-app`** vào cuối Ngày 7.

---

## Phase 3: Tích hợp Hệ thống & Kiểm thử E2E (Ngày 8 – Ngày 11)
- [ ] **Merge tổng vào `main` (Cuối Ngày 8):** Review và merge toàn bộ 4 nhánh khi GitHub Actions CI chạy xanh.
- [ ] **Viết Integration Test tổng (`project_02_test/`):**
  - [ ] Kịch bản E2E: Đăng ký $\rightarrow$ Đăng nhập $\rightarrow$ Upload file mã hóa $\rightarrow$ Tạo URL tạm thời $\rightarrow$ Truy cập thành công $\rightarrow$ Hết hạn / Revoke bị chặn (410/403).
  - [ ] Kịch bản E2EE: 2 Client trao đổi public key qua Server $\rightarrow$ sinh cùng session key $\rightarrow$ giải mã ghi chú chia sẻ.
- [ ] **Đo hiệu năng (Benchmark):** Đo thời gian mã hóa/giải mã AES-256-GCM với các kích thước file khác nhau (vd: 100KB, 1MB, 10MB) để lấy số liệu đưa vào báo cáo.
- [ ] **Code Freeze (Cuối Ngày 11):** Đóng băng mã nguồn khi cả 4 mảng test đều pass 100%.

---

## Phase 4: Tổng hợp Báo cáo & Đóng gói Nộp bài (Ngày 12 – Ngày 14)
- [ ] **Dựng khung LaTeX:** Copy template `fit_hcmus.sty` từ Đồ án 1 sang `project_02_report/`.
- [ ] **Viết phần báo cáo phụ trách:** Tổng quan ứng dụng, Hướng dẫn build/chạy CMake, Kết quả Kiểm thử tổng & Benchmark.
- [ ] **Tổng hợp & Rà soát (Ngày 13 – 14):**
  - [ ] Gom nội dung + sơ đồ từ Minh Ngọc, Giang, Kiên.
  - [ ] Kiểm tra kỹ: **TUYỆT ĐỐI KHÔNG chèn đoạn mã nguồn vào PDF**, đủ tên + phiên bản trình biên dịch/thư viện, không bị lỗi tràn lề (`Overfull \hbox`).
- [ ] **Đóng gói & Test sạch:**
  - [ ] Nén file `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` gồm đúng 3 thư mục: `project_02_source`, `project_02_report` (chỉ chứa `.pdf`), `project_02_test`.
  - [ ] Giải nén ra một thư mục trắng, chạy `cmake -S . -B build && cmake --build build && ctest` để chắc chắn biên dịch và chạy test sạch sẽ 100%.