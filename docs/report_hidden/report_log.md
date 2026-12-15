# Nhật Ký Báo Cáo Đồ Án 2 — Ghi Chép Theo Tiến Độ

> **Mục đích:** Ghi lại toàn bộ thông tin cần thiết ngay trong lúc code (Phase 2 & 3) để sang Phase 4 chỉ việc chuyển sang LaTeX (`fit_hcmus.sty`).
> **Lưu ý quan trọng của đề bài:** Báo cáo PDF **KHÔNG được chèn đoạn mã nguồn**. Chỉ ghi lại kiến trúc, luồng xử lý, số liệu, bảng biểu và mã sơ đồ (Mermaid/PlantUML).

---

## 1. Tổng quan ứng dụng *(Nguyên Ngọc phụ trách chính)*
*Ghi chú lại khi hoàn thiện các tính năng của Client ở Phase 2B:*
- **Mục tiêu ứng dụng:** Ứng dụng chia sẻ ghi chú (file nhị phân bất kỳ `.txt`, `.pdf`, `.docx`,...) bảo mật theo mô hình Client–Server với mã hóa phía Client (AES-256-GCM), E2EE (ECDH X25519) và kiểm soát truy cập theo thời gian.
- **Danh sách chức năng đã triển khai:**
  - [ ] Đăng ký / Đăng nhập & quản lý phiên bằng JWT.
  - [ ] Mã hóa file tại Client trước khi upload, giải mã khi tải về.
  - [ ] Liệt kê, xóa ghi chú.
  - [ ] Chia sẻ qua URL tạm thời (giới hạn thời gian hết hạn, số lượt xem) & Hủy chia sẻ (Revoke).
  - [ ] Chia sẻ E2EE giữa 2 người dùng bằng khóa phiên.
- **Tính năng nâng cao (nếu có):** *(Ghi vào đây nếu có làm thêm UI nhẹ, local daemon, hoặc tối ưu đặc biệt)*
- **Hướng dẫn biên dịch & khởi chạy (CMake):**
  - Lệnh build: `cmake -S . -B build && cmake --build build`
  - Lệnh chạy Server: *(điền sau khi chốt target name)*
  - Lệnh chạy Client: *(điền sau khi chốt target name)*
  - Lệnh chạy Test: `ctest --test-dir build --output-on-failure`

---

## 2. Thiết kế và Kiến trúc
*Bắt buộc ghi chính xác tên và phiên bản công cụ/thư viện (phối hợp với Giang & Minh Ngọc):*

### 2.1. Môi trường, Trình biên dịch & Thư viện
| Thành phần | Tên công cụ / Thư viện | Phiên bản cụ thể | Mục đích sử dụng |
| :--- | :--- | :--- | :--- |
| Ngôn ngữ | C++ | C++17 | Ngôn ngữ cài đặt chính |
| Trình biên dịch | GCC / Clang / MSVC | *(chạy `g++ --version` để điền)* | Biên dịch mã nguồn |
| Build system | CMake | *(chạy `cmake --version` để điền)* | Quản lý build & CTest |
| Thư viện mật mã | OpenSSL | 3.x *(điền bản cụ thể)* | AES-256-GCM, X25519, HKDF, CSPRNG |
| HTTP Client/Server | cpp-httplib | *(điền version)* | Giao tiếp REST API |
| JSON | nlohmann/json | *(điền version)* | Parse/Serialize JSON |
| Database / JWT | SQLite / jwt-cpp | *(điền version)* | Lưu ciphertext/metadata & xác thực phiên |

### 2.2. Sơ đồ thiết kế & Sơ đồ luồng (Dùng Mermaid để xuất ảnh vector)
*Phác thảo luồng hoạt động của Client tại đây để vẽ hình chèn vào LaTeX:*
- **Sơ đồ 1:** Kiến trúc tổng thể Client – Server – Storage *(Giang + Nguyên Ngọc)*.
- **Sơ đồ 2:** Luồng Upload & Download mã hóa phía Client *(Minh Ngọc + Nguyên Ngọc)*.
- **Sơ đồ 3:** Luồng trao đổi khóa E2EE (X25519 + HKDF) *(Minh Ngọc)*.
- **Sơ đồ 4:** Luồng tạo, xác thực và thu hồi URL tạm thời *(Kiên)*.

---

## 3. Chi tiết cài đặt & Tối ưu (Tricks / Optimizations)
*Ghi lại ngay khi bạn làm được một điểm tối ưu trong lúc code Client hoặc ghép hệ thống:*
- **Vấn đề / Điểm tối ưu 1:** *(Ví dụ: Xử lý đọc/ghi file nhị phân lớn theo từng chunk thay vì load hết vào RAM, hoặc tái sử dụng kết nối HTTP Keep-Alive).*
  - **Lý do chọn:** ...
  - **Kết quả thực tiễn:** *(Ví dụ: Giảm X% lượng RAM tiêu thụ / tăng Y% tốc độ xử lý trên file 10MB).*

---

## 4. Thách thức và Giải pháp
*Mỗi lần gặp bug khó khi tích hợp Client – Server – CryptoCore, ghi ngay 3 dòng vào đây:*
1. **Thách thức (Phase 1/2 - Chốt AAD trong AES-GCM):**
   - *Vấn đề:* Lúc Client mã hóa file trước khi gửi `POST /api/v1/notes`, Server chưa sinh `note_id` nên không thể đưa `note_id` vào AAD.
   - *Giải pháp:* Thống nhất đặt `aad = {}` mặc định để khớp API Contract, nhưng vẫn giữ sẵn tham số tùy chọn `const Bytes& aad = {}` trong `CryptoCore.h` để dễ dàng mở rộng (như gắn tên file) mà không phá vỡ interface.
2. **Thách thức 2 (Tích hợp Client–Server / Binary file / CORS / ...):**
   - *Vấn đề:* ...
   - *Giải pháp:* ...

---

## 5. Kiểm thử & Benchmark *(Nguyên Ngọc tổng hợp ở Phase 3)*
- **Framework kiểm thử:** CTest + *(GoogleTest / Catch2 — điền tên framework nhóm chọn)*.
- **Bảng tổng hợp kết quả 4 mảng kiểm thử bắt buộc:**
  | Mảng kiểm thử | Số lượng test case | Trạng thái (Pass/Fail) | Ghi chú các case tiêu cực (Negative tests) |
  | :--- | :---: | :---: | :--- |
  | 1. Xác thực (Auth) | | | Sai mật khẩu, JWT hết hạn, JWT giả mạo |
  | 2. Mã hóa/Giải mã | | | Sửa 1 byte ciphertext/tag bị AES-GCM từ chối |
  | 3. Giới hạn truy cập | | | Link hết hạn (410), vượt lượt xem, đã Revoke |
  | 4. E2EE (Session Key) | | | Khớp session key 2 bên, zeroize key khỏi RAM |
  | 5. Integration (E2E) | | | Toàn luồng Client $\leftrightarrow$ Server |

- **Bảng số liệu Benchmark mã hóa/giải mã file (nếu có):**
  | Kích thước file | Loại file | Thời gian mã hóa (ms) | Thời gian giải mã (ms) | Tốc độ (MB/s) |
  | :--- | :--- | :---: | :---: | :---: |
  | 100 KB | `.txt` | | | |
  | 1 MB | `.pdf` | | | |
  | 10 MB | `.docx` / `.bin` | | | |

---

## 6. Cải tiến tương lai *(Kiên phụ trách chính, cả nhóm đóng góp)*
- Nâng cấp giao tiếp HTTP lên HTTPS (TLS 1.3) cho môi trường thực tế.
- Bổ sung cơ chế Forward Secrecy nâng cao (Double Ratchet) cho chia sẻ E2EE nhiều lần.
- Thêm Audit Log (ghi nhật ký truy cập) và giao diện Web/Desktop hoàn chỉnh hơn.