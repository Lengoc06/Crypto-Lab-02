# Báo cáo kỹ thuật toàn hệ thống — Đồ án Crypto-Lab-02

**Nhóm 4 thành viên:** Trịnh Minh Ngọc (24127209 — Crypto Core), Sử Trường Giang (24127005 — Server, Auth, DB & CI), Nguyễn Trung Kiên (24127068 — Access Control & Sharing), Lê Trần Nguyên Ngọc (24127090 — Client CLI/TUI & Lead Tích hợp)  
**Đơn vị:** Bộ môn Công nghệ Tri thức — Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM | **Biên soạn:** Trịnh Minh Ngọc

---

## 1. Kiến trúc bảo mật, mật mã và công nghệ toàn hệ thống

### 1.1. Kiến trúc tổng thể Zero-Knowledge Client–Server (4 phân hệ)

Hệ thống chia sẻ ghi chú bảo mật **Crypto-Lab-02** được xây dựng bằng ngôn ngữ **C++17** theo kiến trúc *Zero-Knowledge Client–Server*, phân tách rõ thành bốn phân hệ độc lập giao tiếp qua hợp đồng REST API `/api/v1/...` và kiểm chứng chéo bằng bộ kiểm thử tự động:

- **Phân hệ Crypto Core (`crypto_lab02::crypto` — Trịnh Minh Ngọc):** Đảm nhiệm toàn bộ nguyên thủy mật mã bậc cao trên OpenSSL 3.x gồm mã hóa tệp luồng AES-256-GCM, băm SHA-256 một lượt, trao đổi khóa ECDH X25519 + HKDF-SHA256, bọc/mở khóa DEK, dẫn xuất khóa mật khẩu `scrypt`, bộ đệm bảo mật RAII `SecureBytes` tự hủy bằng `OPENSSL_cleanse`, so sánh hằng thời gian `CRYPTO_memcmp` và giải mã Base64/Base64URL bảo mật.
- **Phân hệ Backend Server, Auth, SQLite DB & CI (`crypto_lab02::auth`, `db`, `server` — Sử Trường Giang):** Vận hành máy chủ REST `crypto_app` trên `127.0.0.1` bằng `cpp-httplib`, xác thực tài khoản và cấp/thu hồi JWT, lưu trữ bản mã nhị phân theo UUIDv4 chống Path Traversal (`NoteStore`), quản trị cơ sở dữ liệu nhúng SQLite3 gồm 6 bảng (`users`, `user_sessions`, `notes`, `share_links` đang hoạt động trực tiếp; cùng 2 bảng `dh_sessions` và `audit_logs` được thiết kế sẵn ở lược đồ `schema.sql` làm nền mở rộng, hiện chưa mở HTTP route hay ghi trực tiếp khi chạy), và duy trì quy trình CI bảo mật 3 tác vụ trên GitHub Actions.
- **Phân hệ Access Control & Sharing Engine (`crypto_lab02::access` — Nguyễn Trung Kiên):** Kiểm soát quyền sở hữu chống IDOR, sinh mã chia sẻ 256-bit ngẫu nhiên chỉ lưu băm `token_hash`, cưỡng chế thứ tự xác thực 5 bước, cập nhật nguyên tử lượt xem chống tranh chấp đồng thời, hủy chia sẻ (*revoke*) và chạy tiến trình nền `ShareCleanupScheduler` định kỳ dọn liên kết hết hạn/hết lượt/bị thu hồi.
- **Phân hệ Client App CLI/TUI & Tích hợp (`crypto_lab02::client` — Lê Trần Nguyên Ngọc):** Cung cấp hai ứng dụng đa nền tảng (`crypto_client` dòng lệnh và `crypto_tui` giao diện FTXUI) cùng tiện ích Vault CLI tùy chọn trên POSIX (`crypto_cli`), thực hiện mã hóa/giải mã tệp hoàn toàn cục bộ, giữ URL fragment `#key=<base64url>` tách biệt khỏi máy chủ, quản lý khóa trong RAM/Vault và xóa sạch dữ liệu nhạy cảm khi đăng xuất hoặc thoát.

### 1.2. Danh sách công cụ và thư viện sử dụng

Toàn bộ phụ thuộc bên thứ ba được cố định phiên bản tường minh trong `CMakeLists.txt` (không dùng nhánh động `main`/`master`/`HEAD`). Đối với thư viện mật mã, nhóm thống nhất sử dụng thuần **OpenSSL 3.x** hệ thống thay vì `libsodium` vì ba lý do: (1) AES-256-GCM của OpenSSL 3.x khả chuyển đa nền tảng (tự chọn tăng tốc AES-NI / ARMv8 hoặc phần mềm hằng thời gian, không phụ thuộc cứng AES-NI như `libsodium`); (2) đồng bộ trực tiếp với `jwt-cpp` và `cpp-httplib` bật TLS; và (3) hỗ trợ đầy đủ nhóm API bậc cao `EVP_*` kết hợp kiểm tra tĩnh Semgrep.

#### Bảng 1: Danh sách tên và phiên bản chính xác các công cụ, thư viện của hệ thống Crypto-Lab-02

| Nhóm | Công cụ / Thư viện | Phiên bản chính xác | Tích hợp & Vai trò chính |
| :--- | :--- | :--- | :--- |
| Ngôn ngữ & Compiler | C++17 / MinGW-w64 `g++` (Ubuntu CI: `g++`) | `g++ 15.1.0` (MSYS2 UCRT64); Ubuntu CI theo Actions log | Biên dịch toàn hệ thống với cờ bảo mật `-Wall -Wextra -Wformat=2 -Werror=format-security` |
| Build System | CMake | Yêu cầu ≥ 3.16 (kiểm chứng trên `3.29.2`) | Cấu hình đa nền tảng Windows/Linux/macOS và điều phối CTest |
| Mật mã học | OpenSSL (`Crypto`, `SSL`) | `3.5.1` hệ thống (CI: `libssl-dev` nhánh 3.x) | AES-256-GCM, X25519, HKDF-SHA256, `EVP_PBE_scrypt`, `EVP_Q_mac`, `RAND_bytes`, `OPENSSL_cleanse`, `CRYPTO_memcmp`, TLS |
| Cơ sở dữ liệu | SQLite3 | `3.50.3` hệ thống (CI: `libsqlite3-dev`) | Lưu trữ nhúng, Prepared Statements RAII, WAL, `secure_delete`, ràng buộc `CHECK` & `ON DELETE CASCADE` |
| HTTP / HTTPS | `yhirose/cpp-httplib` | `v0.69.0` (pin `GIT_TAG`, bật OpenSSL) | Máy chủ REST `crypto_app` và HTTP Client trong `ApiClient` (`FetchContent`) |
| JSON | `nlohmann/json` | `v3.12.0` (pin URL release) | Serialize/deserialize REST JSON và JSON traits cho `jwt-cpp` (`FetchContent`) |
| JWT | `Thalhammer/jwt-cpp` | `v0.7.2` (pin `GIT_TAG`, tắt picojson) | Tạo và xác thực JWT `HS256` theo RFC 7519 cùng OpenSSL 3.x (`FetchContent`) |
| Giao diện TUI | `ArthurSonzogni/FTXUI` | `v5.0.0` (pin `GIT_TAG`, `BUILD_TUI=ON`) | Giao diện terminal tương tác đa nền tảng `crypto_tui` (`FetchContent`) |
| Kiểm thử & CI bảo mật | CTest, ASan/LSan/UBSan, Cppcheck, Semgrep, Gitleaks, Trivy | `checkout@v7`, Gitleaks `v8.30.1`, Trivy `v0.36.0`, `semgrep/semgrep` | 3 tác vụ CI song song: Build+Sanitizers+Cppcheck, SAST 8 luật Lab 02, quét rò rỉ bí mật & CVE |

### 1.3. Thiết kế bốn trụ cột bảo mật của hệ thống

1. **Mã hóa phía Client (AES-256-GCM) và quản lý khóa cục bộ:** Mọi tệp ghi chú (hỗ trợ tệp văn bản và nhị phân như `.txt`, `.pdf`, `.docx`, tệp rỗng `0 byte`, giới hạn tệp gốc `MAX_NOTE_BYTES = 10 MiB = 10,485,760 bytes`) được mã hóa cục bộ bằng **AES-256-GCM** với khóa DEK 256-bit sinh riêng cho từng ghi chú, Nonce 96-bit sinh mới cho mỗi lần mã hóa từ `RAND_bytes` và Auth Tag 128-bit. Tệp `.enc` dùng định dạng nhị phân phẳng `[12B Nonce] || [N bytes Ciphertext] || [16B Auth Tag]` (tối thiểu `28 bytes`, tối đa `MAX_PAYLOAD_BYTES = 10,485,788 bytes`). Trên `crypto_client` và `crypto_tui`, DEK và khóa riêng X25519 chỉ lưu trong RAM qua `SessionManager` và tự xóa sạch khi đăng xuất/thoát; trên `crypto_cli` (POSIX tùy chọn), khóa được lưu bền vững trong tệp kho khóa cục bộ `vault.cpp` (giới hạn `1 MiB`) mã hóa AES-256-GCM kèm AAD gồm tiêu đề 8B và salt 16B. Khi chia sẻ bằng liên kết tạm thời, DEK được mã hóa Base64URL không đệm (43 ký tự) đặt trong URL fragment `#key=<base64url>` để Client tự xử lý cục bộ, không bao giờ gửi lên máy chủ.
2. **Xác thực người dùng và quản lý phiên (Server Auth):** Mật khẩu người dùng (yêu cầu độ dài 12–1024 ký tự; tên đăng nhập 3–64 ký tự thuộc tập `[a-zA-Z0-9_-]`) được bảo vệ hai lớp trong `auth_service.cpp`: trước tiên trộn khóa bí mật môi trường `APP_PASSWORD_PEPPER` (≥ 32 bytes, độc lập với `APP_JWT_SECRET`) bằng **HMAC-SHA256** (`EVP_Q_mac`), sau đó băm chậm kết quả 32 bytes đó bằng **EVP_PBE_scrypt** ($N = 2^{17}$, $r = 8$, $p = 1$, giới hạn 192 MiB) với salt ngẫu nhiên 16 bytes riêng từng tài khoản và đối chiếu hằng thời gian bằng `CRYPTO_memcmp`. Khi đăng nhập tài khoản không tồn tại, máy chủ vẫn chạy `scrypt` với `dummy_salt` 16 bytes để chống dò tài khoản theo thời gian; đồng thời dùng `kdf_mutex` giới hạn số phép `scrypt` đồng thời nhằm tránh cạn kiệt RAM. Phiên đăng nhập dùng JWT ký `HS256` (danh sách trắng thuật toán, từ chối `alg: none`) chứa đủ các trường `iss` (`crypto-lab-02`), `sub` (`user_id`), `iat`, `exp` và `jti` ngẫu nhiên 256-bit; máy chủ chỉ lưu `jti_hash = SHA-256(jti)` trong bảng `user_sessions` để thu hồi ngay lập tức khi đăng xuất.
3. **Mã hóa đầu-cuối E2EE (ECDH X25519 + HKDF-SHA256):** Thay thế DH cổ điển bằng đường cong elliptic **X25519** (RFC 7748, khóa 32B, độ an toàn ≈ 128-bit) kết hợp **HKDF-SHA256** (RFC 5869, salt 32B, ngữ cảnh `crypto-lab-02-e2ee`, khóa phiên 32B). Hệ thống phân tách rõ hai nhánh:
   - *Nhánh A (Triển khai Live — Envelope Encryption Ephemeral–Static qua `share_links`):* Alice tải khóa công khai X25519 dài hạn của Bob (API yêu cầu `Bearer JWT`), sinh mới cặp khóa tạm `(eph_sk_A, eph_pk_A)` và salt 32B, dẫn xuất khóa phiên bọc DEK bằng AES-256-GCM rồi hủy sạch mọi khóa trung gian bằng `OPENSSL_cleanse`, đạt Forward Secrecy phía người gửi mà không nhân bản tệp `.enc`.
   - *Nhánh B (Tầng thư viện `CryptoCore` & lược đồ dự phòng `dh_sessions`):* Hỗ trợ đầy đủ trao đổi khóa tạm hai chiều Ephemeral–Ephemeral X25519 mã hóa trực tiếp tệp nhị phân, đã kiểm chứng bằng Unit Test trong `test_crypto_core.cpp`; bảng `dh_sessions` đã sẵn sàng trong `schema.sql` nhưng chưa mở HTTP route trên máy chủ.
4. **Kiểm soát truy cập theo thời gian (Access Control & Sharing):** Liên kết chia sẻ dùng `raw_token` 256-bit sinh từ `RAND_bytes`, máy chủ chỉ lưu `token_hash = SHA-256(raw_token)` (64 ký tự hex) để lộ DB cũng không khôi phục được URL đang hoạt động. Phân quyền RBAC/Ownership chỉ cho phép chủ sở hữu xem/tải/xóa/chia sẻ/thu hồi ghi chú của mình (chống IDOR). Mọi yêu cầu `GET /api/v1/shares/{token}` đều đi qua đúng thứ tự 5 bước bắt buộc: (1) tồn tại `token_hash` (`404`) → (2) chưa bị thu hồi `revoked_at` (`410`) → (3) chưa quá hạn UTC `expires_at` (`410`) → (4) kiểm tra JWT & đúng người nhận nếu `require_auth = 1` (`401`/`403`) → (5) tiêu thụ nguyên tử `access_count` (`410` nếu vượt `max_access_count`). Hệ thống hỗ trợ 3 chế độ (`url_public`, `url_auth`, `e2ee_direct`) cùng `ShareCleanupScheduler` định kỳ dọn bản ghi hết hạn/hết lượt/bị thu hồi và các phiên JWT hết hạn.

#### Bảng 2: Tổng hợp thông số mật mã và bảo mật của toàn hệ thống

| Thành phần | Thuật toán / Cơ chế | Kích thước / Tham số | Vai trò trong mã nguồn |
| :--- | :--- | :--- | :--- |
| Mã hóa tệp ghi chú | AES-256-GCM (AEAD) | DEK 32B, Nonce 12B, Tag 16B | Mã hóa luồng 64 KiB tệp gốc tới 10 MiB, xác thực toàn vẹn trước khi ghi đĩa |
| Xác thực mật khẩu (Server Auth) | HMAC-SHA256 (`EVP_Q_mac`) + `EVP_PBE_scrypt` | Pepper ≥ 32B (env), salt 16B, $N=2^{17}, r=8, p=1$ | Trộn pepper trước khi băm chậm (`auth_service.cpp`), dùng `dummy_salt` & `kdf_mutex` |
| Kho khóa cục bộ (POSIX Vault) | `EVP_PBE_scrypt` trực tiếp + AES-256-GCM | Salt 16B, $N=2^{17}, r=8, p=1$, AAD 24B | Dẫn xuất khóa chủ bảo vệ khóa X25519 và DEK trong `vault.cpp` (tối đa 1 MiB) |
| Phiên đăng nhập | JWT `HS256` + `jti_hash` | Secret ≥ 32B, `jti` 256-bit, SHA-256 64 hex | Chống `alg: none`, kiểm tra `iss`/`sub`/`iat`/`exp`/`jti`, thu hồi tức thì qua `user_sessions` |
| Trao đổi khóa E2EE | ECDH X25519 + HKDF-SHA256 | Khóa 32B, salt 32B, khóa phiên 32B | Kiểm tra chống điểm bậc thấp RFC 7748 cả hai đầu; bọc DEK 124B (172B Base64) |
| Mã chia sẻ & Băm | `RAND_bytes` + SHA-256 | Token 32B, `token_hash` 64 hex | Không lưu token gốc trong DB; băm toàn vẹn `.enc` và kiểm tra đối chiếu trên Server |
| An toàn bộ nhớ | `OPENSSL_cleanse`, `CRYPTO_memcmp` | Tùy bộ đệm (`SecureBytes`) | Hủy khóa chống Dead-Store Elimination và so sánh hằng thời gian |

---

## 2. Chi tiết cài đặt và tối ưu hóa (Toàn hệ thống)

### 2.1. Tối ưu mật mã luồng và lưu trữ (Crypto Core)

**1. Mã hóa tệp một lượt kết hợp băm SHA-256 (Single-Pass Streaming 64 KiB):**  
Hàm `encrypt_file` trong `CryptoCore.cpp` khởi tạo đồng thời `EVP_CIPHER_CTX` (AES-256-GCM) và `EVP_MD_CTX` (SHA-256) theo kích thước khối cố định 64 KiB (`FILE_STREAM_CHUNK_SIZE`). Thứ tự xử lý tách rạch ròi ba pha (Hình 1): trước vòng lặp ghi và băm 12B Nonce; trong vòng lặp 64 KiB đọc từng khối bản rõ vào `SecureBytes`, mã hóa `EVP_EncryptUpdate`, ghi bản mã và cập nhật SHA-256 song song; sau vòng lặp trích và ghi 16B Auth Tag, cập nhật SHA-256, đóng tệp nguồn trước khi đổi tên nguyên tử sang `.enc` rồi mới xuất `FileEncryptionMetadata`. Cơ chế này cắt giảm **50%** số lượt đọc tệp `.enc` từ đĩa so với phương pháp mã hóa xong mới mở lại để tính SHA-256.

Để kiểm chứng hiệu quả thực tế, nhóm chạy đo thực nghiệm độc lập (trung bình 5 lượt, biên dịch `g++ 15.1.0 -O2`, OpenSSL `3.5.1`, CPU `AMD Ryzen 7 5700U`, Windows 11) trên các tệp nhị phân 1 MiB, 5 MiB và 10 MiB (ngưỡng `MAX_NOTE_BYTES`). Kết quả tại Bảng 3 cho thấy mã hóa một lượt giảm thời gian xử lý từ **23,1% đến 44,5%** so với cách tách hai lượt, đạt thông lượng trên 330 MiB/s ở kích thước 5–10 MiB; còn giải mã hai lượt Verify-Before-Write chỉ tốn 29,58 ms cho tệp 10 MiB nhờ bộ đệm trang hệ điều hành phục vụ Lượt 2.

#### Bảng 3: Kết quả đo thực nghiệm thời gian và thông lượng mã hóa/giải mã tệp (trung bình 5 lượt, `-O2`)

| Kích thước | Mã hóa 1 lượt Single-Pass | Mã hóa + SHA-256 2 lượt | Giải mã 2 lượt Verify-Before-Write | Giảm thời gian (1 lượt vs 2 lượt) |
| :--- | :--- | :--- | :--- | :---: |
| 1 MiB | 7,34 ms (136,26 MiB/s) | 13,22 ms (75,66 MiB/s) | 11,30 ms (88,47 MiB/s) | **-44,5%** |
| 5 MiB | 14,52 ms (344,29 MiB/s) | 21,58 ms (231,66 MiB/s) | 22,87 ms (218,64 MiB/s) | **-32,7%** |
| 10 MiB | 30,16 ms (331,61 MiB/s) | 39,23 ms (254,94 MiB/s) | 29,58 ms (338,05 MiB/s) | **-23,1%** |

#### Hình 1: Luồng 1 — Mã hóa tệp AES-256-GCM một lượt (Single-Pass Streaming 64 KiB) và tải lên máy chủ Zero-Knowledge

```mermaid
sequenceDiagram
    autonumber
    actor Client as Ứng dụng Client<br/>(CLI / TUI)
    participant Core as CryptoCore<br/>(OpenSSL 3.x)
    participant Disk as Hệ thống tệp<br/>cục bộ
    participant Srv as Máy chủ<br/>Zero-Knowledge

    Note over Client,Srv: Luồng 1 — Mã hóa tệp AES-256-GCM một lượt (Single-Pass 64 KiB) và Tải lên
    Client->>Core: Chọn tệp gốc<br/>(.txt, .pdf, .docx, 0B – 10 MiB)
    Core->>Core: Sinh DEK 256-bit (SecureBytes)<br/>và Nonce 96-bit bằng RAND_bytes()
    Core->>Disk: Mở tệp nguồn (binary)<br/>và tệp tạm .tmp.{16-hex}
    Core->>Core: Khởi tạo EVP_CIPHER_CTX (AES-256-GCM)<br/>và EVP_MD_CTX (SHA-256)
    Core->>Disk: Ghi 12B Nonce vào đầu tệp tạm<br/>và cập nhật SHA-256
    loop Đọc từng khối 64 KiB (FILE_STREAM_CHUNK_SIZE)
        Disk-->>Core: Đọc khối plaintext vào SecureBytes
        Core->>Core: EVP_EncryptUpdate tạo ciphertext
        Core->>Disk: Ghi ciphertext vào .tmp<br/>và cập nhật SHA-256 song song
        Core->>Core: Hủy đệm plaintext (OPENSSL_cleanse)
    end
    Core->>Core: EVP_EncryptFinal_ex và<br/>EVP_CTRL_GCM_GET_TAG trích 16B Tag
    Core->>Disk: Ghi 16B Auth Tag vào cuối .tmp<br/>và cập nhật SHA-256
    Core->>Disk: Flush .tmp, đóng tệp nguồn,<br/>đổi tên nguyên tử .tmp sang .enc
    Core-->>Client: Trả FileEncryptionMetadata<br/>(iv_b64, auth_tag_b64, sha256, size)
    Client->>Client: Mã hóa Base64 tệp .enc<br/>(giữ DEK tại SessionManager / Vault)
    Client->>Srv: POST /api/v1/notes (Bearer JWT)<br/>JSON encrypted_payload_b64 và metadata
    Srv->>Srv: Giải mã Base64, unpack Nonce/Tag,<br/>tính lại SHA-256, ghi nguyên tử<br/>{data_dir}/notes/{note_id}.enc
    Srv-->>Client: 201 Created (note_id UUIDv4)
```

**2. Giải mã hai lượt Verify-Before-Write và chống TOCTOU:**  
Hàm `decrypt_file` (Hình 2) bảo đảm tuyệt đối không một byte bản rõ chưa xác thực nào được ghi xuống đĩa: Lượt 1 kiểm tra kích thước ≥ 28B, đọc 12B Nonce đầu và 16B Tag cuối, giải mã luồng từng khối 64 KiB vào `SecureBytes` trong RAM (không tạo tệp tạm), nạp Tag qua `EVP_CTRL_GCM_SET_TAG` và gọi `EVP_DecryptFinal_ex`. Nếu thất bại, RAM bị xóa sạch bằng `OPENSSL_cleanse` và đĩa giữ sạch 100%. Khi Lượt 1 hợp lệ, Lượt 2 tua lại offset 12, stream bản rõ ra `.tmp.<16-hex>` và xác thực lại Tag lần thứ hai để chặn TOCTOU (nếu Lượt 2 thất bại thì đóng và xóa ngay tệp tạm). Cuối cùng đóng luồng đọc đầu vào trước bước đổi tên nguyên tử, hỗ trợ an toàn ghi đè tại chỗ (`input_path == output_path`) trên cả Windows và Linux.

#### Hình 2: Luồng 2 — Tải xuống và giải mã hai lượt Verify-Before-Write kết hợp xác thực lại Tag chống TOCTOU

```mermaid
sequenceDiagram
    autonumber
    actor Client as Ứng dụng Client<br/>(CLI / TUI)
    participant Core as CryptoCore<br/>(OpenSSL 3.x)
    participant Disk as Hệ thống tệp<br/>cục bộ
    participant Srv as Máy chủ<br/>Zero-Knowledge

    Note over Client,Srv: Luồng 2 — Tải xuống và Giải mã 2 lượt Verify-Before-Write (chống TOCTOU)
    Client->>Srv: GET /api/v1/notes/{id} (Bearer JWT) hoặc /api/v1/shares/{token}
    Srv-->>Client: 200 OK (filename, encrypted_payload_b64, gói E2EE nếu có)
    Client->>Disk: Giải mã Base64 lưu ra tệp .enc tạm (binary)
    Client->>Core: Gọi decrypt_file(enc_path, out_path, DEK, aad)
    Core->>Disk: Kiểm tra kích thước ≥ 28B, đọc 12B Nonce đầu và 16B Tag cuối
    Note over Core,Disk: Lượt 1 — Xác thực thuần trong RAM (KHÔNG tạo tệp tạm trên đĩa)
    loop Tua offset 12, đọc từng khối 64 KiB ciphertext
        Disk-->>Core: Khối ciphertext (64 KiB)
        Core->>Core: EVP_DecryptUpdate vào SecureBytes
    end
    Core->>Core: Nạp 16B Tag (EVP_CTRL_GCM_SET_TAG) và EVP_DecryptFinal_ex == 1?
    alt Lượt 1 thất bại (sai khóa, sửa 1 bit hoặc sai AAD)
        Core-->>Client: OPENSSL_cleanse() RAM và trả false (đĩa sạch, 0 byte rác)
    else Lượt 1 hợp lệ
        Note over Core,Disk: Lượt 2 — Stream ra .tmp.{16-hex} và xác thực lại Tag chống TOCTOU
        Core->>Disk: Tạo tệp tạm .tmp.{16-hex} (binary) và tua lại offset 12
        loop Stream từng khối 64 KiB ciphertext
            Disk-->>Core: Khối ciphertext (64 KiB)
            Core->>Disk: EVP_DecryptUpdate và ghi plaintext vào .tmp
        end
        Core->>Core: Nạp lại 16B Tag và kiểm tra lại EVP_DecryptFinal_ex == 1?
        alt Lượt 2 thất bại (phát hiện TOCTOU)
            Core->>Disk: Đóng và xóa ngay .tmp.{16-hex}
            Core-->>Client: OPENSSL_cleanse() RAM và trả false (không ghi đè đích)
        else Lượt 2 hợp lệ
            Core->>Disk: Flush .tmp, đóng tệp nguồn (input == output), đổi tên sang out_path
            Core-->>Client: OPENSSL_cleanse() mọi đệm tạm và trả true (nguyên vẹn 100%)
        end
    end
```

**3. Tối ưu dung lượng nhờ Envelope Encryption và giải mã khóa trực tiếp vào `SecureBytes`:**  
Thay vì mã hóa lại toàn bộ tệp cho từng người nhận, kiến trúc E2EE (Hình 3, Hình 4 và Hình 5) chỉ giữ một tệp `.enc` duy nhất và bọc khóa DEK riêng theo từng liên kết:

- Với tệp gốc đạt ngưỡng tối đa `MAX_NOTE_BYTES = 10 MiB = 10,485,760 bytes`, tệp `.enc` lưu trên đĩa có kích thước đúng `10,485,788 bytes`.
- Mỗi gói `WrappedDekPackage` gồm 32B khóa công khai tạm, 32B HKDF salt, 12B IV, 32B bản mã DEK và 16B Auth Tag — đúng **124 bytes nhị phân**, tương đương **172 bytes chuỗi Base64** (ASCII) khi lưu trải trên 5 cột `TEXT` của bảng `share_links` (`44 + 44 + 16 + 44 + 24`).
- Khi chia sẻ tệp 10 MiB cho $N = 10$ người nhận: sao chép/mã hóa lại toàn tệp tốn $10 \times 10{,}485{,}788 = 104{,}857{,}880\text{ bytes}$ ($\approx 100\text{ MiB}$), trong khi Envelope Encryption chỉ tốn $10{,}485{,}788 + 10 \times 172 = 10{,}487{,}508\text{ bytes}$ ($\approx 10{,}00\text{ MiB}$), **tiết kiệm 90,00% dung lượng lưu trữ** (tổng quát tiến tới $\frac{N - 1}{N}$).
- Khi giải mã khóa DEK từ `#key=<base64url>` hoặc chuỗi Base64, cặp hàm `base64url_decode_secure` và `base64_decode_secure` tính chính xác chiều dài đầu ra để cấp phát một lần duy nhất trực tiếp vào `SecureBytes` (không qua `std::vector` thường trên heap) và xóa sạch ngay bằng `OPENSSL_cleanse` nếu chuỗi sai định dạng.

#### Hình 3: Nhánh A (Triển khai Live) — Trao đổi khóa E2EE Ephemeral–Static X25519 + HKDF-SHA256 bọc DEK qua bảng `share_links`

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Người gửi<br/>(Alice)
    participant Srv as Máy chủ Zero-Knowledge<br/>(SQLite: users, share_links)
    actor Bob as Người nhận<br/>(Bob)

    Note over Alice,Bob: Nhánh A (Triển khai Live) — Envelope Encryption Ephemeral-Static X25519 qua share_links
    Alice->>Srv: GET /api/v1/users/bob/public-key (Bearer JWT của Alice)
    Srv-->>Alice: 200 OK (username, public_key — pk_Bob 32B Base64)
    Alice->>Alice: Sinh (eph_sk_A, eph_pk_A) và salt 32B bằng RAND_bytes()
    Alice->>Alice: shared_secret = X25519(eph_sk_A, pk_Bob) [≠ 0 RFC 7748]<br/>rồi gọi OPENSSL_cleanse(eph_sk_A)
    Alice->>Alice: session_key = HKDF-SHA256(shared_secret, salt, "crypto-lab-02-e2ee")<br/>rồi gọi OPENSSL_cleanse(shared_secret)
    Alice->>Alice: wrapped_dek = AES-256-GCM(DEK, session_key, nonce 12B)<br/>rồi gọi OPENSSL_cleanse(session_key)
    Alice->>Srv: POST /api/v1/notes/{id}/share (Bearer JWT, recipient=bob, 5 cột E2EE)
    Srv->>Srv: Lưu token_hash = SHA-256(raw_token),<br/>share_type='e2ee_direct', require_auth=1
    Srv-->>Alice: 201 Created (share_id, share_token, share_url, expires_at)
    Alice-->>Bob: Gửi share_url (KHÔNG chứa DEK hay khóa phiên)
    Bob->>Srv: GET /api/v1/shares/{raw_token} (Bearer JWT của Bob — Eve bị chặn 403)
    Srv-->>Bob: 200 OK (filename, encrypted_payload_b64, eph_pk_A, salt, wrapped_key iv/ct/tag)
    Bob->>Bob: shared_secret = X25519(sk_Bob, eph_pk_A) [≠ 0 RFC 7748]<br/>session_key = HKDF-SHA256(...) rồi OPENSSL_cleanse(shared_secret)
    Bob->>Bob: DEK = AES-256-GCM-Decrypt(wrapped_dek, session_key) → SecureBytes<br/>rồi gọi OPENSSL_cleanse(session_key)
    Bob->>Bob: Giải mã tệp .enc bằng DEK (Verify-Before-Write)<br/>rồi gọi OPENSSL_cleanse(DEK)
```

#### Hình 4: Nhánh B (Tầng thư viện `CryptoCore` & lược đồ dự phòng `dh_sessions`) — Trao đổi khóa hai chiều Ephemeral–Ephemeral X25519 đã kiểm chứng ở Unit Test

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Bên khởi tạo (Alice)
    actor Bob as Bên phản hồi (Bob)

    Note over Alice,Bob: Nhánh B (Tầng CryptoCore & lược đồ dự phòng dh_sessions — chưa mở HTTP route, đã test Unit Test)
    Alice->>Alice: Sinh (eph_sk_A, eph_pk_A) và salt 32B (RAND_bytes)
    Bob->>Bob: Sinh cặp khóa tạm (eph_sk_B, eph_pk_B) (EVP_PKEY_X25519)
    Alice-->>Bob: Trao đổi eph_pk_A và salt (cột initiator_pub_b64 trong dh_sessions)
    Bob-->>Alice: Trao đổi khóa công khai tạm eph_pk_B (cột responder_pub_b64)
    Alice->>Alice: shared_secret = X25519(eph_sk_A, eph_pk_B) [≠ 0 RFC 7748]<br/>→ session_key = HKDF-SHA256(..., "crypto-lab-02-e2ee")
    Bob->>Bob: shared_secret = X25519(eph_sk_B, eph_pk_A) [≠ 0 RFC 7748]<br/>→ session_key = HKDF-SHA256(..., "crypto-lab-02-e2ee")
    Alice->>Alice: Mã hóa trực tiếp tệp nhị phân bằng session_key (encrypt_file 64 KiB)
    Alice-->>Bob: Chuyển tệp .enc đã mã hóa trực tiếp bằng session_key
    Bob->>Bob: Giải mã trực tiếp tệp bằng session_key (decrypt_file Verify-Before-Write)
    Alice->>Alice: OPENSSL_cleanse(eph_sk_A, shared_secret, session_key)
    Bob->>Bob: OPENSSL_cleanse(eph_sk_B, shared_secret, session_key)
```

#### Hình 5: Kiến trúc gói dữ liệu `.enc`, luồng truyền Base64 qua HTTP tới kho lưu trữ UUID và SQLite, cùng ranh giới Zero-Knowledge truyền ngoài băng của `#key=<base64url>`

```mermaid
flowchart LR
    subgraph ClientA["1. Vùng tin cậy Client A (Người gửi)"]
        Plain["Tệp gốc (.txt, .pdf, .docx)<br/>Tối đa 10 MiB (MAX_NOTE_BYTES)"]
        DEK["DEK 32B (SecureBytes)<br/>Giữ tại SessionManager / Vault"]
        Enc["AES-256-GCM + SHA-256<br/>Single-Pass 64 KiB"]
        EncFmt["Tệp .enc phẳng (≥ 28B):<br/>[12B Nonce] || [Ciphertext] || [16B Tag]<br/>Đóng gói JSON: encrypted_payload_b64"]
        Meta["FileEncryptionMetadata:<br/>iv_b64, auth_tag_b64,<br/>ciphertext_sha256, size"]
        Wrap["WrappedDekPackage (124B / 172B b64):<br/>eph_pub_A, kdf_salt,<br/>wrapped_dek (iv / ct / tag)"]
        ShareLink["Liên kết chia sẻ tạm:<br/>/api/v1/shares/{raw_token}<br/>#key=base64url(DEK)"]

        Plain --> Enc
        DEK --> Enc
        Enc --> EncFmt
        Enc --> Meta
        DEK --> Wrap
        DEK --> ShareLink
    end

    subgraph ServerSide["2. Máy chủ Zero-Knowledge (C++17 + SQLite3)"]
        ApiDecode["note_routes & note_store:<br/>Giải mã Base64, unpack Nonce/Tag,<br/>tự tính lại SHA-256"]
        DiskEnc["Lưu trữ đĩa nhị phân thuần:<br/>{data_dir}/notes/{note_id}.enc<br/>(UUIDv4 chống Path Traversal)"]
        NotesTbl["Bảng notes (schema.sql):<br/>id, owner_id, original_filename (1..255),<br/>storage_path, file_size_bytes (≥ 0),<br/>ciphertext_sha256 (64 hex), iv_b64 (≥ 16),<br/>auth_tag_b64 (≥ 16), AES-256-GCM"]
        ShareTbl["Bảng share_links (schema.sql):<br/>token_hash (64 hex SHA-256),<br/>share_type (url_public / url_auth / e2ee_direct),<br/>require_auth, recipient_user_id, expires_at,<br/>access_count ≤ max_access_count, revoked_at,<br/>5 cột E2EE (dh_* và wrapped_key_*)"]

        ApiDecode --> DiskEnc
        ApiDecode --> NotesTbl
    end

    subgraph ClientB["3. Vùng tin cậy Client B (Người nhận)"]
        UrlParse["Tách URL cục bộ:<br/>Chỉ gửi {raw_token} lên Server,<br/>giữ #key= tại Client"]
        SecDek["Khôi phục DEK vào SecureBytes:<br/>base64url_decode_secure(#key=)<br/>hoặc unwrap_dek_e2ee()"]
        Dec["decrypt_file (2 lượt VBW):<br/>Khôi phục tệp gốc 100%<br/>và gọi OPENSSL_cleanse()"]

        UrlParse --> SecDek
        SecDek --> Dec
    end

    EncFmt -->|"POST /api/v1/notes<br/>(Bearer JWT, Base64 JSON)"| ApiDecode
    Meta -.->|"Đối chiếu metadata<br/>và CHECK DB"| NotesTbl
    Wrap -->|"POST /api/v1/notes/{id}/share<br/>(e2ee_direct)"| ShareTbl
    ShareLink -.->|"Truyền ngoài băng (Out-of-Band)<br/>KHÔNG gửi #key= lên Server"| UrlParse
    UrlParse -->|"GET /api/v1/shares/{raw_token}"| ShareTbl
    DiskEnc -->|"200 OK (encrypted_payload_b64<br/>+ gói E2EE nếu có)"| Dec
```

### 2.2. Tối ưu đồng thời, toàn vẹn dữ liệu và chống tấn công phía Server & Access Control

- **Chống Race Condition TOCTOU bằng cập nhật nguyên tử SQL:** Trong `SqliteShareStore`, thao tác tiêu thụ lượt xem thực hiện trọn vẹn trong giao dịch `BEGIN IMMEDIATE` với duy nhất một câu `UPDATE share_links` tăng `access_count` kèm điều kiện `revoked_at IS NULL`, `expires_at > now` và `access_count < max_access_count`, chỉ trả bản mã khi `sqlite3_changes() == 1` kết hợp ràng buộc `CHECK (access_count <= max_access_count)`. Vì bước kiểm tra xác thực (`401`/`403`) chạy trước bước tiêu thụ, các yêu cầu trái phép không bao giờ làm hao hụt `access_count` của người nhận hợp lệ.
- **Tối ưu SQLite đa luồng và an toàn xóa:** Mọi kết nối SQLite bật đủ 5 PRAGMA bắt buộc (`foreign_keys = ON`, `journal_mode = WAL`, `synchronous = NORMAL`, `busy_timeout = 5000`, `secure_delete = ON`) và dùng 100% Prepared Statements (`sqlite3_prepare_v2` + `sqlite3_bind_*`) bọc RAII chống SQL Injection. Tiến trình nền `ShareCleanupScheduler` sử dụng `std::condition_variable` giúp dừng ngay lập tức khi tắt máy chủ mà không cần chờ hết chu kỳ 60 giây.
- **Phòng thủ tầng ứng dụng và lưu trữ nguyên tử:** `AuthService` dùng `dummy_salt` chống dò tài khoản và `kdf_mutex` chống DoS bộ nhớ `scrypt`. `NoteStore` luôn đặt tên tệp bản mã theo UUIDv4 do máy chủ sinh (`{data_dir}/notes/{note_id}.enc`, không bao giờ ghép `original_filename`), ghi qua giai đoạn tạm `.part` / `.deleting` kèm cơ chế phục hồi `recover_files()` khi khởi động lại, và tự tính lại `ciphertext_sha256` trước khi trả dữ liệu. Máy chủ dùng `LocalFileLock` (`open` với `O_CLOEXEC | O_NOFOLLOW` quyền `0600` + `flock` trên POSIX; `CreateFileW` + `LockFileEx` trên Windows) để chống hai tiến trình cùng mở một thư mục dữ liệu, đồng thời kiểm tra nghiêm ngặt header `Host` cục bộ và từ chối header `Origin` chống DNS rebinding/CSRF.

### 2.3. Tối ưu bảo mật phía Client App (CLI / TUI)

- **Cách ly tuyệt đối `#key=<base64url>`:** Bộ phân tích URL cục bộ (`CliApp::parse_share_url`) tách riêng `raw_token` gửi lên API và giữ phần `#key=` hoàn toàn ở bộ nhớ Client, sau đó giải mã thẳng vào `SecureBytes` bằng `base64url_decode_secure`.
- **Sao chép và lưu tạm URL chia sẻ an toàn trong TUI (`TuiApp.cpp`):** Chức năng sao chép nhanh qua OSC 52 mã hóa Base64 toàn bộ chuỗi URL trước khi xuất (chặn terminal escape injection, không gọi `system`/`popen`) và xóa sạch bộ đệm Base64 ngay bằng `OPENSSL_cleanse`. Chức năng lưu tệp tạm tạo tên tệp ngẫu nhiên 128-bit từ `CryptoCore::random_bytes(16)`; trên POSIX mở tệp nguyên tử bằng `open` với cờ `O_WRONLY | O_CREAT | O_EXCL` và quyền `0600` (loại bỏ cửa sổ TOCTOU quyền tệp và chống theo liên kết tượng trưng), xử lý đủ ghi từng phần/`EINTR` và đóng tay cầm tệp ở mọi nhánh; trên Windows ghi vào thư mục `%TEMP%` riêng người dùng. Tệp tạm được tự động ghi đè toàn bộ bằng byte `0x00` rồi xóa khỏi đĩa trước mỗi lần lưu tiếp theo cũng như khi người dùng bấm *Clear*, *Logout*, *Quit* hoặc khi hủy đối tượng `TuiApp`.

---

## 3. Thách thức và Giải pháp (Toàn nhóm)

Trong suốt quá trình thiết kế, cài đặt và hợp nhất bốn phân hệ, nhóm đã đối mặt và giải quyết triệt để bốn nhóm thách thức kỹ thuật thực tế:

1. **Mảng Mật mã và An toàn bộ nhớ:**
   - *Dead-Store Elimination với `memset` & rò rỉ tay cầm OpenSSL C-API:* Giải quyết bằng lớp RAII `SecureBytes` cấm sao chép luôn gọi `OPENSSL_cleanse` và bọc toàn bộ 6 loại tay cầm OpenSSL (`EVP_CIPHER_CTX`, `EVP_PKEY`, `EVP_PKEY_CTX`, `EVP_KDF`, `EVP_KDF_CTX`, `EVP_MD_CTX`) bằng `std::unique_ptr` gắn bộ hủy tùy chỉnh.
   - *Tấn công kênh kề thời gian, điểm bậc thấp X25519 (RFC 7748) và Base64 Malleability:* Chuẩn hóa so sánh qua `CRYPTO_memcmp`, kiểm tra từ chối bí mật chung toàn byte 0 ở cả Alice, Bob và bước đăng ký trên máy chủ, đồng thời cài bộ giải mã Base64/Base64URL chặt chuẩn RFC 4648 (yêu cầu bit đệm dư bằng 0).
   - *TOCTOU khi giải mã, khóa tay cầm tệp trên Windows và đánh đổi AAD:* Giải quyết bằng giải mã hai lượt Verify-Before-Write kiểm tra lại Tag ở Lượt 2, đóng luồng đọc trước đổi tên nguyên tử để hỗ trợ ghi đè tại chỗ; đồng bộ định dạng `.enc` phẳng với các cột tách rời của `schema.sql` bằng cơ chế máy chủ tự giải mã Base64 và tính lại SHA-256. Do `note_id` dạng UUIDv4 do máy chủ sinh *sau* khi nhận bản mã để chống IDOR/Path Traversal, luồng tải tệp ghi chú dùng AAD rỗng, còn giao diện `CryptoCore` hỗ trợ AAD tùy chọn và đã áp dụng trực tiếp cho kho khóa `vault.cpp`.
2. **Mảng Access Control và Tranh chấp đồng thời (Concurrency):**  
   Khi nhiều yêu cầu gửi đồng thời vào lượt xem cuối cùng của liên kết có giới hạn `max_access_count`, kiểu đọc-rồi-ghi thông thường sẽ gây vượt hạn mức. Nhóm giải quyết bằng cập nhật nguyên tử một câu `UPDATE` trong giao dịch `BEGIN IMMEDIATE` kết hợp ràng buộc `CHECK` ở SQLite, được kiểm chứng chịu tải đồng thời 16 luồng trong `test_access_control.cpp` và 2 luồng HTTP trong `test_server_api.cpp`.
3. **Mảng Build và Tương thích đa nền tảng (Windows / Linux CI / macOS):**  
   Khi hợp nhất các nhánh, cấu hình ép cứng CMake 4.5.1, biên dịch OpenSSL 4.1.1 từ mã nguồn bằng `make`/`Configure` cùng các lệnh gọi hệ thống chỉ có trên POSIX (`umask`, `flock`, `termios`) làm gãy biên dịch trên Windows MinGW và chậm CI. Nhóm đã kiểm toán toàn bộ API OpenSSL (xác nhận 100% tương thích OpenSSL 3.x), chuẩn hóa `CMakeLists.txt` về `CMake >= 3.16` với OpenSSL/SQLite3 hệ thống, giữ pin chặt các thư viện `FetchContent`, bọc `crypto_cli` trong `if(NOT WIN32)`, và bổ sung nhánh `#if defined(_WIN32)` dùng Win32 `LockFileEx` cho `LocalFileLock`.
4. **Mảng Tích hợp Client–Server và Bảo mật UX TUI:**  
   Phát hiện và đồng bộ hóa toàn bộ khác biệt hợp đồng giữa Client và Server khi chạy thực tế: hỗ trợ hai chiều bộ trường E2EE (`dh_kdf_salt_b64` / `e2ee_kdf_salt_b64` và 5 cột rời / `wrapped_dek_b64`), hiển thị `created_at` kiểu số nguyên Unix lẫn chuỗi UTC, tự ghép địa chỉ gốc cho `share_url` tương đối trước khi nối `#key=`, thống nhất chính sách mật khẩu 12–1024 ký tự, và khắc phục lỗ hổng TOCTOU/sót tệp tạm chứa `#key=` trong TUI bằng tên tệp ngẫu nhiên 128-bit, quyền `0600` + `O_EXCL` cùng cơ chế tự ghi đè `0x00` và xóa sạch.

---

## 4. Kiểm thử toàn hệ thống (4 trụ cột & 6/6 bộ CTest)

Hệ thống áp dụng chiến lược kiểm thử đa tầng gồm **Unit Test**, **Negative Test**, **Known Answer Tests** theo chuẩn quốc tế **RFC 7748** (X25519) và **RFC 5869** (HKDF-SHA256), **Concurrency Stress Test** (16 luồng đồng thời) và **Live End-to-End Integration Test** chạy máy chủ thật trên `127.0.0.1`. Quy trình kiểm chứng được tự động hóa bằng **CTest** cùng 3 tác vụ CI bảo mật trên GitHub Actions: (1) biên dịch kèm **ASan/LSan/UBSan**, chạy toàn bộ CTest và phân tích tĩnh **Cppcheck**; (2) quét SAST mật mã **Semgrep** (`p/c` và 8 quy tắc Lab 02); (3) quét rò rỉ bí mật **Gitleaks OSS**, quét lỗ hổng **Trivy** và kiểm tra pin phiên bản `FetchContent`.

Kết quả kiểm chứng Clean-Room Build trên nhánh `main` với cờ cảnh báo bảo mật CI đạt **0 lỗi, 0 cảnh báo biên dịch**, **0/8 vi phạm Semgrep**, **0 cảnh báo Gitleaks** và **6/6 bộ CTest PASS (100%, tổng thời gian 17,80 giây)**, bao phủ trọn vẹn bốn trụ cột đề bài yêu cầu.

#### Bảng 4: Tổng hợp kết quả kiểm thử tự động toàn hệ thống (6/6 bộ CTest trên nhánh `main`)

| Bộ CTest (File) | Trụ cột đề bài | Phạm vi kịch bản Positive, Negative & Chuẩn đối chiếu | Kết quả |
| :--- | :--- | :--- | :---: |
| `db_schema_and_server_stack` (`test_db_schema.cpp`, 2 nhóm) | DB, Auth & Access Control | Kiểm tra đủ 5 PRAGMA SQLite, ràng buộc `CHECK` (chặn thuật toán không hợp lệ, chặn vượt lượt xem), cập nhật nguyên tử lượt truy cập, `ON DELETE CASCADE`, tích hợp `nlohmann/json` và `jwt-cpp`. | **PASS** (0,12s) |
| `crypto_core_tests` (`test_crypto_core.cpp`, 10 nhóm) | Mã hóa/Giải mã & E2EE | AES-256-GCM (thường, 0B, AAD, khác Nonce; sửa 1B CT/Tag/Nonce, sai key/AAD); đóng gói ≥ 28B; tệp nhị phân có `0x00` (Single-Pass, ghi đè tại chỗ, Verify-Before-Write không sinh `.tmp.*`); X25519 + HKDF bọc/mở DEK + Ephemeral–Ephemeral trực tiếp + chặn điểm 0; `scrypt`; KAT **RFC 7748** & **RFC 5869**; `SecureBytes` zeroize, `CRYPTO_memcmp`, Base64/Base64URL bảo mật; tệp lớn 5 MiB + lật 1 bit tamper. | **PASS** (3,63s) |
| `access_control_and_sharing` (`test_access_control.cpp`, 8 nhóm) | Giới hạn truy cập & Chia sẻ | Token 256-bit & SHA-256; RBAC/Ownership chống IDOR; thứ tự 5 bước (`404`/`410`/`401`/`403`); **stress test tranh chấp 16 luồng** trên cả In-Memory và SQLite; Revoke, Cascade Delete, `auto_delete_note_on_expire` và `ShareCleanupScheduler`. | **PASS** (0,09s) |
| `client_module_tests` (`test_client.cpp`, 4 nhóm) | Client App (4 trụ cột) | Kiểm thử `SessionManager` xóa sạch RAM khi đăng xuất/hủy, phân tích URL `#key=`, và luồng Auth/Upload/Share/E2EE/Revoke/Error ở chế độ mock. | **PASS** (1,28s) |
| `server_api_tests` (`test_server_api.cpp`, Live HTTP) | Xác thực, Lưu trữ & Chia sẻ | Kiểm thử API REST thật: đăng ký/đăng nhập (username rỗng/`"ab"`/65 ký tự/ký tự lạ `400`, trùng không phân biệt hoa thường `409`, khóa công khai toàn 0 `400`, sai mật khẩu `401`, JWT giả mạo/hết hạn `401`); chặn IDOR (`403`) và Path Traversal (`400`); tranh chấp đồng thời 2 luồng vào lượt xem cuối; hủy chia sẻ và xóa tệp `.enc`. | **PASS** (4,77s) |
| `e2e_integration_tests` (`test_e2e_integration.cpp`, Live E2E) | Tích hợp đủ 4 trụ cột | Khởi chạy máy chủ thật `127.0.0.1` + `ApiClient` + `CryptoCore`: Auth (`400`/`401`); tải `.pdf` mã hóa và kiểm tra trực tiếp tệp `.enc` trên đĩa Server đạt Zero-Knowledge; chia sẻ `#key=` (`base64url_decode_secure`, `max_views=1` → `410`) và Revoke (`410`); E2EE cho Bob giải mã đúng 100% (chặn unauth `401`, chặn Eve `403`); xóa ghi chú xóa sạch `.enc` + cascade (`404`); đăng xuất thu hồi JWT (`401`). | **PASS** (7,90s) |

---

## 5. Đề xuất cải tiến trong tương lai (Toàn hệ thống)

Dựa trên nền tảng kỹ thuật hiện tại, nhóm đề xuất hai nhóm nâng cấp trọng tâm cho các phiên bản mở rộng:

### 5.1. Mảng Mật mã và Bảo vệ dữ liệu
1. **Mã hóa siêu dữ liệu tên tệp và loại MIME:** Dẫn xuất khóa con từ DEK qua HKDF-SHA256 để mã hóa luôn `original_filename` và `mime_type` tại Client, mở rộng Zero-Knowledge sang cả lớp siêu dữ liệu.
2. **Sao lưu và đồng bộ khóa riêng X25519 / DEK đa thiết bị:** Tích hợp mô hình kho khóa mã hóa (`vault.cpp` dùng AES-256-GCM + `scrypt`) vào cả `crypto_client` và `crypto_tui`, kèm sao lưu bản mã lên máy chủ (*Zero-Knowledge Key Backup*) giúp đăng nhập nhiều thiết bị không mất khóa.
3. **Mã hóa AEAD phân khối (Chunked AEAD / STREAM) cho tệp cỡ gigabyte:** Chia tệp lớn thành các khối độc lập có bộ đếm Nonce tăng dần và cờ khối cuối, cho phép giải mã xác thực một lượt duy nhất mà không phải đọc đĩa hai lần như tệp vừa và nhỏ.
4. **Lộ trình lai mật mã hậu lượng tử (*Hybrid Post-Quantum Key Exchange*):** Kết hợp **X25519 + ML-KEM-768** (NIST FIPS 203 trên OpenSSL 3.5+) trộn qua HKDF-SHA256 nhằm chống kịch bản thu thập trước — giải mã sau trên máy tính lượng tử.

### 5.2. Mảng Hệ thống, Mạng và Kiểm soát truy cập
1. **Giới hạn tần suất (Rate Limiting) theo IP và Token:** Bổ sung cơ chế trượt cửa sổ (*sliding window*) hoặc *token bucket* trên các endpoint đăng nhập và mở liên kết chia sẻ để phòng chống vét cạn mật khẩu và tấn công làm cạn kiệt CPU/RAM `scrypt`.
2. **Bật TLS/HTTPS mặc định kèm quản trị chứng chỉ:** Triển khai `httplib::SSLServer` mặc định cho triển khai ngoài `localhost`, hỗ trợ xoay vòng chứng chỉ TLS và ghim chứng chỉ (*certificate pinning*) phía Client.
3. **Hoàn thiện nhật ký kiểm toán chống giả mạo và HTTP API cho `dh_sessions`:** Kích hoạt ghi sự kiện bảo mật vào bảng `audit_logs` theo cấu trúc chuỗi băm (*hash-chained logs*) chống chỉnh sửa, đồng thời bổ sung các endpoint REST cho bảng `dh_sessions` để hỗ trợ trao đổi khóa Ephemeral–Ephemeral hai chiều trực tiếp qua mạng.
4. **Mật khẩu phụ cho liên kết công khai và mở rộng đa nút:** Cho phép đặt thêm mã PIN/mật khẩu phụ (dẫn xuất qua KDF) cho các liên kết `url_public`, và nâng cấp tầng lưu trữ từ SQLite đơn nút sang PostgreSQL + Redis khi cần mở rộng tải lớn đa máy chủ.
