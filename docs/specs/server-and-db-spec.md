# Server Stack & Database Schema Specification (Crypto-Lab-02)

Tài liệu này chốt danh sách thư viện phía Server, cấu hình tích hợp CMake, thiết kế cơ sở dữ liệu SQLite và hợp đồng giao tiếp cơ bản cho nhóm 4 thành viên (`client-app`, `crypto-core`, `server-auth`, `access-control`), đồng thời làm căn cứ trực tiếp cho **Mục 1.3** và **Mục 2.2** trong báo cáo Lab 02.

---

## 1. Chốt thư viện Server & lý do bảo mật

Toàn bộ thư viện đều là thư viện chuẩn, phổ biến, được bảo trì tích cực và pin phiên bản cố định trong [CMakeLists.txt](../../CMakeLists.txt) (không dùng nhánh động `main`/`master`).

| Thư viện | Phiên bản chốt | Cách tích hợp CMake | Vai trò & lưu ý bảo mật |
| :--- | :--- | :--- | :--- |
| **OpenSSL** | `3.x` (Ubuntu `libssl-dev`) | `find_package(OpenSSL REQUIRED)` | Nền tảng mật mã chuẩn (TLS/HTTPS, ký/xác thực JWT, CSPRNG `RAND_bytes`, hash mật khẩu `EVP_PBE_scrypt`/`PBKDF2-HMAC-SHA256`, `CRYPTO_memcmp`, `OPENSSL_cleanse`). |
| **cpp-httplib** | `v0.69.0` | `FetchContent` (`httplib::httplib`, `HTTPLIB_REQUIRE_OPENSSL=ON`) | HTTP/HTTPS Server & Client header-only C++11, hỗ trợ đa luồng và TLS qua OpenSSL (`httplib::SSLServer`). |
| **SQLite3** | `3.x` (Ubuntu `libsqlite3-dev`) | `find_package(SQLite3 REQUIRED)` (`SQLite::SQLite3`) | CSDL nhúng không cần dịch vụ rời, nhẹ, dễ đóng gói nộp bài. Bắt buộc dùng **Prepared Statements** (`sqlite3_prepare_v2` + `sqlite3_bind_*`) chống SQL Injection. |
| **nlohmann/json** | `v3.12.0` | `FetchContent` release tarball `json.tar.xz` (`nlohmann_json::nlohmann_json`) | Serialize/deserialize REST JSON an toàn kiểu, tích hợp làm JSON backend cho `jwt-cpp`. |
| **jwt-cpp** | `v0.7.2` | `FetchContent` (`jwt-cpp::jwt-cpp`, `JWT_DISABLE_PICOJSON=ON`) | Tạo và xác thực JWT chuẩn RFC 7519 bằng OpenSSL 3 + `jwt::traits::nlohmann_json`. Bắt buộc whitelist thuật toán ký (ví dụ `HS256`), từ chối `alg: none`, kiểm tra `iss`, `exp`, `jti`. |

### Quy tắc bảo mật bắt buộc khi sử dụng thư viện
1. **Zero-Knowledge Server:** Server **không bao giờ** nhận hoặc lưu nội dung ghi chú plaintext hay khóa AES (`DEK`) plaintext.
2. **Mật khẩu (Salting + Peppering):**
   - Mỗi người dùng có `password_salt` ngẫu nhiên 16–32 byte sinh từ `RAND_bytes`.
   - `APP_PASSWORD_PEPPER` đọc từ biến môi trường (tuyệt đối **không** lưu vào DB hay hardcode trong mã nguồn).
   - Hash bằng thuật toán chậm kháng brute-force (`Argon2id` hoặc `EVP_PBE_scrypt` / `PBKDF2-HMAC-SHA256` >= 600,000 vòng) và lưu định dạng tự mô tả (PHC string) trong `password_hash`.
   - Khi kiểm tra mật khẩu, so sánh bằng `CRYPTO_memcmp` (constant-time).
3. **JWT Secret & Thu hồi phiên:**
   - `APP_JWT_SECRET` (tối thiểu 256-bit ngẫu nhiên) đọc từ biến môi trường.
   - Mỗi JWT gắn `jti` duy nhất; bảng `user_sessions` lưu `jti_hash` (`SHA-256(jti)`) để hỗ trợ đăng xuất / thu hồi token trước hạn.
4. **Chống Path Traversal khi lưu tệp ghi chú (`.pdf`, `.docx`, `.txt`, ...):**
   - Ciphertext của tệp được lưu dưới tên tệp do Server tự sinh từ UUID (`<storage_dir>/<note_id>.enc`), **không bao giờ** nối `original_filename` của client vào đường dẫn hệ thống tệp.
5. **SQLite Concurrency & Secure Delete:**
   - Mỗi kết nối SQLite bật các PRAGMA bắt buộc: `foreign_keys = ON`, `journal_mode = WAL`, `synchronous = NORMAL`, `busy_timeout = 5000`, `secure_delete = ON`.

---

## 2. Thiết kế Schema DB (SQLite3)

File DDL chính thức nằm tại [schema.sql](../../project_02_source/sql/schema.sql) và được nhúng trực tiếp cho C++ tại [schema.hpp](../../project_02_source/include/db/schema.hpp).

### Sơ đồ thực thể liên kết (ERD)

```mermaid
erDiagram
    users ||--o{ user_sessions : "has active/revoked sessions"
    users ||--o{ notes : "owns encrypted notes"
    users ||--o{ share_links : "creates shares"
    users ||--o{ share_links : "receives targeted/E2EE share"
    notes ||--o{ share_links : "shared via"
    notes ||--o{ dh_sessions : "key exchange for"
    users ||--o{ dh_sessions : "initiates / responds"
    users ||--o{ audit_logs : "performs events"

    users {
        TEXT id PK "UUIDv4"
        TEXT username UK "unique, 3-64 chars"
        TEXT password_hash "PHC hash (scrypt/Argon2id/PBKDF2)"
        TEXT password_salt "Base64 random salt"
        TEXT dh_public_key_b64 "Long-term DH/ECDH public key"
        TEXT dh_key_algorithm "X25519 / ECDH-P256"
        INTEGER created_at "Unix UTC"
        INTEGER updated_at "Unix UTC"
    }

    user_sessions {
        TEXT id PK "UUIDv4"
        TEXT user_id FK "-> users.id"
        TEXT jti_hash UK "SHA-256 hex of JWT jti"
        INTEGER issued_at "Unix UTC"
        INTEGER expires_at "Unix UTC"
        INTEGER revoked_at "NULL if active"
    }

    notes {
        TEXT id PK "UUIDv4 (non-enumerable)"
        TEXT owner_id FK "-> users.id"
        TEXT original_filename "Display name (metadata only)"
        TEXT mime_type "e.g. application/pdf"
        INTEGER file_size_bytes "Ciphertext size >= 0"
        TEXT storage_path UK "Server-generated UUID path"
        TEXT ciphertext_sha256 "Integrity digest of stored blob"
        TEXT cipher_algorithm "AES-256-GCM"
        TEXT iv_b64 "12-byte GCM nonce (Base64)"
        TEXT auth_tag_b64 "16-byte GCM tag (Base64)"
        TEXT wrapped_dek_b64 "Optional owner-wrapped DEK"
        TEXT dek_wrap_iv_b64 "Optional wrap IV"
        TEXT dek_wrap_tag_b64 "Optional wrap tag"
        INTEGER created_at "Unix UTC"
        INTEGER updated_at "Unix UTC"
    }

    share_links {
        TEXT id PK "UUIDv4 (for owner revoke/list)"
        TEXT note_id FK "-> notes.id"
        TEXT created_by FK "-> users.id"
        TEXT token_hash UK "SHA-256 hex of URL share token"
        TEXT share_type "url_public | url_auth | e2ee_direct"
        INTEGER require_auth "0 or 1"
        TEXT recipient_user_id FK "Optional -> users.id"
        INTEGER max_access_count "NULL=unlimited, >0=capped"
        INTEGER access_count "Atomic counter <= max_access_count"
        INTEGER expires_at "Unix UTC (enforced)"
        INTEGER auto_delete_note_on_expire "0 or 1"
        INTEGER revoked_at "NULL if active"
        TEXT dh_sender_ephemeral_pub_b64 "For E2EE DH session key"
        TEXT dh_kdf_salt_b64 "HKDF salt for session key"
        TEXT wrapped_key_ciphertext_b64 "DEK encrypted with DH session key"
        TEXT wrapped_key_iv_b64 "12-byte GCM IV"
        TEXT wrapped_key_tag_b64 "16-byte GCM tag"
        INTEGER created_at "Unix UTC"
    }

    dh_sessions {
        TEXT id PK "UUIDv4"
        TEXT note_id FK "-> notes.id"
        TEXT initiator_id FK "-> users.id"
        TEXT responder_id FK "-> users.id"
        TEXT dh_algorithm "X25519 / ECDH-P256"
        TEXT initiator_pub_b64 "Ephemeral pub A"
        TEXT responder_pub_b64 "Ephemeral pub B (filled on accept)"
        TEXT status "pending | agreed | completed | expired | revoked"
        INTEGER expires_at "Unix UTC"
        INTEGER created_at "Unix UTC"
        INTEGER updated_at "Unix UTC"
    }

    audit_logs {
        INTEGER id PK "AUTOINCREMENT"
        TEXT actor_user_id FK "Nullable -> users.id"
        TEXT action "LOGIN_OK, SHARE_DENIED, ..."
        TEXT target_type "user | note | share | dh_session"
        TEXT target_id "Resource UUID"
        TEXT status "SUCCESS | DENIED | ERROR"
        TEXT detail "Non-sensitive summary"
        INTEGER created_at "Unix UTC"
    }
```

### Chi tiết các quyết định thiết kế quan trọng

1. **ID dạng UUID (`TEXT`) thay vì số tự tăng (`INTEGER`):** Ngăn tấn công dò đoán tài nguyên (IDOR / enumeration) đối với `users`, `notes`, `share_links`, `dh_sessions`.
2. **Bảo mật URL tạm thời (`share_links.token_hash`):**
   - URL chia sẻ có dạng `/api/v1/shares/<raw_token>#key=<dek_b64url>` (phần `#key=...` là fragment ở client, trình duyệt/client không gửi lên server).
   - Server chỉ lưu `SHA-256(raw_token)` trong `token_hash` -> ngay cả khi bị lộ file `.sqlite`, kẻ tấn công không thể khôi phục URL đang hoạt động.
3. **Chống Race Condition (TOCTOU) khi đếm lượt truy cập:**
   - Kết hợp `CHECK (max_access_count IS NULL OR access_count <= max_access_count)` ở DB với câu lệnh cập nhật nguyên tử:
     ```sql
     UPDATE share_links
     SET access_count = access_count + 1
     WHERE token_hash = ?
       AND revoked_at IS NULL
       AND expires_at > ?
       AND (max_access_count IS NULL OR access_count < max_access_count);
     ```
   - Chỉ khi `sqlite3_changes(db) == 1` Server mới trả về ciphertext của ghi chú.
4. **Hỗ trợ cả 2 mô hình E2EE Diffie-Hellman (Lab 02):**
   - **Bất đồng bộ (Ephemeral-Static DH qua `share_links` với `share_type = 'e2ee_direct'`):** Người gửi lấy `users.dh_public_key_b64` của người nhận, tạo cặp khóa DH tạm thời, dẫn xuất khóa phiên bằng HKDF rồi bọc khóa DEK của ghi chú (AES-256-GCM), hủy khóa phiên ngay sau khi bọc. Người nhận tải gói này về, tính lại khóa phiên, giải mã DEK rồi hủy khóa phiên.
   - **Tương tác 2 chiều (Ephemeral-Ephemeral DH qua `dh_sessions`):** Hai bên trao đổi cặp khóa DH tạm thời (`initiator_pub_b64`, `responder_pub_b64`) trong phiên có thời hạn `expires_at`, sau khi chia sẻ xong đánh dấu `completed` và hủy khóa phiên ở cả 2 đầu.
5. **Tự động dọn dẹp dữ liệu hết hạn:**
   - Khi `expires_at <= now` hoặc `access_count == max_access_count` và `auto_delete_note_on_expire = 1`, tác vụ nền định kỳ (hoặc lazy cleanup khi truy vấn) sẽ xóa bản ghi `notes` (tự động cascade xóa `share_links`) và xóa an toàn file `.enc` trên đĩa.

---

## 3. Tóm tắt API Contract (để ghép nối giữa 4 nhánh)

| Nhóm | Method & Endpoint | Auth | Mô tả ngắn |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST /api/v1/auth/register` | Public | Đăng ký (`username`, `password`, tùy chọn `dh_public_key_b64`) |
| **Auth** | `POST /api/v1/auth/login` | Public | Đăng nhập, trả về JWT (`exp`, `jti`) & ghi `user_sessions` |
| **Auth** | `POST /api/v1/auth/logout` | Bearer JWT | Thu hồi `jti_hash` trong `user_sessions` |
| **Auth** | `GET /api/v1/users/{username}/public-key` | Bearer JWT | Lấy `dh_public_key_b64` của người nhận cho E2EE |
| **Notes** | `POST /api/v1/notes` | Bearer JWT | Upload ghi chú đã mã hóa AES-256-GCM + metadata (`iv`, `auth_tag`, ...) |
| **Notes** | `GET /api/v1/notes` | Bearer JWT | Liệt kê ghi chú cá nhân của người dùng |
| **Notes** | `GET /api/v1/notes/{id}` | Bearer JWT | Tải ciphertext + metadata (chỉ `owner_id`) |
| **Notes** | `DELETE /api/v1/notes/{id}` | Bearer JWT | Xóa ghi chú (cascade xóa các share liên quan + xóa file `.enc`) |
| **Share** | `POST /api/v1/notes/{id}/shares` | Bearer JWT | Tạo URL tạm thời (`expires_at`, `max_access_count`, `require_auth`, hoặc gói E2EE) |
| **Share** | `GET /api/v1/notes/{id}/shares` | Bearer JWT | Liệt kê các liên kết chia sẻ đang tồn tại của ghi chú |
| **Share** | `DELETE /api/v1/shares/{share_id}` | Bearer JWT | Hủy chia sẻ ghi chú (cập nhật `revoked_at`) |
| **Share** | `GET /api/v1/shares/{raw_token}` | Tùy `require_auth` | Xác thực thời hạn/lượt/quyền nguyên tử và trả ciphertext |
| **E2EE DH** | `POST /api/v1/dh-sessions` | Bearer JWT | Khởi tạo phiên trao đổi khóa DH tương tác (gửi `initiator_pub_b64`) |
| **E2EE DH** | `POST /api/v1/dh-sessions/{id}/respond` | Bearer JWT | Bên nhận gửi `responder_pub_b64` để hoàn tất trao đổi khóa |
