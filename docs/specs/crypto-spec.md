# Crypto Specification — Crypto-Lab-02

## 1. Thư viện & Môi trường
- **Ngôn ngữ & Build:** C++17 (CMake, khớp [CMakeLists.txt](../../CMakeLists.txt)).
- **Thư viện mật mã:** Build khóa **OpenSSL 4.1.1** (`OpenSSL::Crypto`) trong [cmake/dependencies.cmake](../../cmake/dependencies.cmake).
- **Nhóm API bắt buộc:** Chỉ sử dụng các API bậc cao của OpenSSL (`EVP_CIPHER_*`, `EVP_PKEY_*`, `EVP_KDF_*`, `EVP_MD_*`, `EVP_PBE_scrypt`). Cấm dùng các API low-level đã deprecated (`AES_*`, `DH_*`, `MD5_*`, `SHA1_*`, `SHA256_Init`...).
- **CSPRNG:** Bắt buộc dùng `RAND_bytes()` cho mọi khóa, nonce/IV, salt và token ngẫu nhiên. Cấm dùng `rand()`, `srand()`, `random()`, `mt19937`.
- **An toàn bộ nhớ & Chống side-channel:**
  - Xóa sạch dữ liệu nhạy cảm (khóa, shared secret, mật khẩu, plaintext buffer) bằng `OPENSSL_cleanse()` (cấm `memset()`).
  - So sánh secret, digest, auth tag, token hoặc hash bằng `CRYPTO_memcmp()` constant-time (cấm `memcmp()`).

## 2. Xác thực mật khẩu & Quản lý phiên (Server-side — Giang)
Đồng bộ với [server-and-db-spec.md](server-and-db-spec.md) và bảng `users` / `user_sessions` trong [schema.sql](../../project_02_source/sql/schema.sql):
- **Băm mật khẩu (Salting + Peppering):**
  - Dùng **scrypt** (`N=2^17, r=8, p=1`) với salt ngẫu nhiên **16 byte** mỗi tài khoản. Bước HMAC-SHA256 dùng pepper từ biến môi trường `APP_PASSWORD_PEPPER`.
  - Lưu tham số và hash trong `users.password_hash`, salt trong `users.password_salt`. Kiểm tra hash bằng `CRYPTO_memcmp()`.
- **Session Token (JWT):**
  - Dùng `jwt-cpp` với thuật toán ký `HS256` và khóa `APP_JWT_SECRET` từ biến môi trường.
  - Các claim bắt buộc: `iss`, `sub` (`user_id`), `iat`, `exp` (mặc định 1 giờ), `jti` duy nhất.
  - Lưu `jti_hash = SHA-256(jti)` (64 ký tự hex) trong bảng `user_sessions` để hỗ trợ đăng xuất và thu hồi token trước hạn.

## 3. Mã hóa file phía Client (Client-side Encryption)
- **Thuật toán:** **AES-256-GCM** (`EVP_aes_256_gcm()`), đảm bảo đồng thời tính bí mật và tính toàn vẹn (AEAD). Cấm dùng AES-ECB.
- **Khóa DEK (Data Encryption Key):** 32 bytes (256-bit), sinh ngẫu nhiên **riêng cho từng ghi chú** bằng `RAND_bytes()`.
- **Nonce (IV):** 12 bytes (96-bit), sinh ngẫu nhiên mới hoàn toàn cho mỗi lần mã hóa. **Tuyệt đối không tái sử dụng cặp `(Key, Nonce)`.**
- **Auth Tag:** 16 bytes (128-bit).
- **AAD (Additional Authenticated Data):** Mặc định rỗng (`{}`), nhưng giao diện `CryptoCore` hỗ trợ tham số `aad` tùy chọn để ràng buộc thêm ngữ cảnh xác thực khi cần.
- **Mô hình đóng gói "tách ở tầng struct, ghép khi xuất file" (khớp 100% `schema.sql`):**
  1. **Tầng bộ nhớ (`CryptoCore`):** Hàm mã hóa trả về struct `EncryptedPayload` tách rời 3 thành phần:
     - `nonce` (`std::array<uint8_t, 12>`)
     - `ciphertext` (`std::vector<uint8_t>`, `N` bytes)
     - `tag` (`std::array<uint8_t, 16>`)
     Kèm hai hàm `pack_payload()` và `unpack_payload()` để chuyển đổi qua lại với buffer nhị phân phẳng.
  2. **Tầng tệp `.enc` / payload truyền tải:** Lưu và gửi theo định dạng nhị phân phẳng:
     `[ 12 bytes Nonce ] || [ N bytes Ciphertext ] || [ 16 bytes Auth Tag ]`
     Mọi thao tác đọc/ghi tệp ghi chú bắt buộc mở ở chế độ nhị phân (`std::ios::binary`) để hỗ trợ mọi loại tệp (`.txt`, `.pdf`, `.docx`, kể cả tệp rỗng 0 byte).
  3. **Khớp Schema DB (`notes` trong `schema.sql`):** Client gửi payload mã hóa qua `POST /api/v1/notes`. Server đọc nonce và tag từ payload, tính SHA-256 của payload rồi lưu `iv_b64`, `auth_tag_b64` và `ciphertext_sha256`. Hàm `encrypt_file()` cũng có thể xuất `FileEncryptionMetadata` trong một lượt đọc/ghi đĩa.
- **Xác thực toàn vẹn khi giải mã (Verify-Before-Write):** Bắt buộc kiểm tra `EVP_DecryptFinal_ex(...) == 1`. Với tệp, `decrypt_file()` thực hiện **2 lượt đọc**: Lượt 1 xác thực toàn bộ Auth Tag trong RAM mà không tạo tệp tạm hay ghi bất kỳ byte plaintext nào xuống đĩa nếu sai Tag/khóa/AAD; Lượt 2 mới stream ra tệp tạm kèm kiểm tra lại Tag (chống TOCTOU) rồi đổi tên nguyên tử (hỗ trợ ghi đè an toàn `input_path == output_path` sau khi đóng file đầu vào). Mọi buffer plaintext tạm đều được xóa sạch bằng `OPENSSL_cleanse()`.
- **Zero-Knowledge Server:** Server chỉ lưu ciphertext và metadata; không bao giờ nhận plaintext hay DEK gốc.

## 4. Mã hóa đầu-cuối (E2EE) khi chia sẻ giữa 2 người dùng
- **Trao đổi khóa:** **ECDH trên đường cong X25519** (`EVP_PKEY_X25519`).
  - Mỗi user sở hữu cặp khóa dài hạn `(sk, pk)` (lưu `pk` dạng Base64 tại `users.dh_public_key_b64`, `dh_key_algorithm = 'X25519'`).
  - Với mỗi lần chia sẻ E2EE, người gửi sinh một cặp khóa tạm thời mới `(eph_sk, eph_pk)` (32 bytes raw key).
- **Dẫn xuất khóa phiên (Session Key):**
  - `shared_secret = X25519(sk_sender, pk_receiver)` (32 bytes, qua `EVP_PKEY_derive`).
  - `session_key = HKDF-SHA256(ikm=shared_secret, salt=random_32B, info="crypto-lab-02-e2ee", len=32)` (qua `EVP_KDF_fetch(nullptr, "HKDF", nullptr)` + `OSSL_PARAM` với digest `SHA256`).
- **Bọc/mở khóa DEK (`WrappedDekPackage` khớp bảng `share_links`):**
  - Dùng `session_key` + **AES-256-GCM** (nonce ngẫu nhiên 12B, tag 16B) để mã hóa DEK (32B) của ghi chú.
  - Các trường trong `WrappedDekPackage` ánh xạ trực tiếp sang các cột của bảng `share_links` trong `schema.sql`:
    - `sender_ephemeral_pub` -> `dh_sender_ephemeral_pub_b64`
    - `kdf_salt` -> `dh_kdf_salt_b64`
    - `wrapped_dek.ciphertext` -> `wrapped_key_ciphertext_b64`
    - `wrapped_dek.nonce` -> `wrapped_key_iv_b64`
    - `wrapped_dek.tag` -> `wrapped_key_tag_b64`
- **Bắt buộc hủy khóa trong RAM:** Mọi `shared_secret`, `session_key`, private key, DEK và buffer plaintext tạm phải được quản lý bằng lớp RAII (`crypto_lab02::crypto::SecureBytes`) và tự động xóa sạch bằng `OPENSSL_cleanse()` ngay khi ra khỏi phạm vi sử dụng.
- CLI lưu private key và DEK trong vault AES-256-GCM cục bộ. Vault dùng mật khẩu riêng và salt ngẫu nhiên để dẫn xuất khóa bằng scrypt.

## 5. Bảo vệ khóa trong URL tạm thời
- Khi tạo URL chia sẻ tạm thời, khóa giải mã (DEK hoặc link key) được mã hóa dạng **Base64URL không padding (`=`)** và đặt ở **URL fragment (`#key=<base64url>`)** để client tự xử lý cục bộ, không gửi trong HTTP request lên server và không lưu dạng plaintext trong log server.
- Khi Client trích xuất và giải mã khóa từ `#key=<base64url>` (hoặc từ chuỗi Base64), nên gọi `CryptoCore::base64url_decode_secure()` (hoặc `base64_decode_secure()`) để byte khóa đi thẳng vào `crypto_lab02::crypto::SecureBytes`, không qua buffer `std::vector<uint8_t>` thường và tự động `OPENSSL_cleanse()` ngay cả khi chuỗi lỗi giữa chừng.
