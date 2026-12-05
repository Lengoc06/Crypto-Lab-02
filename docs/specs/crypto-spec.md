# Crypto Specification — Crypto-Lab-02

## 1. Thư viện & Môi trường
- Ngôn ngữ: C++17 (CMake)
- Thư viện mật mã (chốt 1): `libsodium` (khuyến nghị) hoặc `OpenSSL 3.x`
- CSPRNG: Bắt buộc dùng `randombytes_buf()` (libsodium) hoặc `RAND_bytes()` (OpenSSL). Cấm dùng `rand()`, `mt19937`.

## 2. Xác thực mật khẩu (Server-side — Giang)
- Thuật toán: **Argon2id** (hoặc bcrypt cost >= 12) + salt ngẫu nhiên 16 bytes/user + pepper từ biến môi trường `.env`.
- Session Token: **JWT (HS256 hoặc EdDSA)**, có claim `sub` (user_id), `iat`, `exp` (mặc định 1 giờ).

## 3. Mã hóa file phía Client (Client-side Encryption)
- Thuật toán: **AES-256-GCM** (đảm bảo cả tính bí mật lẫn tính toàn vẹn).
- Khóa DEK (Data Encryption Key): 32 bytes (256-bit), sinh ngẫu nhiên **riêng cho từng ghi chú**.
- Nonce (IV): 12 bytes (96-bit), sinh ngẫu nhiên mới hoàn toàn cho mỗi lần mã hóa. **Tuyệt đối không tái sử dụng (Key, Nonce).**
- Auth Tag: 16 bytes (128-bit).
- Định dạng lưu trữ file mã hóa (binary payload gửi lên server):
  `[ 12 bytes Nonce ] || [ N bytes Ciphertext ] || [ 16 bytes Auth Tag ]`
- Server chỉ lưu payload này và tên file/metadata, không bao giờ nhận plaintext hay DEK gốc.

## 4. Mã hóa đầu-cuối (E2EE) khi chia sẻ giữa 2 người dùng
- Trao đổi khóa: **ECDH trên đường cong X25519** (Diffie-Hellman).
  - Mỗi user có cặp khóa dài hạn (hoặc ephemeral keypair cho từng phiên chia sẻ): `(sk, pk)`.
- Dẫn xuất khóa phiên (Session Key):
  - `shared_secret = X25519(sk_sender, pk_receiver)`
  - `session_key = HKDF-SHA256(ikm=shared_secret, salt=random_32B, info="crypto-lab-02-e2ee", len=32)`
- Dùng `session_key` + **AES-256-GCM** để mã hóa DEK (hoặc trực tiếp ghi chú chia sẻ) gửi cho người nhận.
- **Bắt buộc hủy khóa:** Xóa sạch `shared_secret`, `session_key`, và buffer plaintext khỏi RAM ngay sau khi dùng bằng `sodium_memzero()` hoặc `OPENSSL_cleanse()`.

## 5. Bảo vệ khóa trong URL tạm thời
- Khi tạo URL chia sẻ tạm thời, khóa giải mã (DEK hoặc link key) đặt ở **URL fragment (`#key=<base64url>`)** hoặc tách riêng phía client xử lý, không lưu dạng plaintext trong log server.