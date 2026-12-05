# Coding Conventions & Agent Rules — Crypto-Lab-02

## 1. Chuẩn ngôn ngữ & Build
- C++17, build hoàn toàn qua `CMakeLists.txt` gốc.
- Không hardcode đường dẫn tuyệt đối (như `/home/btud/...` hay `C:\Users\...`). Dùng đường dẫn tương đối hoặc `std::filesystem`.

## 2. Quy tắc đặt tên
- Class / Struct: `PascalCase` (vd: `CryptoCore`, `AccessManager`).
- Hàm / Biến: `snake_case` (vd: `encrypt_file`, `verify_share_token`).
- Hằng số: `UPPER_SNAKE_CASE` (vd: `AES_GCM_NONCE_SIZE`).

## 3. Quy tắc bảo mật bắt buộc (Agent phải tự kiểm tra trước khi xuất code)
- CẤM in mật khẩu, JWT secret, private key, DEK, session key ra `std::cout` / `std::cerr` / file log.
- Mọi secret của server (JWT secret, pepper) đọc từ biến môi trường (`.env`), không commit lên Git.
- Không bao giờ dùng AES-ECB hoặc tự viết thuật toán mật mã.
- Mọi hàm đọc file ghi chú phải mở ở chế độ nhị phân (`std::ios::binary`) để hỗ trợ `.txt`, `.pdf`, `.docx`.

## 4. Quy tắc kiểm thử (`project_02_test/`)
Mỗi PR bắt buộc đi kèm test case (dùng CTest / GoogleTest / Catch2) bao phủ cả trường hợp hợp lệ lẫn trường hợp lỗi (negative test):
- Auth: sai mật khẩu, đăng ký trùng, JWT hết hạn/sửa payload.
- Crypto: giải mã đúng file nhị phân, sửa 1 byte ciphertext/tag phải thất bại.
- Access Control: truy cập link hết hạn, vượt `max_views`, sau khi `revoke`.
- E2EE: 2 bên sinh đúng cùng 1 `session_key`, kiểm tra buffer key đã bị zeroize sau khi dùng.