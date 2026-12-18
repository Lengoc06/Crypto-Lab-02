# Kế hoạch Phase 2A và 2B

Kế hoạch này dành cho phần **Server & Auth** trên nhánh `feature/server-auth` và phần ghép với Client, Crypto Core, Access Control. Ưu tiên mật mã, phân quyền và kiểm thử bảo mật. Demo trên một máy với một server HTTP chỉ lắng nghe tại `127.0.0.1`, một cơ sở dữ liệu SQLite và CLI cơ bản của nhóm. Phạm vi này đã được duyệt để triển khai.

`Lab02.pdf` là đề gốc về xác thực, mã hóa phía client, chia sẻ có thời hạn và kiểm thử. Hai file `Crypto_Lab2*.md` là tài liệu phân công và chia mốc 2A/2B của nhóm. Tên API và cách lưu dữ liệu dựa trên [spec trong repo](specs/) và [schema SQLite](../project_02_source/sql/schema.sql).

## Phase 2A — Server và đăng nhập

- Dựng server localhost bằng `cpp-httplib`. Khởi tạo DB từ schema Phase 1, dùng truy vấn có tham số và lưu file vào một thư mục dữ liệu cục bộ.
- Viết `POST /auth/register`, `POST /auth/login` và `POST /auth/logout`. Kiểm tra dữ liệu và public key X25519 khi đăng ký. Băm mật khẩu bằng **scrypt** với salt ngẫu nhiên riêng cho từng tài khoản và pepper từ biến môi trường. Dùng cấu hình `N=2^17, r=8, p=1` và so sánh hash trong thời gian hằng. [Hướng dẫn lưu mật khẩu của OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt)
- Cấp JWT **HS256** có hạn mặc định một giờ. Lấy khóa ký từ biến môi trường và chỉ chấp nhận thuật toán đã chọn. API cần đăng nhập kiểm tra chữ ký, hạn, thông tin phiên và trạng thái thu hồi trong SQLite. Log chỉ ghi sự kiện và trạng thái xử lý.

## Phase 2B — Ghi chú mã hóa và chia sẻ

- Viết API `/notes` để tải lên, liệt kê, tải xuống và xóa ghi chú. Server kiểm tra cấu trúc gói đã mã hóa, lưu file `.enc` theo ID tự sinh và lưu metadata trong SQLite. Chỉ chủ sở hữu được tải hoặc xóa qua API ghi chú cá nhân.
- Nối `AccessManager` với SQLite để tạo, mở và hủy link. Server chỉ lưu hash của token. Mỗi lượt tải kiểm tra hạn UTC, yêu cầu đăng nhập, đúng người nhận và lượt còn lại. Trừ lượt bằng một thao tác nguyên tử. Khi link hết hiệu lực, dọn dữ liệu chia sẻ và giữ ghi chú của chủ sở hữu.
- Viết `GET /users/{username}/public-key` và lưu gói E2EE cho đúng tài khoản nhận. Ghép Crypto Core để client mã hóa file bằng **AES-256-GCM**, với DEK riêng cho từng ghi chú và nonce mới mỗi lần mã hóa. Phần client lưu khóa riêng và DEK trong kho khóa mã hóa cục bộ, mở bằng mật khẩu riêng của kho khóa.
- Khi chia sẻ E2EE, client đối chiếu dấu vân tay public key của người nhận qua kênh tin cậy. Sau đó dùng **X25519 + HKDF-SHA256** để tạo khóa phiên và dùng khóa này để bọc DEK. Xóa khóa phiên khỏi bộ nhớ sau khi dùng. Với link thường, client giữ khóa giải mã trong `#key=` và chỉ gửi phần đường dẫn tới server.

Tất cả đường dẫn API ở trên dùng tiền tố `/api/v1`.

## Kiểm thử

| Phần | Ca kiểm thử chính |
| --- | --- |
| Xác thực | Đăng ký trùng, sai mật khẩu, JWT sai chữ ký, hết hạn hoặc đã thu hồi |
| Mã hóa file | Giải mã đúng file nhị phân. Xác nhận client chỉ xuất plaintext khi khóa và tag hợp lệ. |
| Phân quyền | Tài khoản khác bị chặn. Link hết hạn đúng mốc, sai người nhận hoặc đã hủy đều bị chặn. Hai yêu cầu đến cùng lúc chỉ lấy được một lượt cuối. |
| E2EE | Đúng người nhận mở được khóa ghi chú. Sai khóa riêng hoặc dấu vân tay không khớp thì dừng. Kiểm tra việc xóa khóa phiên. |

Chạy CTest của hai phase và demo bằng CLI theo luồng `đăng nhập → upload → share → nhận và giải mã → revoke`.

## Thư viện và công cụ

| Tên | Phiên bản | Dùng để |
| --- | --- | --- |
| cpp-httplib | `0.70.0` | HTTP server/client trên localhost |
| SQLite3 | `3.55.0` | Lưu tài khoản, phiên, metadata ghi chú và link |
| nlohmann/json | `3.12.0` | Đọc và trả JSON cho API |
| jwt-cpp | `0.7.2` | Cấp và xác thực JWT |
| OpenSSL | `4.1.1` | scrypt, AES-256-GCM, X25519, HKDF-SHA256, SHA-256 và số ngẫu nhiên bảo mật |
| CMake và CTest | `4.5.1` | Build và chạy test tự động |
| C++ | `C++17` | Chuẩn ngôn ngữ của mã dự án |

## Quyết định triển khai

1. **Dùng scrypt và JWT HS256** theo spec server, với OpenSSL 4.1.1 được khóa trong CMake. [Spec server](specs/server-and-db-spec.md) · [Tài liệu OpenSSL](https://openssl-library.org/source/)
2. **Dùng OpenAPI làm hợp đồng cho Client.** Giữ `POST /notes/{note_id}/share` và `DELETE /shares/{share_token}`. Bổ sung mô tả logout, gói E2EE và quy tắc hết hạn ngay khi chạm `expires_at`.
3. **Vị trí file dự kiến.** Mã server, auth và truy vấn SQLite trong `project_02_source/`. Bổ sung test trong `project_02_test/`, target trong `CMakeLists.txt` và hướng dẫn chạy demo.
