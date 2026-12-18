# Crypto-Lab-02: Secure Note Sharing Application (C++ / CMake)

## Phân công & Nhánh làm việc
Không push trực tiếp vào `main`. Mỗi thành viên làm trên nhánh riêng và mở Pull Request:
- **Nguyên Ngọc** (Client App & Lead): `feature/client-app`
- **Minh Ngọc** (Crypto Core): `feature/crypto-core`
- **Giang** (Server, Auth & CI): `feature/server-auth`
- **Kiên** (Access Control & Sharing): `feature/access-control`

## Tài liệu kỹ thuật & CI
- **Quy ước code & bảo mật** (chuẩn C++17, đặt tên, quy tắc cấm log secret và kiểm thử): [docs/specs/coding-conventions.md](docs/specs/coding-conventions.md)
- **Đặc tả mật mã (OpenSSL 3.x)** (AES-256-GCM, X25519 + HKDF-SHA256, `SecureBytes`, định dạng `.enc` và `#key=`): [docs/specs/crypto-spec.md](docs/specs/crypto-spec.md)
- **Hợp đồng REST API (OpenAPI 3.0.3)** (định nghĩa endpoint, JSON request/response và mã lỗi HTTP): [docs/specs/api-contract.yaml](docs/specs/api-contract.yaml)
- **Quy tắc phân quyền & chia sẻ** (RBAC/Ownership, thứ tự xác thực URL tạm thời `401`/`403`/`404`/`410`, tự động dọn dẹp): [docs/specs/access-control-rules.md](docs/specs/access-control-rules.md)
- **Server Stack & Schema DB** (`cpp-httplib v0.69.0`, `SQLite3`, `nlohmann/json v3.12.0`, `jwt-cpp v0.7.2`, `OpenSSL 3.x`): [docs/specs/server-and-db-spec.md](docs/specs/server-and-db-spec.md)
- **Luồng CI/CD & Bảo mật (Private Repo)** (ASan/UBSan, Cppcheck, Semgrep, Gitleaks, Trivy): [docs/specs/ci-pipeline.md](docs/specs/ci-pipeline.md)
- **DDL SQLite:** [project_02_source/sql/schema.sql](project_02_source/sql/schema.sql) | **Header C++:** [project_02_source/include/db/schema.hpp](project_02_source/include/db/schema.hpp)
## Build và kiểm thử

Dùng C++17 trên macOS hoặc Linux. Cần trình biên dịch C/C++, Make và Perl để build OpenSSL. CMake và CTest dùng đúng **4.5.1**. Lần cấu hình đầu tải các bản thư viện theo URL và checksum đã khóa trong [cmake/dependencies.cmake](cmake/dependencies.cmake).

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install cmake==4.5.1
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure --no-tests=error
```
*(Nếu không muốn build TUI để biên dịch nhanh hơn: `cmake -S . -B build -DBUILD_TUI=OFF`)*

## Khởi chạy ứng dụng

- **Server / App chính:**
```bash
./build/crypto_app
```

- **Client TUI (Giao diện Terminal FTXUI — khuyên dùng để demo):**
```bash
./build/crypto_tui --mock                        # Chạy độc lập (không cần server)
./build/crypto_tui --host 127.0.0.1 --port 8080  # Kết nối server thật
```

- **Client CLI (Menu dòng lệnh cổ điển):**
```bash
./build/crypto_client --mock                        # Chạy độc lập (không cần server)
./build/crypto_client --host 127.0.0.1 --port 8080  # Kết nối server thật
```

### Phím tắt điều khiển TUI
- `Tab` / `Shift+Tab` hoặc `↑` `↓`: Di chuyển giữa các tab, ô nhập và nút bấm
- `Enter`: Xác nhận / bấm nút
- `Esc` / `Ctrl+C` (hoặc chọn `Quit`): Thoát chương trình an toàn (tự xóa token & key khỏi RAM)
```

## Demo trên localhost

Khởi động server bằng hai secret riêng. Giữ nguyên pepper giữa các lần chạy dùng cùng cơ sở dữ liệu.

```bash
export APP_PASSWORD_PEPPER="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export APP_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
./build/crypto_app lab-data 8080
```

Mở hai terminal cho hai tài khoản.

```bash
./build/crypto_cli alice.vault 8080
./build/crypto_cli bob.vault 8080
```

1. Trong mỗi CLI, dùng `register alice` hoặc `register bob`, rồi `login alice` hoặc `login bob`. Mỗi vault dùng một mật khẩu cục bộ riêng.
2. Alice dùng `upload "ghi chu.pdf"`. Lệnh `list` hiển thị ID. Dùng `download NOTE_ID output.pdf` để tải và giải mã ghi chú của mình.
3. Dùng `share NOTE_ID 300 1` để tạo URL dùng một lần trong năm phút. Hoặc để chia sẻ E2EE, Bob chạy `fingerprint` và chuyển kết quả cho Alice qua kênh tin cậy. Alice dùng `share-e2ee NOTE_ID bob FINGERPRINT 300 1` rồi chuyển nguyên URL cho Bob qua kênh tin cậy.
4. Bob dùng `open ket-qua.pdf` rồi dán URL khi CLI nhắc. Alice dùng `revoke` rồi dán URL để hủy. `delete NOTE_ID` xóa ghi chú và các link của nó.

Giới hạn tệp là 10 MiB. Link hết hạn ngay tại mốc UTC. API trả `410` khi link đã hết hiệu lực và còn bản ghi, sau đó trả `404` khi tác vụ dọn dẹp đã xóa bản ghi. Thu hồi chặn các lượt tải tiếp theo từ server.

[API OpenAPI](docs/specs/api-contract.yaml) · [Kế hoạch Phase 2](docs/phase-2-plan.md) · [Schema SQLite](project_02_source/sql/schema.sql)
