# Crypto-Lab-02: Secure Note Sharing Application (C++17 / CMake)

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

## Yêu cầu hệ thống
- **Ubuntu/Debian:** `sudo apt-get install -y cmake g++ libssl-dev libsqlite3-dev`
- **macOS (Homebrew):** `brew install cmake openssl@3 sqlite`
- **Windows (MSYS2 UCRT64):** `pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-openssl mingw-w64-ucrt-x86_64-sqlite3`

## Build và kiểm thử
```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure --no-tests=error
```
*(Nếu không muốn build TUI để biên dịch nhanh hơn: `cmake -S . -B build -DBUILD_TUI=OFF`)*

## Khởi chạy ứng dụng

### 1. Server (`crypto_app`)
Khởi động server trên `127.0.0.1` bằng hai secret độc lập (>= 32 byte). Giữ nguyên pepper giữa các lần chạy dùng cùng cơ sở dữ liệu:
```bash
export APP_PASSWORD_PEPPER="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export APP_JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
./build/crypto_app lab-data 8080
```

### 2. Client TUI (`crypto_tui` — FTXUI, đa nền tảng)
```bash
./build/crypto_tui --mock                        # Chạy độc lập (không cần server)
./build/crypto_tui --host 127.0.0.1 --port 8080  # Kết nối server thật
```
- `Tab` / `Shift+Tab` hoặc `↑` `↓`: Di chuyển giữa các tab, ô nhập và nút bấm
- `Enter`: Chuyển ô tiếp theo / xác nhận / bấm nút
- `F1`–`F3`: Chuyển nhanh giữa các tab / panel
- `Esc`: Quay focus về menu / hủy thao tác
- `Ctrl+Q` / `F10` (hoặc chọn `Quit`): Thoát chương trình an toàn (tự xóa token, key & file URL tạm khỏi RAM/đĩa)

### 3. Client CLI (`crypto_client` — đa nền tảng)
```bash
./build/crypto_client --mock                        # Chạy độc lập (không cần server)
./build/crypto_client --host 127.0.0.1 --port 8080  # Kết nối server thật
```

### 4. Vault CLI (`crypto_cli` — tùy chọn trên Linux/macOS)
```bash
./build/crypto_cli alice.vault 8080
./build/crypto_cli bob.vault 8080
```

Giới hạn tệp gốc là 10 MiB. Link hết hạn ngay tại mốc UTC (`410 Gone` khi còn bản ghi, `404 Not Found` sau khi tác vụ nền dọn dẹp).
