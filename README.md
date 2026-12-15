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

## Yêu cầu hệ thống
- **Ubuntu/Debian:** `sudo apt-get install -y cmake g++ libssl-dev libsqlite3-dev`
- **macOS (Homebrew):** `brew install cmake openssl@3 sqlite`

## Build & chạy CTest
```bash
cmake -S . -B build
cmake --build build -j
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
