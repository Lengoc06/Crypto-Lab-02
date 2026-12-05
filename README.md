# Crypto-Lab-02: Secure Note Sharing Application (C++ / CMake)

## Phân công & Nhánh làm việc
Không push trực tiếp vào `main`. Mỗi thành viên làm trên nhánh riêng và mở Pull Request:
- **Nguyên Ngọc** (Client App & Lead): `feature/client-app`
- **Minh Ngọc** (Crypto Core): `feature/crypto-core`
- **Giang** (Server, Auth & CI): `feature/server-auth`
- **Kiên** (Access Control & Sharing): `feature/access-control`

## Tài liệu kỹ thuật & CI
- **Server Stack & Schema DB** (`cpp-httplib v0.69.0`, `SQLite3`, `nlohmann/json v3.12.0`, `jwt-cpp v0.7.2`, `OpenSSL 3.x`): [docs/specs/server-and-db-spec.md](docs/specs/server-and-db-spec.md)
- **Luồng CI/CD & Bảo mật (Private Repo):** [docs/specs/ci-pipeline.md](docs/specs/ci-pipeline.md)
- **DDL SQLite:** [project_02_source/sql/schema.sql](project_02_source/sql/schema.sql) | **Header C++:** [project_02_source/include/db/schema.hpp](project_02_source/include/db/schema.hpp)

## Yêu cầu hệ thống
- **Ubuntu/Debian:** `sudo apt-get install -y cmake g++ libssl-dev libsqlite3-dev`
- **macOS (Homebrew):** `brew install cmake openssl@3 sqlite`

## Build & chạy CTest
```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure --no-tests=error
./build/crypto_app
```
