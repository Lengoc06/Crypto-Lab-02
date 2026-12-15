# Crypto-Lab-02: Secure Note Sharing Application (C++ / CMake)

## Phân công & Nhánh làm việc
Không push trực tiếp vào `main`. Mỗi thành viên làm trên nhánh riêng và mở Pull Request:
- **Nguyên Ngọc** (Client App & Lead): `feature/client-app`
- **Minh Ngọc** (Crypto Core): `feature/crypto-core`
- **Giang** (Server, Auth & CI): `feature/server-auth`
- **Kiên** (Access Control & Sharing): `feature/access-control`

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
