# Luồng CI/CD & Kiểm Tra Bảo Mật (Crypto-Lab-02)

Tài liệu này mô tả luồng GitHub Actions CI gọn nhẹ của dự án **Crypto-Lab-02**, thiết kế cho **C++17 / CMake / OpenSSL / SQLite**, đáp ứng yêu cầu kiểm thử & bảo mật của **Lab 02** và chạy **100% miễn phí trên GitHub Private Repository** (không cần GitHub Advanced Security hay license trả phí).

---

## 1. Tổng quan & Sơ đồ luồng CI

Các file cấu hình liên quan:
- [.github/workflows/security-ci.yml](../../.github/workflows/security-ci.yml) — Pipeline chính gồm **3 job** chạy song song.
- [.github/semgrep/crypto-lab02.yml](../../.github/semgrep/crypto-lab02.yml) — 8 rule chống dùng sai mật mã đặc thù Lab 02.
- [.gitleaks.toml](../../.gitleaks.toml) — Rule quét rò rỉ bí mật (mặc định + 4 rule custom cho key/JWT/pepper/password).
- [.github/dependabot.yml](../../.github/dependabot.yml) — Tự động nhắc cập nhật GitHub Actions hàng tuần.

```mermaid
flowchart TD
    T["Trigger:<br/>• PR vào main / dev<br/>• Push / Merge vào main / dev<br/>• Chạy tay (workflow_dispatch)"]
    C["Concurrency Guard (hủy run cũ trùng PR)<br/>Permissions: contents: read"]

    T --> C
    C --> J1["1. build-test-sast<br/>CMake (1 lần) + ASan/LSan + UBSan<br/>CTest (--no-tests=error) + Cppcheck"]
    C --> J2["2. semgrep-crypto<br/>Semgrep (p/c + 8 rule mật mã Lab 02)"]
    C --> J3["3. secret-and-deps<br/>Gitleaks OSS CLI + Trivy FS<br/>+ Check pin FetchContent"]

    J1 --> G{"Cả 3 job PASS?"}
    J2 --> G
    J3 --> G

    G -- "Có" --> OK["Cho phép Merge vào main"]
    G -- "Không" --> FAIL["Chặn Merge & xem lỗi trong Actions log"]
```

---

## 2. Tối ưu cho GitHub Private Repository

| Giới hạn của Private Repo (Free) | Cách pipeline xử lý |
| :--- | :--- |
| **Không có GitHub Advanced Security (GHAS)** | Không dùng CodeQL hay `upload-sarif`; toàn bộ SAST/SCA dùng công cụ mã nguồn mở miễn phí (`Cppcheck`, `Semgrep CLI`, `Trivy table`). |
| **Giới hạn license `gitleaks-action` nếu dùng Organization** | Chạy trực tiếp binary **Gitleaks OSS CLI (`v8.30.1`, MIT)** tải từ GitHub Releases — miễn phí cho mọi loại repo. |
| **Quota 2.000 phút Linux/tháng** | Chỉ **1 lần build CMake duy nhất** (tái sử dụng `build/compile_commands.json` cho Cppcheck), bỏ trigger `push: feature/**` để tránh chạy trùng 2 lần trên cùng một PR, bật `concurrency.cancel-in-progress`. |
| **Quota 500 MB Artifact** | Không upload artifact nặng sau mỗi lần chạy; toàn bộ kết quả in thẳng ra Actions log. |

---

## 3. Chi tiết 3 Job trong Pipeline

### Job 1: `build-test-sast` — Build, CTest, Sanitizers & Cppcheck
- **Cài đặt & ghi log phiên bản:** cài CMake `4.5.1` qua môi trường Python riêng, cùng `g++`, Make, Perl và Cppcheck. Log ghi phiên bản `g++` và CMake. Các thư viện dùng các bản release đã khóa trong CMake (tiện lấy số liệu cho **Mục 2.2 Báo cáo Lab 02**).
- **Biên dịch với Sanitizers & cảnh báo bảo mật:**
  - `-Wall -Wextra -Wformat=2 -Wformat-security -Werror=format-security`
  - `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer`
  - Xuất `build/compile_commands.json` để dùng lại cho Cppcheck.
- **Chạy kiểm thử tự động:** `ctest --test-dir build --output-on-failure --no-tests=error` với:
  - `ASAN_OPTIONS=detect_leaks=1:strict_string_checks=1:abort_on_error=1` (bắt tràn bộ đệm, use-after-free, memory leak).
  - `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` (bắt buộc fail ngay khi có Undefined Behavior).
- **Chạy Cppcheck:** quét theo `build/compile_commands.json` (`--enable=warning,performance,portability --inconclusive --error-exitcode=1`), bỏ qua header bên thứ ba trong `_deps/`.

### Job 2: `semgrep-crypto` — Kiểm tra dùng sai mật mã (Semgrep)
Chạy container `semgrep/semgrep` (`semgrep scan --error --metrics=off`, không cần `SEMGREP_APP_TOKEN`) trên `project_02_source/` với bộ `p/c` và 8 rule riêng trong [.github/semgrep/crypto-lab02.yml](../../.github/semgrep/crypto-lab02.yml):

| Rule ID | Lỗi bị chặn | Cách thay thế chuẩn |
| :--- | :--- | :--- |
| `lab02-forbid-aes-ecb` | Dùng `EVP_aes_*_ecb` / `AES_ecb_encrypt` | Dùng `EVP_aes_256_gcm()` (AEAD) |
| `lab02-forbid-weak-hash-md5-sha1` | Dùng `MD5`, `SHA-1` | `Argon2id` / `scrypt` / `PBKDF2` (mật khẩu), `SHA-256` |
| `lab02-forbid-insecure-rng` | Dùng `rand()`, `srand()`, `random()` | `RAND_bytes()` (CSPRNG của OpenSSL) |
| `lab02-forbid-deprecated-openssl-lowlevel` | API OpenSSL 1.x cũ (`AES_encrypt`, `DH_new`...) | OpenSSL 4.1.1 `EVP_CIPHER_*` và `EVP_PKEY_*` |
| `lab02-forbid-unsafe-c-string` | `strcpy`, `strcat`, `sprintf`, `gets` | `std::string`, `snprintf` |
| `lab02-forbid-shell-exec` | `system`, `popen` | Dùng API C++ gốc |
| `lab02-insecure-zeroize-memset` | Dùng `memset(..., 0, ...)` xóa key/password | `OPENSSL_cleanse()` / `explicit_bzero()` |
| `lab02-non-constant-time-secret-compare` | Dùng `memcmp` so sánh tag/hash/HMAC/token | `CRYPTO_memcmp()` |

### Job 3: `secret-and-deps` — Quét Secret Leak & Bảo mật Thư viện
1. **Gitleaks OSS CLI (`v8.30.1`):** checkout toàn bộ lịch sử git (`fetch-depth: 0`) và quét bằng [.gitleaks.toml](../../.gitleaks.toml) (160+ rule mặc định + 4 rule custom cho hardcoded JWT secret, AES/session key/IV/pepper string hoặc mảng hex, DB/admin password).
2. **Trivy Filesystem Scan (`aquasecurity/trivy-action@v0.36.0`):** quét lỗ hổng CVE (`vuln`) và lỗi cấu hình (`misconfig`), fail ở mức `CRITICAL,HIGH` (bỏ qua lỗi chưa có bản vá).
3. **Check Pinning `FetchContent`:** fail CI nếu `CMakeLists.txt` / `*.cmake` dùng nhánh động `GIT_TAG main`, `master`, hoặc `HEAD`.

---

## 4. Quy trình sử dụng cho 4 thành viên

### Bật Branch Protection cho `main` (khuyến nghị)
Trong **Settings -> Branches / Rules**, yêu cầu PR trước khi merge vào `main` và bật đủ **3 status check bắt buộc**:
- `Build, CTest, Sanitizers & Cppcheck`
- `Crypto SAST (Semgrep)`
- `Secret Leak & Library Security`

### Thao tác hằng ngày
1. Build & chạy CTest cục bộ trước khi push:
   ```bash
   cmake -S . -B build
   cmake --build build -j
   ctest --test-dir build --output-on-failure --no-tests=error
   ```
2. Push lên nhánh riêng (`feature/*`). Nếu cần test CI trước khi mở PR, vào **Actions -> C++ Security & Test CI -> Run workflow** và chọn nhánh của mình.
3. Mở **Pull Request** vào `main` -> đợi cả 3 check xanh rồi merge.

### Xử lý nhanh khi CI báo đỏ
- **Gitleaks báo ở test vector trong `project_02_test/`:** chỉ thêm `// gitleaks:allow` vào cuối đúng dòng test vector mẫu (nếu lộ key thật thì phải xóa khỏi git history và đổi key).
- **Semgrep báo `memset`/`memcmp`:** đổi sang `OPENSSL_cleanse` / `CRYPTO_memcmp`.
- **ASan/LSan báo leak:** dùng RAII (`std::unique_ptr` với custom deleter như mẫu [test_db_schema.cpp](../../project_02_test/test_db_schema.cpp)) cho `sqlite3`, `EVP_CIPHER_CTX`, `EVP_PKEY`.
- **Thêm gói hệ thống mới (`apt`):** thêm tên gói `-dev` vào bước `Install Dependencies` của job `build-test-sast` trong [security-ci.yml](../../.github/workflows/security-ci.yml).
