# Crypto-Lab-02: Secure Note Sharing Application (C++ / CMake)

## Phân công & Nhánh làm việc
Không push trực tiếp vào `main`. Mỗi thành viên làm trên nhánh riêng và mở Pull Request:
- **Nguyên Ngọc** (Client App & Lead): `feature/client-app`
- **Minh Ngọc** (Crypto Core): `feature/crypto-core`
- **Giang** (Server, Auth & CI): `feature/server-auth`
- **Kiên** (Access Control & Sharing): `feature/access-control`

## Build nhanh
```bash
cmake -S . -B build
cmake --build build
./build/crypto_app
```
