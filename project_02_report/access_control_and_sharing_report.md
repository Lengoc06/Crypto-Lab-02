# Báo cáo Phân hệ Kiểm soát Truy cập & Chia sẻ (Access Control & Sharing Engine)

**Dự án:** Crypto-Lab-02 — Ứng dụng Chia sẻ Ghi chú Bảo mật (Zero-Knowledge & E2EE)  
**Thành viên phụ trách:** Kiên (`feature/access-control`)  
**Phạm vi:** Thiết kế & cài đặt cơ chế tạo URL tạm thời, xác thực và kiểm soát lượt truy cập, thu hồi liên kết (revoke), tự động dọn dẹp dữ liệu hết hạn, kiểm thử đơn vị/tích hợp SQLite và đề xuất cải tiến tương lai.

---

## 1. Tổng quan Phân hệ & Kiến trúc Phân lớp

Trong kiến trúc **Zero-Knowledge Server** của Crypto-Lab-02, máy chủ tuyệt đối không lưu trữ nội dung ghi chú dạng bản rõ (plaintext) hay khóa giải mã dữ liệu (`DEK`) dạng thô. Phân hệ **Access Control & Sharing Engine** (`namespace crypto_lab02::access`) chịu trách nhiệm đảm bảo chỉ đúng chủ sở hữu hoặc đúng người nhận được ủy quyền mới có thể quản lý và truy xuất bản mã (`ciphertext`) của ghi chú trong đúng khoảng thời gian và số lượt cho phép.

Phân hệ được thiết kế theo mô hình **tách lớp rõ ràng (Clean Layering)** để tách biệt hoàn toàn nghiệp vụ kiểm soát truy cập khỏi lớp lưu trữ dữ liệu:

| Lớp / Thành phần | Tệp mã nguồn | Vai trò chính |
| :--- | :--- | :--- |
| **DTO & Hằng số** | [`access_types.hpp`](../project_02_source/include/access/access_types.hpp) | Định nghĩa `ShareType` (`url_public`, `url_auth`, `e2ee_direct`), `AccessStatus` (mã HTTP `200/201/204/400/401/403/404/410`), `ActorContext`, `E2eeMetadata`, `ShareRecord`, `CreateShareRequest` và `CleanupStats`. |
| **Tiện ích Token & Mật mã** | [`token_utils.hpp`](../project_02_source/include/access/token_utils.hpp), [`token_utils_common.cpp`](../project_02_source/src/access/token_utils_common.cpp), [`token_utils.cpp`](../project_02_source/src/access/token_utils.cpp) | Sinh `raw_token` ngẫu nhiên mật mã (`RAND_bytes`), mã hóa `Base64URL` không padding, sinh `UUIDv4`, băm `SHA-256` (`EVP_sha256`), so sánh constant-time (`CRYPTO_memcmp`), xóa vùng nhớ nhạy cảm (`OPENSSL_cleanse`). |
| **Chính sách Phân quyền** | [`access_policy.hpp`](../project_02_source/include/access/access_policy.hpp), [`access_policy.cpp`](../project_02_source/src/access/access_policy.cpp) | Kiểm tra quyền sở hữu (chống IDOR), hợp lệ hóa tham số tạo liên kết, thực thi **thứ tự kiểm tra 5 bước** khi truy cập liên kết chia sẻ. |
| **Giao diện Lưu trữ** | [`share_store.hpp`](../project_02_source/include/access/share_store.hpp) | Giao diện trừu tượng `IShareStore` cho phép thay thế linh hoạt giữa tầng lưu trữ bộ nhớ và SQLite3. |
| **Lưu trữ SQLite3** | [`sqlite_share_store.hpp`](../project_02_source/include/access/sqlite_share_store.hpp), [`sqlite_share_store.cpp`](../project_02_source/src/access/sqlite_share_store.cpp) | Cài đặt `SqliteShareStore` thao tác trực tiếp trên bảng `share_links` ([`schema.sql`](../project_02_source/sql/schema.sql)) bằng **Prepared Statements** (`sqlite3_prepare_v2`, `sqlite3_bind_*`) và cập nhật nguyên tử chống race condition. |
| **Lưu trữ In-Memory** | [`in_memory_share_store.hpp`](../project_02_source/include/access/in_memory_share_store.hpp), [`in_memory_share_store.cpp`](../project_02_source/src/access/in_memory_share_store.cpp) | Cài đặt `InMemoryShareStore` an toàn đa luồng (`std::mutex`) phục vụ kiểm thử đơn vị độc lập. |
| **Điều phối Nghiệp vụ** | [`access_manager.hpp`](../project_02_source/include/access/access_manager.hpp), [`access_manager.cpp`](../project_02_source/src/access/access_manager.cpp) | Điều phối toàn bộ vòng đời chia sẻ: tạo link, truy cập link, thu hồi theo ID hoặc token, liệt kê link của ghi chú và dọn dẹp dữ liệu hết hạn. |
| **Luồng Nền Dọn dẹp** | [`share_cleanup_scheduler.hpp`](../project_02_source/include/access/share_cleanup_scheduler.hpp), [`share_cleanup_scheduler.cpp`](../project_02_source/src/access/share_cleanup_scheduler.cpp) | Luồng nền `ShareCleanupScheduler` chạy định kỳ (mặc định `60s`), dừng an toàn qua `std::condition_variable` và destructor `noexcept`. |
| **Bộ Kiểm thử** | [`test_access_control.cpp`](../project_02_test/test_access_control.cpp) | Kiểm thử toàn diện cho cả `InMemoryShareStore` và `SqliteShareStore` trên SQLite `:memory:`. |

---

## 2. Thiết kế Kiểm soát Truy cập & Cơ chế Tạo URL Tạm thời

### 2.1 Ma trận Phân quyền (RBAC / Ownership) & Chống IDOR

Mọi thao tác quản trị trên ghi chú và liên kết chia sẻ đều đi qua kiểm tra quyền sở hữu (`AccessPolicy::check_note_ownership`, `AccessPolicy::check_share_ownership`):

| Chủ thể (`ActorContext`) | Tạo / Liệt kê / Thu hồi share của ghi chú mình | Tạo / Liệt kê / Thu hồi share của người khác | Truy cập `url_public` | Truy cập `url_auth` / `e2ee_direct` |
| :--- | :---: | :---: | :---: | :---: |
| **Chưa đăng nhập (`authenticated = false`)** | `401 Unauthorized` | `401 Unauthorized` | Hợp lệ nếu qua 5 bước kiểm tra | `401 Unauthorized` |
| **Chủ sở hữu (`actor.user_id == owner_id`)** | `200 / 201 / 204` | — | Hợp lệ | Chỉ hợp lệ nếu đúng người nhận (hoặc không chỉ định `recipient`) |
| **User khác (`actor.user_id != owner_id`)** | — | `403 Forbidden` | Hợp lệ | `403 Forbidden` nếu sai `recipient_user_id` / `recipient_username` |

**Biện pháp chống IDOR (Insecure Direct Object Reference):**
- Toàn bộ định danh (`id` của `users`, `notes`, `share_links`) sử dụng chuỗi **UUIDv4** 128-bit sinh từ `RAND_bytes` thay vì số nguyên tự tăng (`1, 2, 3...`), ngăn chặn tấn công dò quét tuần tự tài nguyên.
- Ngay cả khi kẻ tấn công biết `note_id` hoặc `share_id`, hệ thống luôn kiểm tra `actor.user_id == note_owner_id` (khi tạo/liệt kê) và `actor.user_id == share.created_by` (khi thu hồi) trước khi thực thi.

### 2.2 Sinh & Bảo vệ Token URL Tạm thời

1. **Độ ngẫu nhiên cao (CSPRNG):** `raw_token` gồm `SHARE_TOKEN_BYTES = 32` byte (256-bit entropy) sinh từ `RAND_bytes` của OpenSSL 3, mã hóa bằng `Base64URL` không padding (`[A-Za-z0-9_-]`, độ dài 43 ký tự), đảm bảo không thể đoán trước (`2^256` không gian mẫu).
2. **Không lưu token gốc ở Server:** `AccessManager::create_share` chỉ trả `raw_token` và `share_url` (`/api/v1/shares/<raw_token>`) một lần duy nhất cho chủ sở hữu khi tạo; trong cơ sở dữ liệu (bảng `share_links.token_hash`), máy chủ chỉ lưu chuỗi hex 64 ký tự `SHA-256(raw_token)`. Nếu tệp `.sqlite` bị rò rỉ, kẻ tấn công không thể khôi phục các URL chia sẻ đang hoạt động.
3. **Bảo vệ khóa giải mã ở Client (URL Fragment):** Khi tạo liên kết chia sẻ URL công khai hoặc có xác thực, khóa giải mã `DEK` được client gắn vào phần fragment `#key=<dek_b64url>`. Theo chuẩn HTTP, trình duyệt và HTTP client không gửi phần `#fragment` lên máy chủ; hàm `strip_url_fragment()` cũng được cung cấp để loại bỏ fragment nếu cần chuẩn hóa đường dẫn.
4. **Xóa bộ nhớ nhạy cảm & So sánh hằng thời gian:** Vùng nhớ chứa byte ngẫu nhiên sinh token/UUID và digest tạm được xóa bằng `OPENSSL_cleanse()` qua `secure_wipe()`. Việc đối chiếu hash sử dụng `CRYPTO_memcmp()` để tránh rò rỉ kênh kề thời gian (timing side-channel).

### 2.3 Metadata Chia sẻ & Ba Chế độ Chia sẻ

Mỗi bản ghi `share_links` mang đầy đủ metadata kiểm soát:
- **`expires_at` (TTL):** Dấu thời gian hết hạn Unix UTC (`MIN_SHARE_TTL_SECONDS = 1` đến `MAX_SHARE_TTL_SECONDS = 30 ngày`).
- **`max_access_count` (`max_views`):** `NULL` (hoặc `0` ở request) cho phép không giới hạn lượt xem; giá trị `> 0` giới hạn số lượt truy cập tối đa.
- **`require_auth` & `recipient_user_id`:** Bắt buộc đăng nhập JWT và ràng buộc đúng tài khoản người nhận (so khớp `user_id` và kiểm tra `username` không phân biệt hoa thường khớp `COLLATE NOCASE` của SQLite).
- **`auto_delete_note_on_expire`:** Cờ đánh dấu tự động thu gom `note_id` cần xóa khi liên kết hết hạn hoặc hết lượt xem.
- **3 chế độ chia sẻ (`ShareType`):**
  - `url_public`: Bất kỳ ai có URL hợp lệ đều truy cập được trong giới hạn TTL và `max_access_count`.
  - `url_auth`: Yêu cầu JWT (`require_auth = 1`), có thể chỉ định đích danh `recipient_user_id` / `recipient_username`.
  - `e2ee_direct`: Bắt buộc `require_auth = 1`, có người nhận cụ thể và lưu kèm đủ 5 trường trao đổi khóa Diffie-Hellman bất đồng bộ (`dh_sender_ephemeral_pub_b64`, `dh_kdf_salt_b64`, `wrapped_key_ciphertext_b64`, `wrapped_key_iv_b64`, `wrapped_key_tag_b64`) tuân thủ ràng buộc `CHECK` của `schema.sql`.

---

## 3. Sơ đồ Luồng Chia sẻ & Kiểm soát Truy cập

### 3.1 Luồng Tạo URL Chia sẻ Tạm thời / E2EE

```mermaid
sequenceDiagram
    actor Owner as "Chu so huu (Owner)"
    participant Server as "HTTP Router + JWT Auth"
    participant Mgr as "AccessManager"
    participant Pol as "AccessPolicy"
    participant Tok as "OpenSslTokenProvider"
    participant DB as "SqliteShareStore (share_links)"

    Owner->>Server: "POST /api/v1/notes/{id}/shares (Bearer JWT, TTL, max_views, auth/E2EE)"
    Server->>Mgr: "create_share(actor, request)"
    Mgr->>Pol: "validate_create_request(actor, request)"
    alt "Chua dang nhap hoac khong phai owner"
        Pol-->>Mgr: "401 Unauthorized / 403 Forbidden"
        Mgr-->>Owner: "Tu choi tao link"
    else "Tham so TTL/max_views/E2EE khong hop le"
        Pol-->>Mgr: "400 Bad Request"
        Mgr-->>Owner: "Bao loi du lieu dau vao"
    else "Hop le"
        Pol-->>Mgr: "200 OK"
        Mgr->>Tok: "generate_uuid_v4() + generate_share_token(32B)"
        Tok-->>Mgr: "share_id, raw_token"
        Mgr->>Tok: "sha256_hex(raw_token)"
        Tok-->>Mgr: "token_hash (64 hex)"
        Mgr->>DB: "insert_share(ShareRecord voi token_hash, KHONG luu raw_token)"
        DB-->>Mgr: "true"
        Mgr-->>Owner: "201 Created (share_id, raw_token, share_url, expires_at)"
    end
```

### 3.2 Thứ tự Xác thực 5 Bước Khi Truy cập Liên kết (`GET /api/v1/shares/{raw_token}`)

Theo đặc tả [`access-control-rules.md`](../docs/specs/access-control-rules.md), khi nhận yêu cầu truy cập liên kết chia sẻ, `AccessManager::access_share` bắt buộc thực hiện tuần tự 5 bước kiểm tra trước khi trả bản mã, nhằm **không làm tiêu hao `access_count`** đối với các yêu cầu chưa xác thực hoặc sai người nhận:

```mermaid
flowchart TD
    Req["Nhan GET /api/v1/shares/{raw_token}"] --> Fmt{"Dinh dang Base64URL hop le?"}
    Fmt -- "Khong" --> E404["Tra 404 Not Found"]
    Fmt -- "Co" --> Hash["Tinh token_hash = SHA-256(raw_token) va tra cuu DB"]
    Hash --> S1{"Buoc 1: Ton tai trong share_links va khop CRYPTO_memcmp?"}
    S1 -- "Khong" --> E404
    S1 -- "Co" --> S2{"Buoc 2: revoked_at IS NOT NULL?"}
    S2 -- "Co" --> E410["Tra 410 Gone"]
    S2 -- "Khong" --> S3{"Buoc 3: now_utc >= expires_at?"}
    S3 -- "Co" --> E410
    S3 -- "Khong" --> S4{"Buoc 4: require_auth == true?"}
    S4 -- "Co" --> AuthCheck{"JWT hop le?"}
    AuthCheck -- "Khong" --> E401["Tra 401 Unauthorized (khong tru luot)"]
    AuthCheck -- "Co" --> RecipCheck{"Khop recipient_user_id va username?"}
    RecipCheck -- "Khong" --> E403["Tra 403 Forbidden (khong tru luot)"]
    RecipCheck -- "Co" --> S5
    S4 -- "Khong" --> S5{"Buoc 5: Atomic UPDATE trong SQLite"}
    S5 -- "sqlite3_changes == 0 (het han / revoke / vuot max_access_count)" --> E410
    S5 -- "sqlite3_changes == 1" --> E200["Tra 200 OK (ciphertext + metadata E2EE)"]
```

### 3.3 Luồng Thu hồi (Revoke), Xóa Ghi chú & Tự động Dọn dữ liệu Hết hạn

```mermaid
sequenceDiagram
    actor Owner as "Chu so huu (Owner)"
    participant Mgr as "AccessManager"
    participant DB as "SqliteShareStore (share_links)"
    participant Sched as "ShareCleanupScheduler (60s)"
    participant FileSys as "Storage / Notes Service"

    Note over Owner,DB: "Luong 1: Chu so huu huy chia se truoc han (Revoke)"
    Owner->>Mgr: "revoke_share_by_id(actor, share_id) / revoke_share_by_token"
    Mgr->>DB: "find_by_id / find_by_token_hash"
    alt "Khong phai chu so huu (created_by != actor.user_id)"
        Mgr-->>Owner: "403 Forbidden"
    else "Dung chu so huu"
        Mgr->>DB: "UPDATE share_links SET revoked_at = COALESCE(revoked_at, MAX(now, created_at))"
        DB-->>Mgr: "true (idempotent)"
        Mgr-->>Owner: "204 No Content"
    end

    Note over Owner,DB: "Luong 2: Xoa ghi chu -> Tu dong xoa moi share lien quan"
    Owner->>FileSys: "DELETE /api/v1/notes/{id}"
    FileSys->>DB: "DELETE FROM notes WHERE id = ? (ON DELETE CASCADE)"
    DB-->>FileSys: "Toan bo share_links cua note bi xoa ngay lap tuc"

    Note over Sched,FileSys: "Luong 3: Tu dong don dep dinh ky moi 60 giay"
    loop "Moi 60 giay (hoac interval cau hinh)"
        Sched->>Mgr: "cleanup_expired()"
        Mgr->>DB: "delete_expired_or_exhausted(now_utc) trong TRANSACTION"
        DB-->>Mgr: "CleanupStats { removed_shares, note_ids_to_delete }"
        Mgr-->>Sched: "CleanupStats"
        opt "Co note_ids_to_delete (auto_delete_note_on_expire = 1)"
            Sched->>FileSys: "Callback on_cleanup(stats) -> xoa ban ghi notes & tep .enc"
        end
    end
```

---

## 4. Cơ chế Bảo vệ Dữ liệu & Đồng thời

### 4.1 Chống Race Condition (TOCTOU) Khi Giới hạn Lượt Xem

Nếu kiểm tra `SELECT access_count` rồi mới chạy `UPDATE access_count = access_count + 1` ở hai truy vấn tách rời, hai yêu cầu gửi đồng thời khi `max_access_count = 1` có thể cùng đọc thấy `access_count = 0` và cả hai đều tải được tài liệu (**Time-of-Check to Time-of-Use**).

`SqliteShareStore::atomic_consume_by_token_hash` giải quyết triệt để bằng một câu lệnh **cập nhật nguyên tử duy nhất** kết hợp với khóa `mutex_` và giao dịch ghi của SQLite:

```sql
UPDATE share_links
SET access_count = access_count + 1
WHERE token_hash = ?1
  AND revoked_at IS NULL
  AND expires_at > ?2
  AND (max_access_count IS NULL OR access_count < max_access_count);
```

- Chỉ khi `sqlite3_changes(db_) == 1`, máy chủ mới coi là tiêu thụ lượt hợp lệ và trả về dữ liệu (`200 OK`).
- Nếu `sqlite3_changes(db_) == 0`, hàm truy vấn lại trạng thái hiện tại để trả chính xác nguyên nhân (`NotFound` → `404`, `Revoked` / `Expired` / `LimitReached` → `410`).
- Ở tầng DB, ràng buộc `CHECK (max_access_count IS NULL OR access_count <= max_access_count)` trong [`schema.sql`](../project_02_source/sql/schema.sql) đóng vai trò lớp phòng thủ thứ hai ngăn `access_count` vượt ngưỡng trong mọi tình huống.

### 4.2 Chống SQL Injection & Đảm bảo Toàn vẹn Kết nối SQLite

- **100% Prepared Statements:** Mọi truy vấn trong [`sqlite_share_store.cpp`](../project_02_source/src/access/sqlite_share_store.cpp) đều biên dịch bằng `sqlite3_prepare_v2` với tham số vị trí (`?1.. ?18`), gắn giá trị qua `sqlite3_bind_text(..., SQLITE_TRANSIENT)` / `sqlite3_bind_int64` / `sqlite3_bind_null`, hoàn toàn không nối chuỗi đầu vào người dùng vào câu SQL.
- **Quản lý tài nguyên bằng RAII:** Mọi `sqlite3_stmt*` được bọc trong `std::unique_ptr<sqlite3_stmt, StmtDeleter>` để tự động `sqlite3_finalize` trên mọi nhánh thoát; hàm `delete_expired_or_exhausted` dùng `ScopedTransaction` (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`) đảm bảo tính nguyên tử giữa bước thu thập `note_ids_to_delete` và bước xóa bản ghi hết hạn.
- **PRAGMA bảo mật:** Khi khởi tạo qua `crypto_lab02::db::init_database`, kết nối bật `foreign_keys = ON` (để `ON DELETE CASCADE` hoạt động), `journal_mode = WAL`, `busy_timeout = 5000` (giảm lỗi `SQLITE_BUSY` khi đa luồng) và `secure_delete = ON` (ghi đè `0` lên trang dữ liệu SQLite khi xóa bản ghi).

---

## 5. Kết quả Kiểm thử & Tuân thủ Quy trình CI

Toàn bộ bộ kiểm thử được đặt tại [`project_02_test/test_access_control.cpp`](../project_02_test/test_access_control.cpp) (đăng ký trong [`CMakeLists.txt`](../CMakeLists.txt) với target `test_access_control` / test CTest `access_control_and_sharing`), bao phủ đầy đủ các trường hợp hợp lệ và kiểm thử âm (negative tests) trên cả `InMemoryShareStore` và `SqliteShareStore` (`:memory:`):

| Nhóm kiểm thử | Kịch bản chính đã bao phủ |
| :--- | :--- |
| **Token & OpenSSL Crypto** | Độ dài token Base64URL (43 ký tự), tính duy nhất giữa các lần sinh, từ chối ký tự sai (`/`, `+`, `=`, `#`, khoảng trắng), định dạng UUIDv4 RFC 4122, vector chuẩn SHA-256 (`""` và `"abc"`), `constant_time_equals`, `secure_wipe`, `build_share_url`, `strip_url_fragment`. |
| **RBAC & Validate đầu vào** | Chặn `401` khi chưa đăng nhập, `403` khi không phải chủ sở hữu (chống IDOR), `400` khi `TTL <= 0` hoặc `> 30 ngày`, `max_views < 0`, chỉ định người nhận nhưng `require_auth = false`, hoặc metadata E2EE thiếu trường; xác nhận không lưu `raw_token` trong DB. |
| **Thứ tự kiểm tra 5 bước** | Xác nhận `404` khi token không tồn tại/sai định dạng; `410` cho link bị revoke hoặc hết hạn kể cả khi người gọi chưa đăng nhập (ưu tiên bước 2, 3 trước bước 4); `401`/`403` không làm tăng `access_count`; khớp `username` không phân biệt hoa thường; vượt `max_views` trả `410`; `max_views = 0` không giới hạn lượt. |
| **Tích hợp SQLite (`share_links`)** | Tạo đủ 3 loại `url_public`, `url_auth` (tự phân giải `recipient_username` → `recipient_user_id` và join ngược username), `e2ee_direct`; kiểm tra người nhận không tồn tại; revoke theo ID (idempotent `204`) và token; kiểm thử payload SQL Injection (`' OR '1'='1'`, `DROP TABLE`); kiểm tra `ON DELETE CASCADE` khi xóa bản ghi trong bảng `notes`. |
| **Chống Race Condition (TOCTOU)** | Phóng **16 luồng đồng thời** truy cập cùng lúc vào link `max_views = 1` và `max_views = 3` trên cả `InMemoryShareStore` lẫn `SqliteShareStore` — đảm bảo chính xác `1` (hoặc `3`) luồng nhận `200 OK`, toàn bộ luồng còn lại nhận `410 Gone` và `access_count` cuối cùng trong DB khớp tuyệt đối. |
| **Luồng dọn dẹp tự động** | Chạy `ShareCleanupScheduler` chu kỳ `15ms`, tịnh tiến đồng hồ vượt mốc `expires_at` với `auto_delete_note_on_expire = true` — xác nhận bản ghi hết hạn bị xóa khỏi DB, `note_ids_to_delete` trả đúng `note_id` cần xóa tệp, link còn hạn vẫn truy cập bình thường và `stop()` dừng luồng an toàn không rò rỉ bộ nhớ. |

**Tuân thủ kiểm tra bảo mật tự động (CI Pipeline):**
- Biên dịch cờ nghiêm ngặt (`-Wall -Wextra -Wformat=2 -Wformat-security -Werror=format-security`) và sẵn sàng chạy dưới `AddressSanitizer` + `UndefinedBehaviorSanitizer` (`-fsanitize=address,undefined`).
- Không sử dụng bất kỳ hàm cấm nào trong bộ luật Semgrep của dự án (`.github/semgrep/crypto-lab02.yml` và `p/c`): không dùng `rand()`/`srand()`, `memset`/`memcmp` thường trên dữ liệu nhạy cảm, `strcpy`/`sprintf`, `MD5`/`SHA1`, `AES-ECB`, hay `system()`/`popen()`.
- Không hardcode bí mật hay khóa mã hóa trong mã nguồn (tuân thủ `.gitleaks.toml`), không ghi `raw_token`, `token_hash` hay khóa ra `std::cout`/`std::cerr`.

---

## 6. Hạn chế Hiện tại & Đề xuất Cải tiến Tương lai

Mặc dù phân hệ đã đáp ứng đầy đủ yêu cầu bảo mật cốt lõi của Crypto-Lab-02, hệ thống vẫn có một số giới hạn khi triển khai ở quy mô thực tế và có thể mở rộng theo các hướng sau:

1. **Giới hạn tốc độ truy vấn (Rate Limiting) theo IP / Token:**
   - *Hiện trạng:* Chưa có bộ đếm giới hạn tần suất (rate limiter) cho endpoint `GET /api/v1/shares/{raw_token}`. Dù token 256-bit không thể brute-force thực tế, tin tặc vẫn có thể gửi lượng lớn request gây quá tải CPU/DB (DoS).
   - *Cải tiến:* Bổ sung thuật toán Token Bucket hoặc Sliding Window theo IP tại tầng middleware HTTP (hoặc Redis) trước khi truy vấn SHA-256 và SQLite.
2. **Bảo vệ hai lớp bằng Mật khẩu Phụ (Passphrase-Protected Shares):**
   - *Hiện trạng:* Liên kết `url_public` phụ thuộc hoàn toàn vào bí mật của URL (`#key=...`), nếu đường dẫn bị lộ qua lịch sử trình duyệt hoặc ứng dụng nhắn tin, người nhặt được link có thể xem nội dung.
   - *Cải tiến:* Cho phép người gửi đặt thêm mã PIN / Passphrase tùy chọn để dẫn xuất khóa bọc `DEK` bằng `Argon2id` tại client, kết hợp xác thực bổ sung trước khi cho phép tải ciphertext.
3. **Đồng bộ xóa tệp `.enc` tự động & Nhật ký Kiểm toán Chống Giả mạo (`audit_logs`):**
   - *Hiện trạng:* `ShareCleanupScheduler` đã trả về danh sách `note_ids_to_delete` qua callback `on_cleanup`, nhưng chưa gắn trực tiếp với module xóa tệp ciphertext `.enc` của nhánh Server/Notes và chưa ghi sự kiện (`SHARE_CREATED`, `SHARE_ACCESSED`, `SHARE_DENIED`, `SHARE_REVOKED`) vào bảng `audit_logs`.
   - *Cải tiến:* Khi ghép vào Server, truyền callback xóa an toàn bản ghi `notes` + ghi đè/xóa tệp `.enc`, đồng thời ghi nhật ký vào `audit_logs` theo chuỗi băm nối tiếp (`hash-chained log`: `entry_hash = SHA-256(prev_hash || payload)`) để phát hiện sửa đổi nhật ký.
4. **Mở rộng quy mô (Horizontal Scaling) với PostgreSQL & Redis:**
   - *Hiện trạng:* `SqliteShareStore` dùng `std::mutex` nội bộ và SQLite WAL phù hợp cho một tiến trình máy chủ đơn lẻ (single-node).
   - *Cải tiến:* Nhờ kiến trúc trừu tượng `IShareStore`, có thể bổ sung `PostgresShareStore` (dùng `UPDATE ... WHERE ... RETURNING *` trong PostgreSQL) hoặc lưu liên kết ngắn hạn trên Redis kèm TTL gốc (`EXPIRE` + Lua script nguyên tử) để chạy nhiều replica máy chủ song song.
5. **Thu hồi & Cập nhật Trạng thái Thời gian thực + Phân quyền Nâng cao:**
   - *Cải tiến:* Hỗ trợ thông báo thu hồi tức thì qua WebSocket/SSE cho phiên client đang mở, bổ sung tùy chọn giới hạn dải IP (CIDR allowlist), chế độ chỉ xem có watermark động phía client, hoặc thu hồi hàng loạt theo từng người dùng/nhóm.
