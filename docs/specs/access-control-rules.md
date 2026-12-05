# Access Control & Sharing Rules — Crypto-Lab-02

## 1. Ma trận phân quyền (RBAC / Ownership)
- **Chủ sở hữu (Owner):** Xem danh sách, tải, xóa ghi chú; tạo và hủy (revoke) link chia sẻ của chính mình.
- **Người nhận hợp lệ (Recipient):** Chỉ được `GET /shares/{share_token}` khi thỏa mọi điều kiện metadata. Không được xóa hay revoke.
- **User khác / Chưa đăng nhập:** Bị chặn `403 Forbidden` (chống IDOR) trên mọi endpoint `/notes/{id}`.

## 2. Quy tắc xác thực URL tạm thời (Thứ tự kiểm tra bắt buộc)
Khi nhận `GET /shares/{share_token}`, server kiểm tra theo đúng thứ tự:
1. `share_token` có tồn tại trong DB không? (So sánh constant-time hoặc tra cứu hash SHA-256 của token). Nếu không -> `404`.
2. `is_revoked == true`? -> Trả `410 Gone`.
3. `current_utc_timestamp > expires_at`? -> Đánh dấu hết hạn, trả `410 Gone`.
4. Nếu `require_auth == true`: Kiểm tra JWT hợp lệ (và nếu có `recipient_username`, kiểm tra `jwt.username == recipient_username`). Sai -> `401` hoặc `403`.
5. Nếu `max_views > 0`: Thực hiện **atomic decrement / update** trong SQLite:
   `UPDATE shares SET current_views = current_views + 1 WHERE token_hash = ? AND current_views < max_views;`
   Nếu số dòng ảnh hưởng (`changes == 0`) -> Trả `410 Gone` (chống race condition khi 2 request gửi cùng lúc).

## 3. Tự động dọn dữ liệu hết hạn
- Chạy một background thread (hoặc kiểm tra định kỳ mỗi 60 giây) xóa các bản ghi `shares` đã hết hạn hoặc vượt lượt xem khỏi DB.
- Khi chủ sở hữu xóa ghi chú (`DELETE /notes/{id}`), dùng `ON DELETE CASCADE` để xóa ngay toàn bộ link chia sẻ liên quan.