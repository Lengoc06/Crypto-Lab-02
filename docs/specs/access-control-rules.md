# Access Control & Sharing Rules — Crypto-Lab-02

## 1. Ma trận phân quyền (RBAC / Ownership)
- **Chủ sở hữu (Owner):** Xem danh sách, tải, xóa ghi chú; tạo và hủy (revoke) link chia sẻ của chính mình.
- **Người nhận hợp lệ (Recipient):** Chỉ được `GET /shares/{share_token}` khi thỏa mọi điều kiện metadata. Không được xóa hay revoke.
- **User khác / Chưa đăng nhập:** Bị chặn `403 Forbidden` (chống IDOR) trên mọi endpoint `/notes/{id}`.

## 2. Quy tắc xác thực URL tạm thời (Thứ tự kiểm tra bắt buộc)
Khi nhận `GET /shares/{share_token}`, server kiểm tra theo đúng thứ tự:
1. `share_token` có tồn tại trong DB không? (So sánh constant-time hoặc tra cứu hash SHA-256 của token). Nếu không -> `404`.
2. `revoked_at` có giá trị? -> Trả `410 Gone`.
3. `current_utc_timestamp >= expires_at`? -> Trả `410 Gone`.
4. Nếu `require_auth == true`: Kiểm tra JWT hợp lệ (và nếu có `recipient_username`, kiểm tra `jwt.username == recipient_username`). Sai -> `401` hoặc `403`.
5. Nếu `max_views > 0`: Thực hiện **atomic decrement / update** trong SQLite:
   `UPDATE share_links SET access_count = access_count + 1 WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ? AND (max_access_count IS NULL OR access_count < max_access_count);`
   Nếu số dòng ảnh hưởng (`changes == 0`) -> Trả `410 Gone` (chống race condition khi 2 request gửi cùng lúc).

## 3. Tự động dọn dữ liệu hết hạn
- Chạy một background thread (hoặc kiểm tra định kỳ mỗi 60 giây) xóa các bản ghi `share_links` đã hết hạn, hết lượt hoặc bị thu hồi. Sau khi xóa, link trả `404`.
- Khi chủ sở hữu xóa ghi chú (`DELETE /notes/{id}`), dùng `ON DELETE CASCADE` để xóa ngay toàn bộ link chia sẻ liên quan.