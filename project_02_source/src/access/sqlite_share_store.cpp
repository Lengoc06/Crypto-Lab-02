#include "access/sqlite_share_store.hpp"

#include <algorithm>
#include <limits>
#include <memory>
#include <utility>

namespace crypto_lab02::access {

namespace {

struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) const noexcept {
        if (stmt != nullptr) {
            (void)sqlite3_finalize(stmt);
        }
    }
};

using UniqueStmt = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

UniqueStmt prepare_stmt(sqlite3* db, const char* sql) {
    if (db == nullptr || sql == nullptr) {
        return nullptr;
    }
    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK) {
        if (raw != nullptr) {
            (void)sqlite3_finalize(raw);
        }
        return nullptr;
    }
    return UniqueStmt(raw);
}

bool bind_text(sqlite3_stmt* stmt, int idx, const std::string& value) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    return sqlite3_bind_text(stmt, idx, value.c_str(),
                             static_cast<int>(value.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK;
}

bool bind_optional_text(sqlite3_stmt* stmt,
                        int idx,
                        const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return sqlite3_bind_null(stmt, idx) == SQLITE_OK;
    }
    return bind_text(stmt, idx, *value);
}

bool bind_optional_int64(sqlite3_stmt* stmt,
                         int idx,
                         const std::optional<std::int64_t>& value) {
    if (!value.has_value()) {
        return sqlite3_bind_null(stmt, idx) == SQLITE_OK;
    }
    return sqlite3_bind_int64(stmt, idx, static_cast<sqlite3_int64>(*value)) == SQLITE_OK;
}

std::string read_text(sqlite3_stmt* stmt, int col) {
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) {
        return {};
    }
    const unsigned char* raw = sqlite3_column_text(stmt, col);
    const int bytes = sqlite3_column_bytes(stmt, col);
    if (raw == nullptr || bytes <= 0) {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(raw),
                       static_cast<std::size_t>(bytes));
}

std::optional<std::string> read_optional_text(sqlite3_stmt* stmt, int col) {
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) {
        return std::nullopt;
    }
    return read_text(stmt, col);
}

std::optional<std::int64_t> read_optional_int64(sqlite3_stmt* stmt, int col) {
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(sqlite3_column_int64(stmt, col));
}

std::optional<ShareRecord> read_share_row(sqlite3_stmt* stmt) {
    const std::optional<ShareType> parsed_type = parse_share_type(read_text(stmt, 4));
    if (!parsed_type.has_value()) {
        return std::nullopt;
    }

    ShareRecord rec;
    rec.id = read_text(stmt, 0);
    rec.note_id = read_text(stmt, 1);
    rec.created_by = read_text(stmt, 2);
    rec.token_hash = read_text(stmt, 3);
    rec.share_type = *parsed_type;
    rec.require_auth = sqlite3_column_int(stmt, 5) != 0;
    rec.recipient_user_id = read_optional_text(stmt, 6);
    rec.recipient_username = read_optional_text(stmt, 7);
    rec.max_access_count = read_optional_int64(stmt, 8);
    rec.access_count = static_cast<std::int64_t>(sqlite3_column_int64(stmt, 9));
    rec.expires_at = static_cast<std::int64_t>(sqlite3_column_int64(stmt, 10));
    rec.auto_delete_note_on_expire = sqlite3_column_int(stmt, 11) != 0;
    rec.revoked_at = read_optional_int64(stmt, 12);
    rec.e2ee.dh_sender_ephemeral_pub_b64 = read_optional_text(stmt, 13);
    rec.e2ee.dh_kdf_salt_b64 = read_optional_text(stmt, 14);
    rec.e2ee.wrapped_key_ciphertext_b64 = read_optional_text(stmt, 15);
    rec.e2ee.wrapped_key_iv_b64 = read_optional_text(stmt, 16);
    rec.e2ee.wrapped_key_tag_b64 = read_optional_text(stmt, 17);
    rec.created_at = static_cast<std::int64_t>(sqlite3_column_int64(stmt, 18));
    return rec;
}

class ScopedTransaction {
public:
    explicit ScopedTransaction(sqlite3* db) noexcept : db_(db) {
        if (db_ == nullptr) {
            return;
        }
        if (sqlite3_get_autocommit(db_) == 0) {
            ok_ = true;
            return;
        }
        if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) == SQLITE_OK) {
            in_tx_ = true;
            ok_ = true;
        }
    }

    ScopedTransaction(const ScopedTransaction&) = delete;
    ScopedTransaction& operator=(const ScopedTransaction&) = delete;

    ~ScopedTransaction() noexcept {
        if (in_tx_ && db_ != nullptr) {
            (void)sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }

    bool is_ok() const noexcept {
        return ok_;
    }

    bool commit() noexcept {
        if (!ok_) {
            return false;
        }
        if (!in_tx_) {
            return true;
        }
        const int rc = sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr);
        if (rc == SQLITE_OK) {
            in_tx_ = false;
            return true;
        }
        return false;
    }

private:
    sqlite3* db_ = nullptr;
    bool in_tx_ = false;
    bool ok_ = false;
};

constexpr const char* kSelectShareColumnsSql =
    "SELECT sl.id, sl.note_id, sl.created_by, sl.token_hash, sl.share_type, "
    "sl.require_auth, sl.recipient_user_id, u.username, "
    "sl.max_access_count, sl.access_count, sl.expires_at, "
    "sl.auto_delete_note_on_expire, sl.revoked_at, "
    "sl.dh_sender_ephemeral_pub_b64, sl.dh_kdf_salt_b64, "
    "sl.wrapped_key_ciphertext_b64, sl.wrapped_key_iv_b64, "
    "sl.wrapped_key_tag_b64, sl.created_at "
    "FROM share_links sl "
    "LEFT JOIN users u ON u.id = sl.recipient_user_id ";

}  // namespace

SqliteShareStore::SqliteShareStore(sqlite3* db) : db_(db), mutex_(local_mutex_) {}

SqliteShareStore::SqliteShareStore(sqlite3* db, std::mutex& connection_mutex,
                                   std::function<std::int64_t()> clock)
    : db_(db), mutex_(connection_mutex), clock_(std::move(clock)) {}

std::optional<std::string> SqliteShareStore::resolve_user_id_by_username_locked(
    const std::string& username) const {
    if (db_ == nullptr || username.empty()) {
        return std::nullopt;
    }
    const UniqueStmt stmt = prepare_stmt(db_, "SELECT id FROM users WHERE username = ?1;");
    if (!stmt || !bind_text(stmt.get(), 1, username)) {
        return std::nullopt;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return std::nullopt;
    }
    std::string user_id = read_text(stmt.get(), 0);
    if (user_id.empty()) {
        return std::nullopt;
    }
    return user_id;
}

std::optional<ShareRecord> SqliteShareStore::find_by_token_hash_locked(
    const std::string& token_hash) const {
    if (db_ == nullptr || token_hash.empty()) {
        return std::nullopt;
    }
    const std::string sql = std::string(kSelectShareColumnsSql) + "WHERE sl.token_hash = ?1;";
    const UniqueStmt stmt = prepare_stmt(db_, sql.c_str());
    if (!stmt || !bind_text(stmt.get(), 1, token_hash)) {
        return std::nullopt;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return std::nullopt;
    }
    return read_share_row(stmt.get());
}

bool SqliteShareStore::insert_share(const ShareRecord& record) {
    if (db_ == nullptr || record.id.empty() || record.token_hash.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    std::optional<std::string> effective_recipient_id = record.recipient_user_id;
    if (!effective_recipient_id.has_value() && record.recipient_username.has_value()) {
        effective_recipient_id =
            resolve_user_id_by_username_locked(*record.recipient_username);
        if (!effective_recipient_id.has_value()) {
            return false;
        }
    }

    constexpr const char* kInsertSql =
        "INSERT INTO share_links("
        "id, note_id, created_by, token_hash, share_type, require_auth, "
        "recipient_user_id, max_access_count, access_count, expires_at, "
        "auto_delete_note_on_expire, revoked_at, "
        "dh_sender_ephemeral_pub_b64, dh_kdf_salt_b64, "
        "wrapped_key_ciphertext_b64, wrapped_key_iv_b64, wrapped_key_tag_b64, "
        "created_at) "
        "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18 "
        "WHERE EXISTS (SELECT 1 FROM notes WHERE id = ?2 AND owner_id = ?3);";

    const UniqueStmt stmt = prepare_stmt(db_, kInsertSql);
    if (!stmt) {
        return false;
    }

    const std::string share_type_str = share_type_to_string(record.share_type);
    const bool bound =
        bind_text(stmt.get(), 1, record.id) &&
        bind_text(stmt.get(), 2, record.note_id) &&
        bind_text(stmt.get(), 3, record.created_by) &&
        bind_text(stmt.get(), 4, record.token_hash) &&
        bind_text(stmt.get(), 5, share_type_str) &&
        (sqlite3_bind_int(stmt.get(), 6, record.require_auth ? 1 : 0) == SQLITE_OK) &&
        bind_optional_text(stmt.get(), 7, effective_recipient_id) &&
        bind_optional_int64(stmt.get(), 8, record.max_access_count) &&
        (sqlite3_bind_int64(stmt.get(), 9, static_cast<sqlite3_int64>(record.access_count)) ==
         SQLITE_OK) &&
        (sqlite3_bind_int64(stmt.get(), 10, static_cast<sqlite3_int64>(record.expires_at)) ==
         SQLITE_OK) &&
        (sqlite3_bind_int(stmt.get(), 11, record.auto_delete_note_on_expire ? 1 : 0) ==
         SQLITE_OK) &&
        bind_optional_int64(stmt.get(), 12, record.revoked_at) &&
        bind_optional_text(stmt.get(), 13, record.e2ee.dh_sender_ephemeral_pub_b64) &&
        bind_optional_text(stmt.get(), 14, record.e2ee.dh_kdf_salt_b64) &&
        bind_optional_text(stmt.get(), 15, record.e2ee.wrapped_key_ciphertext_b64) &&
        bind_optional_text(stmt.get(), 16, record.e2ee.wrapped_key_iv_b64) &&
        bind_optional_text(stmt.get(), 17, record.e2ee.wrapped_key_tag_b64) &&
        (sqlite3_bind_int64(stmt.get(), 18, static_cast<sqlite3_int64>(record.created_at)) ==
         SQLITE_OK);

    if (!bound) {
        return false;
    }

    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

std::optional<ShareRecord> SqliteShareStore::find_by_token_hash(
    const std::string& token_hash) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return find_by_token_hash_locked(token_hash);
}

std::optional<ShareRecord> SqliteShareStore::find_by_id(
    const std::string& share_id) const {
    if (db_ == nullptr || share_id.empty()) {
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const std::string sql = std::string(kSelectShareColumnsSql) + "WHERE sl.id = ?1;";
    const UniqueStmt stmt = prepare_stmt(db_, sql.c_str());
    if (!stmt || !bind_text(stmt.get(), 1, share_id)) {
        return std::nullopt;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return std::nullopt;
    }
    return read_share_row(stmt.get());
}

std::vector<ShareRecord> SqliteShareStore::list_by_note_id(
    const std::string& note_id) const {
    std::vector<ShareRecord> out;
    if (db_ == nullptr || note_id.empty()) {
        return out;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const std::string sql = std::string(kSelectShareColumnsSql) +
                            "WHERE sl.note_id = ?1 ORDER BY sl.created_at ASC, sl.id ASC;";
    const UniqueStmt stmt = prepare_stmt(db_, sql.c_str());
    if (!stmt || !bind_text(stmt.get(), 1, note_id)) {
        return out;
    }

    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        std::optional<ShareRecord> row = read_share_row(stmt.get());
        if (row.has_value()) {
            out.push_back(std::move(*row));
        }
    }
    return out;
}

AtomicConsumeOutcome SqliteShareStore::atomic_consume_by_token_hash(
    const std::string& token_hash,
    std::int64_t now_utc) {
    if (db_ == nullptr || token_hash.empty()) {
        return {AtomicConsumeStatus::NotFound, std::nullopt};
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (clock_) {
        now_utc = std::max(now_utc, clock_());
    }

    constexpr const char* kConsumeSql =
        "UPDATE share_links "
        "SET access_count = access_count + 1 "
        "WHERE token_hash = ?1 "
        "  AND revoked_at IS NULL "
        "  AND expires_at > ?2 "
        "  AND (max_access_count IS NULL OR access_count < max_access_count);";

    const UniqueStmt stmt = prepare_stmt(db_, kConsumeSql);
    if (!stmt ||
        !bind_text(stmt.get(), 1, token_hash) ||
        sqlite3_bind_int64(stmt.get(), 2, static_cast<sqlite3_int64>(now_utc)) != SQLITE_OK) {
        return {AtomicConsumeStatus::NotFound, std::nullopt};
    }

    if (sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) == 1) {
        std::optional<ShareRecord> updated = find_by_token_hash_locked(token_hash);
        if (updated.has_value()) {
            return {AtomicConsumeStatus::Consumed, std::move(updated)};
        }
    }

    const std::optional<ShareRecord> existing = find_by_token_hash_locked(token_hash);
    if (!existing.has_value()) {
        return {AtomicConsumeStatus::NotFound, std::nullopt};
    }
    if (existing->revoked_at.has_value()) {
        return {AtomicConsumeStatus::Revoked, std::nullopt};
    }
    if (now_utc >= existing->expires_at) {
        return {AtomicConsumeStatus::Expired, std::nullopt};
    }
    if (existing->max_access_count.has_value() &&
        existing->access_count >= *existing->max_access_count) {
        return {AtomicConsumeStatus::LimitReached, std::nullopt};
    }
    return {AtomicConsumeStatus::NotFound, std::nullopt};
}

bool SqliteShareStore::revoke_by_id(const std::string& share_id,
                                    std::int64_t revoked_at_utc) {
    if (db_ == nullptr || share_id.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    constexpr const char* kRevokeSql =
        "UPDATE share_links "
        "SET revoked_at = COALESCE(revoked_at, MAX(?1, created_at)) "
        "WHERE id = ?2;";
    const UniqueStmt stmt = prepare_stmt(db_, kRevokeSql);
    if (!stmt ||
        sqlite3_bind_int64(stmt.get(), 1, static_cast<sqlite3_int64>(revoked_at_utc)) !=
            SQLITE_OK ||
        !bind_text(stmt.get(), 2, share_id)) {
        return false;
    }
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

bool SqliteShareStore::revoke_by_token_hash(const std::string& token_hash,
                                            std::int64_t revoked_at_utc) {
    if (db_ == nullptr || token_hash.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    constexpr const char* kRevokeSql =
        "UPDATE share_links "
        "SET revoked_at = COALESCE(revoked_at, MAX(?1, created_at)) "
        "WHERE token_hash = ?2;";
    const UniqueStmt stmt = prepare_stmt(db_, kRevokeSql);
    if (!stmt ||
        sqlite3_bind_int64(stmt.get(), 1, static_cast<sqlite3_int64>(revoked_at_utc)) !=
            SQLITE_OK ||
        !bind_text(stmt.get(), 2, token_hash)) {
        return false;
    }
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

std::size_t SqliteShareStore::delete_by_note_id(const std::string& note_id) {
    if (db_ == nullptr || note_id.empty()) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const UniqueStmt stmt =
        prepare_stmt(db_, "DELETE FROM share_links WHERE note_id = ?1;");
    if (!stmt || !bind_text(stmt.get(), 1, note_id)) {
        return 0;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        return 0;
    }
    const int changes = sqlite3_changes(db_);
    return changes > 0 ? static_cast<std::size_t>(changes) : 0;
}

CleanupStats SqliteShareStore::delete_expired_or_exhausted(std::int64_t now_utc) {
    CleanupStats stats;
    if (db_ == nullptr) {
        return stats;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    ScopedTransaction tx(db_);
    if (!tx.is_ok()) {
        return stats;
    }

    constexpr const char* kSelectNotesSql =
        "SELECT DISTINCT note_id FROM share_links "
        "WHERE auto_delete_note_on_expire = 1 "
        "  AND (revoked_at IS NOT NULL "
        "       OR expires_at <= ?1 "
        "       OR (max_access_count IS NOT NULL AND access_count >= max_access_count)) "
        "ORDER BY note_id ASC;";

    const UniqueStmt select_stmt = prepare_stmt(db_, kSelectNotesSql);
    if (!select_stmt ||
        sqlite3_bind_int64(select_stmt.get(), 1, static_cast<sqlite3_int64>(now_utc)) !=
            SQLITE_OK) {
        return stats;
    }

    while (sqlite3_step(select_stmt.get()) == SQLITE_ROW) {
        std::string note_id = read_text(select_stmt.get(), 0);
        if (!note_id.empty()) {
            stats.note_ids_to_delete.push_back(std::move(note_id));
        }
    }

    constexpr const char* kDeleteSql =
        "DELETE FROM share_links "
        "WHERE revoked_at IS NOT NULL "
        "   OR expires_at <= ?1 "
        "   OR (max_access_count IS NOT NULL AND access_count >= max_access_count);";

    const UniqueStmt del_stmt = prepare_stmt(db_, kDeleteSql);
    if (!del_stmt ||
        sqlite3_bind_int64(del_stmt.get(), 1, static_cast<sqlite3_int64>(now_utc)) !=
            SQLITE_OK) {
        return {};
    }

    if (sqlite3_step(del_stmt.get()) != SQLITE_DONE) {
        return {};
    }

    const int changes = sqlite3_changes(db_);
    stats.removed_shares = changes > 0 ? static_cast<std::size_t>(changes) : 0;

    if (!tx.commit()) {
        return {};
    }
    return stats;
}

}  // namespace crypto_lab02::access
