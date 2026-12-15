#pragma once

#include "access/share_store.hpp"

#include <sqlite3.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace crypto_lab02::access {

class SqliteShareStore final : public IShareStore {
public:
    explicit SqliteShareStore(sqlite3* db);
    SqliteShareStore(sqlite3* db, std::mutex& connection_mutex,
                     std::function<std::int64_t()> clock);

    SqliteShareStore(const SqliteShareStore&) = delete;
    SqliteShareStore& operator=(const SqliteShareStore&) = delete;
    SqliteShareStore(SqliteShareStore&&) = delete;
    SqliteShareStore& operator=(SqliteShareStore&&) = delete;

    ~SqliteShareStore() override = default;

    bool insert_share(const ShareRecord& record) override;
    std::optional<ShareRecord> find_by_token_hash(
        const std::string& token_hash) const override;
    std::optional<ShareRecord> find_by_id(
        const std::string& share_id) const override;
    std::vector<ShareRecord> list_by_note_id(
        const std::string& note_id) const override;

    AtomicConsumeOutcome atomic_consume_by_token_hash(
        const std::string& token_hash,
        std::int64_t now_utc) override;

    bool revoke_by_id(const std::string& share_id,
                      std::int64_t revoked_at_utc) override;
    bool revoke_by_token_hash(const std::string& token_hash,
                              std::int64_t revoked_at_utc) override;
    std::size_t delete_by_note_id(const std::string& note_id) override;
    CleanupStats delete_expired_or_exhausted(std::int64_t now_utc) override;

private:
    std::optional<ShareRecord> find_by_token_hash_locked(
        const std::string& token_hash) const;
    std::optional<std::string> resolve_user_id_by_username_locked(
        const std::string& username) const;

    sqlite3* db_ = nullptr;
    std::mutex local_mutex_;
    std::mutex& mutex_;
    std::function<std::int64_t()> clock_;
};

}  // namespace crypto_lab02::access
