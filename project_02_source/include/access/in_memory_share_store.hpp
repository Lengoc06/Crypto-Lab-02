#pragma once

#include "access/share_store.hpp"

#include <mutex>
#include <unordered_map>

namespace crypto_lab02::access {

class InMemoryShareStore final : public IShareStore {
public:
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
    mutable std::mutex mutex_;
    std::unordered_map<std::string, ShareRecord> by_token_hash_;
    std::unordered_map<std::string, std::string> id_to_token_hash_;
};

}  // namespace crypto_lab02::access
