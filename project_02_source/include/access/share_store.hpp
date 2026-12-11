#pragma once

#include "access/access_types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace crypto_lab02::access {

enum class AtomicConsumeStatus {
    Consumed,
    NotFound,
    Revoked,
    Expired,
    LimitReached,
};

struct AtomicConsumeOutcome {
    AtomicConsumeStatus status = AtomicConsumeStatus::NotFound;
    std::optional<ShareRecord> record;
};

class IShareStore {
public:
    virtual ~IShareStore() = default;

    virtual bool insert_share(const ShareRecord& record) = 0;
    virtual std::optional<ShareRecord> find_by_token_hash(
        const std::string& token_hash) const = 0;
    virtual std::optional<ShareRecord> find_by_id(
        const std::string& share_id) const = 0;
    virtual std::vector<ShareRecord> list_by_note_id(
        const std::string& note_id) const = 0;

    virtual AtomicConsumeOutcome atomic_consume_by_token_hash(
        const std::string& token_hash,
        std::int64_t now_utc) = 0;

    virtual bool revoke_by_id(const std::string& share_id,
                              std::int64_t revoked_at_utc) = 0;
    virtual bool revoke_by_token_hash(const std::string& token_hash,
                                      std::int64_t revoked_at_utc) = 0;
    virtual std::size_t delete_by_note_id(const std::string& note_id) = 0;
    virtual CleanupStats delete_expired_or_exhausted(std::int64_t now_utc) = 0;
};

}  // namespace crypto_lab02::access
