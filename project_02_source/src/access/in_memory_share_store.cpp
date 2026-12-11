#include "access/in_memory_share_store.hpp"

#include "access/access_policy.hpp"

#include <algorithm>
#include <unordered_set>

namespace crypto_lab02::access {

bool InMemoryShareStore::insert_share(const ShareRecord& record) {
    if (record.id.empty() || record.token_hash.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (by_token_hash_.find(record.token_hash) != by_token_hash_.end() ||
        id_to_token_hash_.find(record.id) != id_to_token_hash_.end()) {
        return false;
    }

    by_token_hash_.emplace(record.token_hash, record);
    id_to_token_hash_.emplace(record.id, record.token_hash);
    return true;
}

std::optional<ShareRecord> InMemoryShareStore::find_by_token_hash(
    const std::string& token_hash) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = by_token_hash_.find(token_hash);
    if (it == by_token_hash_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<ShareRecord> InMemoryShareStore::find_by_id(
    const std::string& share_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto id_it = id_to_token_hash_.find(share_id);
    if (id_it == id_to_token_hash_.end()) {
        return std::nullopt;
    }
    const auto rec_it = by_token_hash_.find(id_it->second);
    if (rec_it == by_token_hash_.end()) {
        return std::nullopt;
    }
    return rec_it->second;
}

std::vector<ShareRecord> InMemoryShareStore::list_by_note_id(
    const std::string& note_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ShareRecord> out;
    for (const auto& entry : by_token_hash_) {
        if (entry.second.note_id == note_id) {
            out.push_back(entry.second);
        }
    }
    std::sort(out.begin(), out.end(), [](const ShareRecord& a, const ShareRecord& b) {
        if (a.created_at != b.created_at) {
            return a.created_at < b.created_at;
        }
        return a.id < b.id;
    });
    return out;
}

AtomicConsumeOutcome InMemoryShareStore::atomic_consume_by_token_hash(
    const std::string& token_hash,
    std::int64_t now_utc) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = by_token_hash_.find(token_hash);
    if (it == by_token_hash_.end()) {
        return {AtomicConsumeStatus::NotFound, std::nullopt};
    }

    ShareRecord& rec = it->second;
    if (rec.revoked_at.has_value()) {
        return {AtomicConsumeStatus::Revoked, std::nullopt};
    }
    if (now_utc >= rec.expires_at) {
        return {AtomicConsumeStatus::Expired, std::nullopt};
    }
    if (rec.max_access_count.has_value() &&
        rec.access_count >= *rec.max_access_count) {
        return {AtomicConsumeStatus::LimitReached, std::nullopt};
    }

    ++rec.access_count;
    return {AtomicConsumeStatus::Consumed, rec};
}

bool InMemoryShareStore::revoke_by_id(const std::string& share_id,
                                      std::int64_t revoked_at_utc) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto id_it = id_to_token_hash_.find(share_id);
    if (id_it == id_to_token_hash_.end()) {
        return false;
    }
    const auto rec_it = by_token_hash_.find(id_it->second);
    if (rec_it == by_token_hash_.end()) {
        return false;
    }
    if (!rec_it->second.revoked_at.has_value()) {
        rec_it->second.revoked_at = revoked_at_utc;
    }
    return true;
}

bool InMemoryShareStore::revoke_by_token_hash(const std::string& token_hash,
                                              std::int64_t revoked_at_utc) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto rec_it = by_token_hash_.find(token_hash);
    if (rec_it == by_token_hash_.end()) {
        return false;
    }
    if (!rec_it->second.revoked_at.has_value()) {
        rec_it->second.revoked_at = revoked_at_utc;
    }
    return true;
}

std::size_t InMemoryShareStore::delete_by_note_id(const std::string& note_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t removed = 0;
    for (auto it = by_token_hash_.begin(); it != by_token_hash_.end();) {
        if (it->second.note_id == note_id) {
            id_to_token_hash_.erase(it->second.id);
            it = by_token_hash_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

CleanupStats InMemoryShareStore::delete_expired_or_exhausted(
    std::int64_t now_utc) {
    std::lock_guard<std::mutex> lock(mutex_);
    CleanupStats stats;
    std::unordered_set<std::string> seen_note_ids;

    for (auto it = by_token_hash_.begin(); it != by_token_hash_.end();) {
        if (AccessPolicy::is_share_expired_or_exhausted(it->second, now_utc)) {
            if (it->second.auto_delete_note_on_expire &&
                seen_note_ids.insert(it->second.note_id).second) {
                stats.note_ids_to_delete.push_back(it->second.note_id);
            }
            id_to_token_hash_.erase(it->second.id);
            it = by_token_hash_.erase(it);
            ++stats.removed_shares;
        } else {
            ++it;
        }
    }
    return stats;
}

}  // namespace crypto_lab02::access
