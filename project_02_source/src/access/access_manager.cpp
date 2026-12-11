#include "access/access_manager.hpp"

#include "access/access_policy.hpp"

#include <chrono>
#include <utility>

namespace crypto_lab02::access {

std::int64_t AccessManager::system_utc_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

AccessManager::AccessManager(IShareStore& store,
                             const ITokenProvider& token_provider,
                             ClockFn clock,
                             std::string share_base_path)
    : store_(store),
      token_provider_(token_provider),
      clock_(clock ? std::move(clock) : ClockFn(system_utc_now)),
      share_base_path_(std::move(share_base_path)) {}

AccessStatus AccessManager::authorize_note_owner(
    const ActorContext& actor,
    const std::string& note_owner_id) const {
    return AccessPolicy::check_note_ownership(actor, note_owner_id);
}

CreateShareResult AccessManager::create_share(const ActorContext& actor,
                                              const CreateShareRequest& request) {
    CreateShareResult result;
    std::string err;
    const AccessStatus valid = AccessPolicy::validate_create_request(actor, request, &err);
    if (valid != AccessStatus::Ok) {
        result.status = valid;
        result.error_message = err;
        return result;
    }

    const std::optional<std::string> share_id = token_provider_.generate_uuid_v4();
    const std::optional<std::string> raw_token = token_provider_.generate_share_token();
    if (!share_id.has_value() || !raw_token.has_value()) {
        result.status = AccessStatus::InternalError;
        result.error_message = "Failed to generate share credentials";
        return result;
    }

    const std::optional<std::string> token_hash = token_provider_.sha256_hex(*raw_token);
    if (!token_hash.has_value() || token_hash->size() != SHA256_HEX_LENGTH) {
        result.status = AccessStatus::InternalError;
        result.error_message = "Failed to hash share token";
        return result;
    }

    const std::int64_t now_utc = clock_();
    const std::int64_t expires_at = now_utc + request.expires_in_seconds;

    ShareRecord record;
    record.id = *share_id;
    record.note_id = request.note_id;
    record.created_by = actor.user_id;
    record.token_hash = *token_hash;
    record.share_type = AccessPolicy::resolve_share_type(request);
    record.require_auth = request.require_auth;
    record.recipient_user_id = request.recipient_user_id;
    record.recipient_username = request.recipient_username;
    if (request.max_views > 0) {
        record.max_access_count = request.max_views;
    }
    record.access_count = 0;
    record.expires_at = expires_at;
    record.auto_delete_note_on_expire = request.auto_delete_note_on_expire;
    record.e2ee = request.e2ee;
    record.created_at = now_utc;

    if (!store_.insert_share(record)) {
        result.status = AccessStatus::InternalError;
        result.error_message = "Failed to persist share link";
        return result;
    }

    result.status = AccessStatus::Created;
    result.share_id = record.id;
    result.raw_token = *raw_token;
    result.share_url = build_share_url(*raw_token, share_base_path_);
    result.expires_at = expires_at;
    return result;
}

AccessShareResult AccessManager::access_share(const std::string& raw_token,
                                              const ActorContext& actor) {
    AccessShareResult result;
    if (!is_valid_token_format(raw_token)) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    const std::optional<std::string> token_hash = token_provider_.sha256_hex(raw_token);
    if (!token_hash.has_value()) {
        result.status = AccessStatus::InternalError;
        result.error_message = "Failed to hash share token";
        return result;
    }

    std::optional<ShareRecord> found = store_.find_by_token_hash(*token_hash);
    if (found.has_value() &&
        !token_provider_.constant_time_equals(found->token_hash, *token_hash)) {
        found.reset();
    }

    const std::int64_t now_utc = clock_();
    std::string err;
    const AccessStatus pre_status =
        AccessPolicy::evaluate_share_access_pre_consume(found, actor, now_utc, &err);
    if (pre_status != AccessStatus::Ok) {
        result.status = pre_status;
        result.error_message = err;
        return result;
    }

    const AtomicConsumeOutcome outcome =
        store_.atomic_consume_by_token_hash(*token_hash, now_utc);
    switch (outcome.status) {
        case AtomicConsumeStatus::Consumed:
            result.status = AccessStatus::Ok;
            result.share = outcome.record;
            return result;
        case AtomicConsumeStatus::NotFound:
            result.status = AccessStatus::NotFound;
            result.error_message = "Share link not found";
            return result;
        case AtomicConsumeStatus::Revoked:
            result.status = AccessStatus::Gone;
            result.error_message = "Share link has been revoked";
            return result;
        case AtomicConsumeStatus::Expired:
            result.status = AccessStatus::Gone;
            result.error_message = "Share link has expired";
            return result;
        case AtomicConsumeStatus::LimitReached:
            result.status = AccessStatus::Gone;
            result.error_message = "Share link view limit reached";
            return result;
    }

    result.status = AccessStatus::InternalError;
    result.error_message = "Unexpected share consume outcome";
    return result;
}

RevokeShareResult AccessManager::revoke_share_by_id(const ActorContext& actor,
                                                    const std::string& share_id) {
    RevokeShareResult result;
    if (!actor.authenticated || actor.user_id.empty()) {
        result.status = AccessStatus::Unauthorized;
        result.error_message = "Authentication required";
        return result;
    }
    if (share_id.empty()) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    const std::optional<ShareRecord> found = store_.find_by_id(share_id);
    if (!found.has_value()) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    const AccessStatus ownership = AccessPolicy::check_share_ownership(actor, *found);
    if (ownership != AccessStatus::Ok) {
        result.status = ownership;
        result.error_message = "Only the share owner can revoke this link";
        return result;
    }

    if (!store_.revoke_by_id(share_id, clock_())) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    result.status = AccessStatus::NoContent;
    return result;
}

RevokeShareResult AccessManager::revoke_share_by_token(const ActorContext& actor,
                                                       const std::string& raw_token) {
    RevokeShareResult result;
    if (!actor.authenticated || actor.user_id.empty()) {
        result.status = AccessStatus::Unauthorized;
        result.error_message = "Authentication required";
        return result;
    }
    if (!is_valid_token_format(raw_token)) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    const std::optional<std::string> token_hash = token_provider_.sha256_hex(raw_token);
    if (!token_hash.has_value()) {
        result.status = AccessStatus::InternalError;
        result.error_message = "Failed to hash share token";
        return result;
    }

    std::optional<ShareRecord> found = store_.find_by_token_hash(*token_hash);
    if (found.has_value() &&
        !token_provider_.constant_time_equals(found->token_hash, *token_hash)) {
        found.reset();
    }
    if (!found.has_value()) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    const AccessStatus ownership = AccessPolicy::check_share_ownership(actor, *found);
    if (ownership != AccessStatus::Ok) {
        result.status = ownership;
        result.error_message = "Only the share owner can revoke this link";
        return result;
    }

    if (!store_.revoke_by_token_hash(*token_hash, clock_())) {
        result.status = AccessStatus::NotFound;
        result.error_message = "Share link not found";
        return result;
    }

    result.status = AccessStatus::NoContent;
    return result;
}

ListSharesResult AccessManager::list_note_shares(
    const ActorContext& actor,
    const std::string& note_id,
    const std::string& note_owner_id) const {
    ListSharesResult result;
    const AccessStatus owner_status =
        AccessPolicy::check_note_ownership(actor, note_owner_id);
    if (owner_status != AccessStatus::Ok) {
        result.status = owner_status;
        result.error_message = owner_status == AccessStatus::Unauthorized
                                   ? "Authentication required"
                                   : "Only the note owner can list shares";
        return result;
    }
    if (note_id.empty()) {
        result.status = AccessStatus::BadRequest;
        result.error_message = "note_id must not be empty";
        return result;
    }

    result.status = AccessStatus::Ok;
    result.shares = store_.list_by_note_id(note_id);
    return result;
}

CleanupStats AccessManager::cleanup_expired() {
    return store_.delete_expired_or_exhausted(clock_());
}

}  // namespace crypto_lab02::access
