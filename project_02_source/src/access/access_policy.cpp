#include "access/access_policy.hpp"

#include <cctype>

namespace crypto_lab02::access {

namespace {

void set_error(std::string* error_out, const char* message) {
    if (error_out != nullptr) {
        *error_out = message;
    }
}

}  // namespace

bool AccessPolicy::equals_ascii_case_insensitive(const std::string& lhs,
                                                 const std::string& rhs) {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        const auto ch_l = static_cast<unsigned char>(lhs[i]);
        const auto ch_r = static_cast<unsigned char>(rhs[i]);
        if (std::tolower(ch_l) != std::tolower(ch_r)) {
            return false;
        }
    }
    return true;
}

AccessStatus AccessPolicy::check_note_ownership(const ActorContext& actor,
                                                const std::string& note_owner_id) {
    if (!actor.authenticated || actor.user_id.empty()) {
        return AccessStatus::Unauthorized;
    }
    if (note_owner_id.empty() || actor.user_id != note_owner_id) {
        return AccessStatus::Forbidden;
    }
    return AccessStatus::Ok;
}

AccessStatus AccessPolicy::check_share_ownership(const ActorContext& actor,
                                                 const ShareRecord& share) {
    if (!actor.authenticated || actor.user_id.empty()) {
        return AccessStatus::Unauthorized;
    }
    if (share.created_by.empty() || actor.user_id != share.created_by) {
        return AccessStatus::Forbidden;
    }
    return AccessStatus::Ok;
}

ShareType AccessPolicy::resolve_share_type(const CreateShareRequest& request) {
    if (!request.e2ee.is_empty()) {
        return ShareType::E2eeDirect;
    }
    if (request.require_auth) {
        return ShareType::UrlAuth;
    }
    return ShareType::UrlPublic;
}

AccessStatus AccessPolicy::validate_create_request(const ActorContext& actor,
                                                   const CreateShareRequest& request,
                                                   std::string* error_out) {
    const AccessStatus owner_status = check_note_ownership(actor, request.note_owner_id);
    if (owner_status != AccessStatus::Ok) {
        set_error(error_out, owner_status == AccessStatus::Unauthorized
                                 ? "Authentication required"
                                 : "Only the note owner can share this note");
        return owner_status;
    }

    if (request.note_id.empty()) {
        set_error(error_out, "note_id must not be empty");
        return AccessStatus::BadRequest;
    }

    if (request.expires_in_seconds < MIN_SHARE_TTL_SECONDS ||
        request.expires_in_seconds > MAX_SHARE_TTL_SECONDS) {
        set_error(error_out, "expires_in_seconds is out of allowed range");
        return AccessStatus::BadRequest;
    }

    if (request.max_views < 0) {
        set_error(error_out, "max_views must be >= 0");
        return AccessStatus::BadRequest;
    }

    if (request.recipient_user_id.has_value() && request.recipient_user_id->empty()) {
        set_error(error_out, "recipient_user_id cannot be empty when specified");
        return AccessStatus::BadRequest;
    }
    if (request.recipient_username.has_value() && request.recipient_username->empty()) {
        set_error(error_out, "recipient_username cannot be empty when specified");
        return AccessStatus::BadRequest;
    }

    const bool has_recipient =
        request.recipient_user_id.has_value() || request.recipient_username.has_value();
    if (has_recipient && !request.require_auth) {
        set_error(error_out, "Targeted share requires require_auth=true");
        return AccessStatus::BadRequest;
    }

    if (!request.e2ee.is_empty()) {
        if (!request.e2ee.is_complete()) {
            set_error(error_out, "Incomplete E2EE sharing metadata");
            return AccessStatus::BadRequest;
        }
        if (!request.require_auth || !has_recipient) {
            set_error(error_out, "E2EE share requires require_auth=true and a recipient");
            return AccessStatus::BadRequest;
        }
    }

    return AccessStatus::Ok;
}

AccessStatus AccessPolicy::evaluate_share_access_pre_consume(
    const std::optional<ShareRecord>& share,
    const ActorContext& actor,
    std::int64_t now_utc,
    std::string* error_out) {
    // Mandatory 5-step verification order (docs/specs/access-control-rules.md):
    // 1. Token existence
    if (!share.has_value()) {
        set_error(error_out, "Share link not found");
        return AccessStatus::NotFound;
    }

    // 2. Revocation status
    if (share->revoked_at.has_value()) {
        set_error(error_out, "Share link has been revoked");
        return AccessStatus::Gone;
    }

    // 3. Expiration timestamp
    if (now_utc >= share->expires_at) {
        set_error(error_out, "Share link has expired");
        return AccessStatus::Gone;
    }

    // 4. Authentication & recipient verification
    if (share->require_auth) {
        if (!actor.authenticated || actor.user_id.empty()) {
            set_error(error_out, "Authentication required to access this share");
            return AccessStatus::Unauthorized;
        }
        if (share->recipient_user_id.has_value() &&
            actor.user_id != *share->recipient_user_id) {
            set_error(error_out, "Forbidden: recipient user mismatch");
            return AccessStatus::Forbidden;
        }
        if (share->recipient_username.has_value() &&
            !equals_ascii_case_insensitive(actor.username, *share->recipient_username)) {
            set_error(error_out, "Forbidden: recipient username mismatch");
            return AccessStatus::Forbidden;
        }
    }

    // 5. View limit check before atomic consume
    if (share->max_access_count.has_value() &&
        share->access_count >= *share->max_access_count) {
        set_error(error_out, "Share link view limit reached");
        return AccessStatus::Gone;
    }

    return AccessStatus::Ok;
}

bool AccessPolicy::is_share_expired_or_exhausted(const ShareRecord& share,
                                                 std::int64_t now_utc) {
    if (share.revoked_at.has_value()) {
        return true;
    }
    if (now_utc >= share.expires_at) {
        return true;
    }
    if (share.max_access_count.has_value() &&
        share.access_count >= *share.max_access_count) {
        return true;
    }
    return false;
}

}  // namespace crypto_lab02::access
