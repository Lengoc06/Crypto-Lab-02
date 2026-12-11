#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace crypto_lab02::access {

inline constexpr std::size_t SHARE_TOKEN_BYTES = 32;
inline constexpr std::size_t SHA256_HEX_LENGTH = 64;
inline constexpr std::int64_t MIN_SHARE_TTL_SECONDS = 1;
inline constexpr std::int64_t MAX_SHARE_TTL_SECONDS = 30LL * 24 * 3600;
inline constexpr std::int64_t DEFAULT_CLEANUP_INTERVAL_SECONDS = 60;

enum class ShareType {
    UrlPublic,
    UrlAuth,
    E2eeDirect,
};

inline std::string share_type_to_string(ShareType share_type) {
    switch (share_type) {
        case ShareType::UrlPublic:
            return "url_public";
        case ShareType::UrlAuth:
            return "url_auth";
        case ShareType::E2eeDirect:
            return "e2ee_direct";
    }
    return "url_public";
}

inline std::optional<ShareType> parse_share_type(const std::string& value) {
    if (value == "url_public") {
        return ShareType::UrlPublic;
    }
    if (value == "url_auth") {
        return ShareType::UrlAuth;
    }
    if (value == "e2ee_direct") {
        return ShareType::E2eeDirect;
    }
    return std::nullopt;
}

enum class AccessStatus : int {
    Ok = 200,
    Created = 201,
    NoContent = 204,
    BadRequest = 400,
    Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    Gone = 410,
    InternalError = 500,
};

struct ActorContext {
    bool authenticated = false;
    std::string user_id;
    std::string username;
};

struct E2eeMetadata {
    std::optional<std::string> dh_sender_ephemeral_pub_b64;
    std::optional<std::string> dh_kdf_salt_b64;
    std::optional<std::string> wrapped_key_ciphertext_b64;
    std::optional<std::string> wrapped_key_iv_b64;
    std::optional<std::string> wrapped_key_tag_b64;

    bool is_empty() const {
        return !dh_sender_ephemeral_pub_b64.has_value() &&
               !dh_kdf_salt_b64.has_value() &&
               !wrapped_key_ciphertext_b64.has_value() &&
               !wrapped_key_iv_b64.has_value() &&
               !wrapped_key_tag_b64.has_value();
    }

    bool is_complete() const {
        return dh_sender_ephemeral_pub_b64.has_value() && !dh_sender_ephemeral_pub_b64->empty() &&
               dh_kdf_salt_b64.has_value() && !dh_kdf_salt_b64->empty() &&
               wrapped_key_ciphertext_b64.has_value() && !wrapped_key_ciphertext_b64->empty() &&
               wrapped_key_iv_b64.has_value() && !wrapped_key_iv_b64->empty() &&
               wrapped_key_tag_b64.has_value() && !wrapped_key_tag_b64->empty();
    }
};

struct ShareRecord {
    std::string id;
    std::string note_id;
    std::string created_by;
    std::string token_hash;
    ShareType share_type = ShareType::UrlPublic;
    bool require_auth = false;
    std::optional<std::string> recipient_user_id;
    std::optional<std::string> recipient_username;
    std::optional<std::int64_t> max_access_count;
    std::int64_t access_count = 0;
    std::int64_t expires_at = 0;
    bool auto_delete_note_on_expire = false;
    std::optional<std::int64_t> revoked_at;
    E2eeMetadata e2ee;
    std::int64_t created_at = 0;
};

struct CreateShareRequest {
    std::string note_id;
    std::string note_owner_id;
    std::int64_t expires_in_seconds = 0;
    std::int64_t max_views = 0;
    bool require_auth = false;
    std::optional<std::string> recipient_user_id;
    std::optional<std::string> recipient_username;
    bool auto_delete_note_on_expire = false;
    E2eeMetadata e2ee;
};

struct CreateShareResult {
    AccessStatus status = AccessStatus::InternalError;
    std::string error_message;
    std::string share_id;
    std::string raw_token;
    std::string share_url;
    std::int64_t expires_at = 0;
};

struct AccessShareResult {
    AccessStatus status = AccessStatus::InternalError;
    std::string error_message;
    std::optional<ShareRecord> share;
};

struct RevokeShareResult {
    AccessStatus status = AccessStatus::InternalError;
    std::string error_message;
};

struct ListSharesResult {
    AccessStatus status = AccessStatus::InternalError;
    std::string error_message;
    std::vector<ShareRecord> shares;
};

struct CleanupStats {
    std::size_t removed_shares = 0;
    std::vector<std::string> note_ids_to_delete;
};

}  // namespace crypto_lab02::access
