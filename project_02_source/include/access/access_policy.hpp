#pragma once

#include "access/access_types.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace crypto_lab02::access {

class AccessPolicy {
public:
    static bool equals_ascii_case_insensitive(const std::string& lhs,
                                              const std::string& rhs);

    static AccessStatus check_note_ownership(const ActorContext& actor,
                                             const std::string& note_owner_id);

    static AccessStatus check_share_ownership(const ActorContext& actor,
                                              const ShareRecord& share);

    static ShareType resolve_share_type(const CreateShareRequest& request);

    static AccessStatus validate_create_request(const ActorContext& actor,
                                                const CreateShareRequest& request,
                                                std::string* error_out = nullptr);

    static AccessStatus evaluate_share_access_pre_consume(
        const std::optional<ShareRecord>& share,
        const ActorContext& actor,
        std::int64_t now_utc,
        std::string* error_out = nullptr);

    static bool is_share_expired_or_exhausted(const ShareRecord& share,
                                              std::int64_t now_utc);
};

}  // namespace crypto_lab02::access
