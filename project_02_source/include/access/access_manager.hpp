#pragma once

#include "access/access_types.hpp"
#include "access/share_store.hpp"
#include "access/token_utils.hpp"

#include <cstdint>
#include <functional>
#include <string>

namespace crypto_lab02::access {

class AccessManager {
public:
    using ClockFn = std::function<std::int64_t()>;

    static std::int64_t system_utc_now();

    AccessManager(IShareStore& store,
                  const ITokenProvider& token_provider,
                  ClockFn clock = system_utc_now,
                  std::string share_base_path = "/api/v1/shares");

    AccessStatus authorize_note_owner(const ActorContext& actor,
                                      const std::string& note_owner_id) const;

    CreateShareResult create_share(const ActorContext& actor,
                                   const CreateShareRequest& request);

    AccessShareResult access_share(const std::string& raw_token,
                                   const ActorContext& actor);

    RevokeShareResult revoke_share_by_id(const ActorContext& actor,
                                         const std::string& share_id);

    RevokeShareResult revoke_share_by_token(const ActorContext& actor,
                                            const std::string& raw_token);

    ListSharesResult list_note_shares(const ActorContext& actor,
                                      const std::string& note_id,
                                      const std::string& note_owner_id) const;

    CleanupStats cleanup_expired();

private:
    IShareStore& store_;
    const ITokenProvider& token_provider_;
    ClockFn clock_;
    std::string share_base_path_;
};

}  // namespace crypto_lab02::access
