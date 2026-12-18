#pragma once

#include "access/access_types.hpp"
#include "db/database.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace crypto_lab02::auth {

inline constexpr int SESSION_TTL_SECONDS = 3600;
using Clock = std::function<std::int64_t()>;

struct User {
    std::string id;
    std::string username;
    std::string public_key;
};

struct Session {
    access::ActorContext actor;
    std::string jti_hash;
};

class AuthService {
public:
    AuthService(db::Database& db, std::string pepper, std::string jwt_secret, Clock clock);
    ~AuthService();
    AuthService(const AuthService&) = delete;
    AuthService& operator=(const AuthService&) = delete;

    static bool valid_username(std::string_view username);
    static bool valid_password(std::string_view password);
    static bool valid_public_key(std::string_view encoded);

    bool register_user(std::string_view username, std::string_view password,
                       std::string_view public_key);
    std::optional<std::string> login(std::string_view username, std::string_view password);
    std::optional<Session> authenticate(std::string_view token);
    void logout(const Session& session);
    void delete_expired_sessions();
    std::optional<User> find_user(std::string_view username);

private:
    db::Database& db_;
    std::string pepper_;
    std::string jwt_secret_;
    Clock clock_;
};

}  // namespace crypto_lab02::auth
