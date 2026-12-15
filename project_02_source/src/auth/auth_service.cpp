#include "auth/auth_service.hpp"

#include "access/token_utils.hpp"
#include "crypto/CryptoCore.h"
#include "crypto/password_kdf.hpp"

#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace crypto_lab02::auth {
namespace {

using crypto::CryptoCore;
using JwtTraits = jwt::traits::nlohmann_json;
constexpr auto ISSUER = "crypto-lab-02";
constexpr auto HASH_FORMAT = "$scrypt$ln=17,r=8,p=1$";

struct JwtClock {
    jwt::date time;
    jwt::date now() const { return time; }
};

jwt::date jwt_time(std::int64_t seconds) {
    return jwt::date{std::chrono::seconds(seconds)};
}

std::string new_id(const access::OpenSslTokenProvider& generator) {
    auto id = generator.generate_uuid_v4();
    if (!id) {
        throw std::runtime_error("Could not generate UUID");
    }
    return std::move(*id);
}

crypto::SecureBytes password_hash(std::string_view password, std::string_view pepper,
                                  const crypto::Bytes& salt) {
    // Bound the memory used by concurrent password derivations on this demo server.
    static std::mutex kdf_mutex;
    const std::lock_guard lock(kdf_mutex);
    crypto::SecureBytes input(32);
    std::size_t length = 0;
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, pepper.data(), pepper.size(),
                  reinterpret_cast<const unsigned char*>(password.data()), password.size(),
                  input.data(), input.size(), &length) == nullptr || length != input.size()) {
        throw std::runtime_error("Could not apply password pepper");
    }
    return crypto::derive_password_key(
        {reinterpret_cast<const char*>(input.data()), input.size()}, salt);
}

}  // namespace

AuthService::AuthService(db::Database& db, std::string pepper, std::string jwt_secret, Clock clock)
    : db_(db), pepper_(std::move(pepper)), jwt_secret_(std::move(jwt_secret)),
      clock_(std::move(clock)) {
    if (pepper_.size() < 32 || jwt_secret_.size() < 32 || pepper_ == jwt_secret_) {
        access::secure_wipe(pepper_);
        access::secure_wipe(jwt_secret_);
        throw std::invalid_argument("APP_PASSWORD_PEPPER and APP_JWT_SECRET need distinct secrets of at least 32 bytes");
    }
}

AuthService::~AuthService() {
    access::secure_wipe(pepper_);
    access::secure_wipe(jwt_secret_);
}

bool AuthService::valid_username(std::string_view username) {
    return username.size() >= 3 && username.size() <= 64 &&
           std::all_of(username.begin(), username.end(), [](char ch) {
               return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
           });
}

bool AuthService::valid_password(std::string_view password) {
    return password.size() >= 12 && password.size() <= 1024;
}

bool AuthService::valid_public_key(std::string_view encoded) {
    if (encoded.size() != 44) {
        return false;
    }
    const auto bytes = CryptoCore::base64_decode(encoded);
    if (!bytes || bytes->size() != crypto::X25519_KEY_SIZE) {
        return false;
    }
    std::array<std::uint8_t, crypto::X25519_KEY_SIZE> public_key{};
    std::copy(bytes->begin(), bytes->end(), public_key.begin());

    // X25519 derivation rejects low-order inputs that produce an all-zero secret.
    const auto probe = CryptoCore::generate_x25519_keypair();
    if (!probe) {
        throw std::runtime_error("Could not generate an X25519 validation key");
    }
    return CryptoCore::compute_x25519_shared_secret(probe->private_key, public_key).has_value();
}

bool AuthService::register_user(std::string_view username, std::string_view password,
                                std::string_view public_key) {
    const auto salt = CryptoCore::random_bytes(crypto::PASSWORD_SALT_SIZE);
    const auto hash = password_hash(password, pepper_, salt);
    const std::string saved_hash = HASH_FORMAT + CryptoCore::base64_encode(hash.data(), hash.size());
    const auto id = new_id(access::OpenSslTokenProvider{});
    const auto now = clock_();

    const std::lock_guard lock(db_.mutex());
    db::Statement insert(db_.handle(),
        "INSERT INTO users(id,username,password_hash,password_salt,dh_public_key_b64,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?) ON CONFLICT(username) DO NOTHING");
    insert.bind(1, id);
    insert.bind(2, username);
    insert.bind(3, saved_hash);
    insert.bind(4, CryptoCore::base64_encode(salt));
    insert.bind(5, public_key);
    insert.bind(6, now);
    insert.bind(7, now);
    insert.run();
    return sqlite3_changes(db_.handle()) == 1;
}

std::optional<std::string> AuthService::login(std::string_view username, std::string_view password) {
    User user;
    std::string stored_hash;
    std::string stored_salt;
    {
        const std::lock_guard lock(db_.mutex());
        db::Statement query(db_.handle(),
            "SELECT id,username,password_hash,password_salt FROM users WHERE username=?");
        query.bind(1, username);
        if (query.next()) {
            user.id = query.text(0);
            user.username = query.text(1);
            stored_hash = query.text(2);
            stored_salt = query.text(3);
        }
    }

    const auto salt = CryptoCore::base64_decode(stored_salt);
    const bool has_salt = salt && salt->size() == crypto::PASSWORD_SALT_SIZE;
    const crypto::Bytes dummy_salt(crypto::PASSWORD_SALT_SIZE);
    const auto actual = password_hash(password, pepper_, has_salt ? *salt : dummy_salt);
    if (user.id.empty() || !has_salt ||
        stored_hash.compare(0, std::char_traits<char>::length(HASH_FORMAT), HASH_FORMAT) != 0) {
        return std::nullopt;
    }
    const auto expected = CryptoCore::base64_decode_secure(
        stored_hash.substr(std::char_traits<char>::length(HASH_FORMAT)));
    if (!expected || !CryptoCore::constant_time_equals(*expected, actual)) {
        return std::nullopt;
    }

    const access::OpenSslTokenProvider generator;
    const auto jti = generator.generate_share_token();
    if (!jti) {
        throw std::runtime_error("Could not generate a session token ID");
    }
    const auto id = new_id(generator);
    const auto now = clock_();
    const auto expiry = now + SESSION_TTL_SECONDS;
    auto token = jwt::create<JwtTraits>()
        .set_type("JWT")
        .set_issuer(ISSUER)
        .set_subject(user.id)
        .set_id(*jti)
        .set_issued_at(jwt_time(now))
        .set_expires_at(jwt_time(expiry))
        .sign(jwt::algorithm::hs256{jwt_secret_});

    const std::lock_guard lock(db_.mutex());
    db::Statement insert(db_.handle(),
        "INSERT INTO user_sessions(id,user_id,jti_hash,issued_at,expires_at) VALUES(?,?,?,?,?)");
    insert.bind(1, id);
    insert.bind(2, user.id);
    insert.bind(3, CryptoCore::sha256_hex(*jti));
    insert.bind(4, now);
    insert.bind(5, expiry);
    insert.run();
    return token;
}

std::optional<Session> AuthService::authenticate(std::string_view token) {
    if (token.empty() || token.size() > 4096) {
        return std::nullopt;
    }
    const auto now = clock_();
    std::string user_id;
    std::string jti_hash;
    std::int64_t expiry = 0;
    try {
        const auto decoded = jwt::decode<JwtTraits>(std::string(token));
        jwt::verify<JwtClock, JwtTraits>({jwt_time(now)})
            .allow_algorithm(jwt::algorithm::hs256{jwt_secret_})
            .with_issuer(ISSUER)
            .verify(decoded);
        if (!decoded.has_subject() || !decoded.has_id() || !decoded.has_issued_at() ||
            !decoded.has_expires_at() || decoded.get_expires_at() <= jwt_time(now)) {
            return std::nullopt;
        }
        user_id = decoded.get_subject();
        jti_hash = CryptoCore::sha256_hex(decoded.get_id());
        expiry = std::chrono::duration_cast<std::chrono::seconds>(
            decoded.get_expires_at().time_since_epoch()).count();
    } catch (const std::exception&) {
        return std::nullopt;
    }

    const std::lock_guard lock(db_.mutex());
    db::Statement query(db_.handle(),
        "SELECT users.username FROM user_sessions JOIN users ON users.id=user_sessions.user_id "
        "WHERE jti_hash=? AND user_id=? AND expires_at=? AND revoked_at IS NULL");
    query.bind(1, jti_hash);
    query.bind(2, user_id);
    query.bind(3, expiry);
    if (!query.next()) {
        return std::nullopt;
    }
    return Session{{true, user_id, query.text(0)}, std::move(jti_hash)};
}

void AuthService::logout(const Session& session) {
    const std::lock_guard lock(db_.mutex());
    db::Statement update(db_.handle(),
        "UPDATE user_sessions SET revoked_at=MAX(issued_at,?) WHERE jti_hash=? AND revoked_at IS NULL");
    update.bind(1, clock_());
    update.bind(2, session.jti_hash);
    update.run();
}

void AuthService::delete_expired_sessions() {
    const std::lock_guard lock(db_.mutex());
    db::Statement remove(db_.handle(), "DELETE FROM user_sessions WHERE expires_at<=?");
    remove.bind(1, clock_());
    remove.run();
}

std::optional<User> AuthService::find_user(std::string_view username) {
    const std::lock_guard lock(db_.mutex());
    db::Statement query(db_.handle(),
        "SELECT id,username,dh_public_key_b64 FROM users WHERE username=? AND dh_key_algorithm='X25519'");
    query.bind(1, username);
    if (!query.next()) {
        return std::nullopt;
    }
    return User{query.text(0), query.text(1), query.text(2)};
}

}  // namespace crypto_lab02::auth
