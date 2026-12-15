#include "client/SessionManager.hpp"

#include <utility>

namespace crypto_lab02::client {

SessionManager::~SessionManager() noexcept {
    clear();
}

void SessionManager::set_session(std::string username,
                                 std::string jwt_token,
                                 std::string public_key_b64,
                                 crypto_lab02::crypto::SecureBytes private_key) {
    clear();
    username_ = std::move(username);
    jwt_token_ = std::move(jwt_token);
    public_key_b64_ = std::move(public_key_b64);
    private_key_ = std::move(private_key);
}

bool SessionManager::is_authenticated() const noexcept {
    return !jwt_token_.empty();
}

const std::string& SessionManager::jwt_token() const noexcept {
    return jwt_token_;
}

const std::string& SessionManager::username() const noexcept {
    return username_;
}

const std::string& SessionManager::public_key_b64() const noexcept {
    return public_key_b64_;
}

const crypto_lab02::crypto::SecureBytes& SessionManager::private_key() const noexcept {
    return private_key_;
}

void SessionManager::clear() noexcept {
    if (!jwt_token_.empty()) {
        crypto_lab02::crypto::CryptoCore::secure_zero(jwt_token_.data(), jwt_token_.size());
        jwt_token_.clear();
    }
    username_.clear();
    public_key_b64_.clear();
    private_key_.clear();
}

}  // namespace crypto_lab02::client

