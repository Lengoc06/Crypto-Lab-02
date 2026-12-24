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

void SessionManager::store_note_dek(const std::string& note_id,
                                    crypto_lab02::crypto::SecureBytes dek) {
    note_deks_[note_id] = std::move(dek);
}

const crypto_lab02::crypto::SecureBytes* SessionManager::find_note_dek(
    const std::string& note_id) const noexcept {
    const auto it = note_deks_.find(note_id);
    if (it == note_deks_.end()) {
        return nullptr;
    }
    return &it->second;
}

bool SessionManager::has_note_dek(const std::string& note_id) const noexcept {
    return note_deks_.find(note_id) != note_deks_.end();
}

void SessionManager::remove_note_dek(const std::string& note_id) noexcept {
    const auto it = note_deks_.find(note_id);
    if (it != note_deks_.end()) {
        it->second.clear();
        note_deks_.erase(it);
    }
}

void SessionManager::clear() noexcept {
    if (!jwt_token_.empty()) {
        crypto_lab02::crypto::CryptoCore::secure_zero(jwt_token_.data(), jwt_token_.size());
        jwt_token_.clear();
    }
    username_.clear();
    public_key_b64_.clear();
    private_key_.clear();
    for (auto& entry : note_deks_) {
        entry.second.clear();
    }
    note_deks_.clear();
}

}  // namespace crypto_lab02::client
