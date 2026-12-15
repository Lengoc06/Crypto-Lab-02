#pragma once

#include <string>

#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

/**
 * Manages the active client session strictly in RAM.
 * Sensitive material (JWT token and X25519 private key) is cleansed on clear()
 * and destruction, and is never written to disk or stdout/stderr.
 */
class SessionManager {
public:
    SessionManager() = default;
    ~SessionManager() noexcept;

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    SessionManager(SessionManager&&) noexcept = default;
    SessionManager& operator=(SessionManager&&) noexcept = default;

    void set_session(std::string username,
                     std::string jwt_token,
                     std::string public_key_b64,
                     crypto_lab02::crypto::SecureBytes private_key);

    bool is_authenticated() const noexcept;

    const std::string& jwt_token() const noexcept;
    const std::string& username() const noexcept;
    const std::string& public_key_b64() const noexcept;
    const crypto_lab02::crypto::SecureBytes& private_key() const noexcept;

    void clear() noexcept;

private:
    std::string username_;
    std::string jwt_token_;
    std::string public_key_b64_;
    crypto_lab02::crypto::SecureBytes private_key_;
};

}  // namespace crypto_lab02::client

