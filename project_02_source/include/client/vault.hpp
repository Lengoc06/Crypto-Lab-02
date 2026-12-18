#pragma once

#include "crypto/CryptoCore.h"

#include <map>

namespace crypto_lab02::client {

class Vault {
public:
    static Vault create(const std::filesystem::path& path, const std::string& username,
                        std::string_view passphrase);
    static Vault open(const std::filesystem::path& path, const std::string& username,
                      std::string_view passphrase);

    const auto& public_key() const { return keys_.public_key; }
    const crypto::SecureBytes& private_key() const { return keys_.private_key; }
    const crypto::SecureBytes& note_key(const std::string& id) const;
    void add_note(const std::string& id, crypto::SecureBytes key);
    void delete_note(const std::string& id);

private:
    Vault(std::filesystem::path path, crypto::Bytes salt, crypto::SecureBytes master_key,
          crypto::X25519KeyPair keys, std::string username);
    void save(bool replace) const;

    std::filesystem::path path_;
    crypto::Bytes salt_;
    crypto::SecureBytes master_key_;
    crypto::X25519KeyPair keys_;
    std::string username_;
    std::map<std::string, crypto::SecureBytes> note_keys_;
};

}  // namespace crypto_lab02::client
