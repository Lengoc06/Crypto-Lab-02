#include "crypto/password_kdf.hpp"

#include <openssl/evp.h>

#include <stdexcept>

namespace crypto_lab02::crypto {

SecureBytes derive_password_key(std::string_view password, const Bytes& salt) {
    constexpr std::uint64_t cost = 1 << 17;
    constexpr std::uint64_t block_size = 8;
    constexpr std::uint64_t parallelism = 1;
    constexpr std::uint64_t max_memory = 192ULL * 1024 * 1024;
    SecureBytes key(AES_KEY_SIZE);
    if (salt.size() != PASSWORD_SALT_SIZE ||
        EVP_PBE_scrypt(password.data(), password.size(), salt.data(), salt.size(),
                       cost, block_size, parallelism, max_memory, key.data(), key.size()) != 1) {
        throw std::runtime_error("scrypt could not derive a key");
    }
    return key;
}

}  // namespace crypto_lab02::crypto
