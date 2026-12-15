#pragma once

#include "crypto/CryptoCore.h"

namespace crypto_lab02::crypto {

inline constexpr std::size_t PASSWORD_SALT_SIZE = 16;
SecureBytes derive_password_key(std::string_view password, const Bytes& salt);

}  // namespace crypto_lab02::crypto
