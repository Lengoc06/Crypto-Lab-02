#pragma once

#include "crypto/CryptoCore.h"

namespace crypto_lab02 {

inline constexpr std::size_t MAX_NOTE_BYTES = 10 * 1024 * 1024;
inline constexpr std::size_t MAX_PAYLOAD_BYTES =
    MAX_NOTE_BYTES + crypto::AES_GCM_NONCE_SIZE + crypto::AES_GCM_TAG_SIZE;
inline constexpr std::size_t MAX_JSON_BYTES = 4 * ((MAX_PAYLOAD_BYTES + 2) / 3) + 4096;

}  // namespace crypto_lab02
