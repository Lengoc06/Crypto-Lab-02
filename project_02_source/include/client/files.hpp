#pragma once

#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

crypto::Bytes read_binary(const std::filesystem::path& path, std::size_t limit);
void write_private(const std::filesystem::path& path, const std::uint8_t* data,
                   std::size_t size, bool replace);

}  // namespace crypto_lab02::client
