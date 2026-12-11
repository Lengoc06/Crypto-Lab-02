#include "access/token_utils.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace crypto_lab02::access {

void secure_wipe(std::string& buffer) {
    if (!buffer.empty()) {
        OPENSSL_cleanse(&buffer[0], buffer.size());
        buffer.clear();
    }
}

void secure_wipe(std::vector<std::uint8_t>& buffer) {
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
        buffer.clear();
    }
}

bool OpenSslTokenProvider::generate_random_bytes(std::vector<std::uint8_t>& out,
                                                 std::size_t length) const {
    if (length == 0) {
        out.clear();
        return true;
    }
    if (length > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        out.clear();
        return false;
    }

    out.assign(length, 0);
    if (RAND_bytes(out.data(), static_cast<int>(length)) != 1) {
        secure_wipe(out);
        return false;
    }
    return true;
}

std::optional<std::string> OpenSslTokenProvider::generate_share_token(
    std::size_t num_bytes) const {
    if (num_bytes == 0) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> raw_bytes;
    if (!generate_random_bytes(raw_bytes, num_bytes)) {
        return std::nullopt;
    }

    std::string encoded = base64url_encode(raw_bytes.data(), raw_bytes.size());
    secure_wipe(raw_bytes);
    if (encoded.empty()) {
        return std::nullopt;
    }
    return encoded;
}

std::optional<std::string> OpenSslTokenProvider::generate_uuid_v4() const {
    std::array<std::uint8_t, 16> raw_bytes{};
    if (RAND_bytes(raw_bytes.data(), static_cast<int>(raw_bytes.size())) != 1) {
        OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
        return std::nullopt;
    }

    std::string uuid = format_uuid_v4(raw_bytes);
    OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
    return uuid;
}

std::optional<std::string> OpenSslTokenProvider::sha256_hex(
    const std::string& input) const {
    static constexpr unsigned char kEmptyInputSentinel = 0;
    const unsigned char* input_ptr =
        input.empty()
            ? &kEmptyInputSentinel
            : reinterpret_cast<const unsigned char*>(input.data());

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;

    if (EVP_Digest(input_ptr, input.size(), digest.data(), &digest_len,
                   EVP_sha256(), nullptr) != 1 ||
        digest_len != 32U) {
        OPENSSL_cleanse(digest.data(), digest.size());
        return std::nullopt;
    }

    std::string hex = bytes_to_hex_lower(digest.data(), digest_len);
    OPENSSL_cleanse(digest.data(), digest.size());
    return hex;
}

bool OpenSslTokenProvider::constant_time_equals(const std::string& lhs,
                                                const std::string& rhs) const {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    if (lhs.empty()) {
        return true;
    }
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

}  // namespace crypto_lab02::access
