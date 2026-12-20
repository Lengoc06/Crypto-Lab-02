#include "crypto/CryptoCore.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <system_error>

namespace crypto_lab02::crypto {

namespace {

constexpr std::size_t FILE_STREAM_CHUNK_SIZE = 64 * 1024;
constexpr std::size_t MAX_OPENSSL_INT_CHUNK =
    static_cast<std::size_t>(std::numeric_limits<int>::max());

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_CIPHER_CTX_free(ctx);
        }
    }
};

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept {
        if (pkey != nullptr) {
            EVP_PKEY_free(pkey);
        }
    }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_PKEY_CTX_free(ctx);
        }
    }
};

struct EvpKdfDeleter {
    void operator()(EVP_KDF* kdf) const noexcept {
        if (kdf != nullptr) {
            EVP_KDF_free(kdf);
        }
    }
};

struct EvpKdfCtxDeleter {
    void operator()(EVP_KDF_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_KDF_CTX_free(ctx);
        }
    }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_MD_CTX_free(ctx);
        }
    }
};

using UniqueCipherCtx = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;
using UniquePkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniquePkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using UniqueKdf = std::unique_ptr<EVP_KDF, EvpKdfDeleter>;
using UniqueKdfCtx = std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter>;
using UniqueMdCtx = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

bool fill_random_bytes(std::uint8_t* out, std::size_t length) noexcept {
    if (length == 0) {
        return true;
    }
    if (out == nullptr) {
        return false;
    }
    std::size_t offset = 0;
    while (offset < length) {
        const std::size_t remaining = length - offset;
        const int chunk = static_cast<int>(std::min(remaining, MAX_OPENSSL_INT_CHUNK));
        if (RAND_bytes(out + offset, chunk) != 1) {
            return false;
        }
        offset += static_cast<std::size_t>(chunk);
    }
    return true;
}

std::string bytes_to_hex(const std::uint8_t* data, std::size_t length) {
    static constexpr char HEX_DIGITS[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(length * 2);
    for (std::size_t i = 0; i < length; ++i) {
        const std::uint8_t b = data[i];
        hex.push_back(HEX_DIGITS[(b >> 4) & 0x0FU]);
        hex.push_back(HEX_DIGITS[b & 0x0FU]);
    }
    return hex;
}

bool feed_aad(EVP_CIPHER_CTX* ctx, const Bytes& aad, bool encrypt_mode) noexcept {
    std::size_t offset = 0;
    while (offset < aad.size()) {
        const int chunk =
            static_cast<int>(std::min(aad.size() - offset, MAX_OPENSSL_INT_CHUNK));
        int out_len = 0;
        const int ok = encrypt_mode
                           ? EVP_EncryptUpdate(ctx, nullptr, &out_len, aad.data() + offset, chunk)
                           : EVP_DecryptUpdate(ctx, nullptr, &out_len, aad.data() + offset, chunk);
        if (ok != 1) {
            return false;
        }
        offset += static_cast<std::size_t>(chunk);
    }
    return true;
}

std::filesystem::path make_temp_sibling_path(const std::filesystem::path& target_path) {
    const Bytes suffix = CryptoCore::random_bytes(8);
    const std::string suffix_hex = bytes_to_hex(suffix.data(), suffix.size());
    std::filesystem::path temp_path = target_path;
    temp_path += ".tmp." + suffix_hex;
    return temp_path;
}

bool replace_file_atomically(const std::filesystem::path& temp_path,
                             const std::filesystem::path& target_path) noexcept {
    std::error_code ec;
    std::filesystem::rename(temp_path, target_path, ec);
    if (!ec) {
        return true;
    }
    // Fallback for platforms where rename fails if destination already exists
    std::error_code remove_ec;
    std::filesystem::remove(target_path, remove_ec);
    ec.clear();
    std::filesystem::rename(temp_path, target_path, ec);
    return !ec;
}

std::string encode_base64_impl(const std::uint8_t* data,
                               std::size_t length,
                               const char* alphabet,
                               bool use_padding) {
    if (length == 0) {
        return {};
    }
    if (data == nullptr) {
        throw std::invalid_argument("base64_encode received null data with non-zero length");
    }

    std::string out;
    out.reserve(((length + 2) / 3) * 4);

    std::size_t i = 0;
    while (i + 3 <= length) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16) |
                                     (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                     static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(alphabet[(triple >> 18) & 0x3FU]);
        out.push_back(alphabet[(triple >> 12) & 0x3FU]);
        out.push_back(alphabet[(triple >> 6) & 0x3FU]);
        out.push_back(alphabet[triple & 0x3FU]);
        i += 3;
    }

    const std::size_t rem = length - i;
    if (rem == 1) {
        const std::uint32_t val = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(alphabet[(val >> 18) & 0x3FU]);
        out.push_back(alphabet[(val >> 12) & 0x3FU]);
        if (use_padding) {
            out.push_back('=');
            out.push_back('=');
        }
    } else if (rem == 2) {
        const std::uint32_t val = (static_cast<std::uint32_t>(data[i]) << 16) |
                                  (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(alphabet[(val >> 18) & 0x3FU]);
        out.push_back(alphabet[(val >> 12) & 0x3FU]);
        out.push_back(alphabet[(val >> 6) & 0x3FU]);
        if (use_padding) {
            out.push_back('=');
        }
    }

    return out;
}

int decode_base64_char(unsigned char ch, bool url_safe) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<int>(ch - 'A');
    }
    if (ch >= 'a' && ch <= 'z') {
        return static_cast<int>(ch - 'a') + 26;
    }
    if (ch >= '0' && ch <= '9') {
        return static_cast<int>(ch - '0') + 52;
    }
    if (!url_safe) {
        if (ch == '+') {
            return 62;
        }
        if (ch == '/') {
            return 63;
        }
    } else {
        if (ch == '-') {
            return 62;
        }
        if (ch == '_') {
            return 63;
        }
    }
    return -1;
}

struct Base64Layout {
    std::size_t full_quads = 0;
    std::size_t rem = 0;
    std::size_t exact_len = 0;
};

std::optional<Base64Layout> parse_base64_layout(std::string_view encoded,
                                                bool require_padding) noexcept {
    if (encoded.empty()) {
        return Base64Layout{};
    }

    std::size_t pad_count = 0;
    if (require_padding) {
        if ((encoded.size() % 4) != 0) {
            return std::nullopt;
        }
        if (encoded.back() == '=') {
            pad_count = 1;
            if (encoded.size() >= 2 && encoded[encoded.size() - 2] == '=') {
                pad_count = 2;
            }
        }
    } else {
        while (!encoded.empty() && encoded.back() == '=') {
            ++pad_count;
            encoded.remove_suffix(1);
            if (pad_count > 2) {
                return std::nullopt;
            }
        }
        if (pad_count > 0 && ((encoded.size() + pad_count) % 4) != 0) {
            return std::nullopt;
        }
        if ((encoded.size() % 4) == 1) {
            return std::nullopt;
        }
    }

    const std::size_t data_len = require_padding ? (encoded.size() - pad_count) : encoded.size();
    const std::size_t full_quads = data_len / 4;
    const std::size_t rem = data_len % 4;
    if (rem == 1) {
        return std::nullopt;
    }

    const std::size_t exact_len = full_quads * 3 + (rem == 2 ? 1U : (rem == 3 ? 2U : 0U));
    return Base64Layout{full_quads, rem, exact_len};
}

bool decode_base64_to_buffer(std::string_view encoded,
                             const Base64Layout& layout,
                             bool url_safe,
                             std::uint8_t* out) noexcept {
    std::size_t pos = 0;
    std::size_t out_idx = 0;
    for (std::size_t q = 0; q < layout.full_quads; ++q) {
        const int v0 = decode_base64_char(static_cast<unsigned char>(encoded[pos]), url_safe);
        const int v1 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 1]), url_safe);
        const int v2 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 2]), url_safe);
        const int v3 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 3]), url_safe);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return false;
        }
        const std::uint32_t triple = (static_cast<std::uint32_t>(v0) << 18) |
                                     (static_cast<std::uint32_t>(v1) << 12) |
                                     (static_cast<std::uint32_t>(v2) << 6) |
                                     static_cast<std::uint32_t>(v3);
        out[out_idx] = static_cast<std::uint8_t>((triple >> 16) & 0xFFU);
        out[out_idx + 1] = static_cast<std::uint8_t>((triple >> 8) & 0xFFU);
        out[out_idx + 2] = static_cast<std::uint8_t>(triple & 0xFFU);
        pos += 4;
        out_idx += 3;
    }

    if (layout.rem == 2) {
        const int v0 = decode_base64_char(static_cast<unsigned char>(encoded[pos]), url_safe);
        const int v1 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 1]), url_safe);
        if (v0 < 0 || v1 < 0 || (v1 & 0x0F) != 0) {
            return false;
        }
        const std::uint32_t val =
            (static_cast<std::uint32_t>(v0) << 18) | (static_cast<std::uint32_t>(v1) << 12);
        out[out_idx] = static_cast<std::uint8_t>((val >> 16) & 0xFFU);
    } else if (layout.rem == 3) {
        const int v0 = decode_base64_char(static_cast<unsigned char>(encoded[pos]), url_safe);
        const int v1 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 1]), url_safe);
        const int v2 = decode_base64_char(static_cast<unsigned char>(encoded[pos + 2]), url_safe);
        if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) {
            return false;
        }
        const std::uint32_t val = (static_cast<std::uint32_t>(v0) << 18) |
                                  (static_cast<std::uint32_t>(v1) << 12) |
                                  (static_cast<std::uint32_t>(v2) << 6);
        out[out_idx] = static_cast<std::uint8_t>((val >> 16) & 0xFFU);
        out[out_idx + 1] = static_cast<std::uint8_t>((val >> 8) & 0xFFU);
    }

    return true;
}

std::optional<Bytes> decode_base64_impl(std::string_view encoded,
                                        bool url_safe,
                                        bool require_padding) {
    const auto layout = parse_base64_layout(encoded, require_padding);
    if (!layout.has_value()) {
        return std::nullopt;
    }
    Bytes out(layout->exact_len);
    if (layout->exact_len == 0) {
        return out;
    }
    if (!decode_base64_to_buffer(encoded, *layout, url_safe, out.data())) {
        return std::nullopt;
    }
    return out;
}

std::optional<SecureBytes> decode_base64_secure_impl(std::string_view encoded,
                                                     bool url_safe,
                                                     bool require_padding) {
    const auto layout = parse_base64_layout(encoded, require_padding);
    if (!layout.has_value()) {
        return std::nullopt;
    }
    SecureBytes out(layout->exact_len);
    if (layout->exact_len == 0) {
        return out;
    }
    if (!decode_base64_to_buffer(encoded, *layout, url_safe, out.data())) {
        out.clear();
        return std::nullopt;
    }
    return out;
}

}  // namespace

// ============================================================================
// SecureBytes
// ============================================================================

SecureBytes::SecureBytes(std::size_t size) : data_(size, 0) {}

SecureBytes::SecureBytes(const std::uint8_t* ptr, std::size_t len) {
    if (len > 0) {
        if (ptr == nullptr) {
            throw std::invalid_argument("SecureBytes received null pointer with non-zero length");
        }
        data_.assign(ptr, ptr + len);
    }
}

SecureBytes::SecureBytes(const Bytes& bytes) : data_(bytes) {}

SecureBytes::SecureBytes(Bytes&& bytes) noexcept : data_(std::move(bytes)) {}

SecureBytes::SecureBytes(SecureBytes&& other) noexcept : data_(std::move(other.data_)) {}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
    if (this != &other) {
        clear();
        data_ = std::move(other.data_);
    }
    return *this;
}

SecureBytes::~SecureBytes() noexcept {
    clear();
}

void SecureBytes::zeroize() noexcept {
    if (!data_.empty()) {
        OPENSSL_cleanse(data_.data(), data_.size());
    }
}

void SecureBytes::clear() noexcept {
    zeroize();
    data_.clear();
    data_.shrink_to_fit();
}

void SecureBytes::resize(std::size_t new_size) {
    if (new_size == data_.size()) {
        return;
    }
    if (new_size < data_.size()) {
        OPENSSL_cleanse(data_.data() + new_size, data_.size() - new_size);
        data_.resize(new_size);
        return;
    }
    if (new_size <= data_.capacity()) {
        data_.resize(new_size, 0);
        return;
    }
    Bytes next(new_size, 0);
    if (!data_.empty()) {
        std::copy(data_.begin(), data_.end(), next.begin());
        OPENSSL_cleanse(data_.data(), data_.size());
    }
    data_.swap(next);
    if (!next.empty()) {
        OPENSSL_cleanse(next.data(), next.size());
    }
}

std::uint8_t* SecureBytes::data() noexcept {
    return data_.data();
}

const std::uint8_t* SecureBytes::data() const noexcept {
    return data_.data();
}

std::size_t SecureBytes::size() const noexcept {
    return data_.size();
}

bool SecureBytes::empty() const noexcept {
    return data_.empty();
}

std::uint8_t& SecureBytes::operator[](std::size_t index) noexcept {
    return data_[index];
}

const std::uint8_t& SecureBytes::operator[](std::size_t index) const noexcept {
    return data_[index];
}

std::uint8_t* SecureBytes::begin() noexcept {
    return data_.data();
}

std::uint8_t* SecureBytes::end() noexcept {
    return data_.data() + data_.size();
}

const std::uint8_t* SecureBytes::begin() const noexcept {
    return data_.data();
}

const std::uint8_t* SecureBytes::end() const noexcept {
    return data_.data() + data_.size();
}

// ============================================================================
// CryptoCore: CSPRNG & Memory Safety
// ============================================================================

Bytes CryptoCore::random_bytes(std::size_t length) {
    Bytes out(length);
    if (!fill_random_bytes(out.data(), out.size())) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return out;
}

SecureBytes CryptoCore::random_secure_bytes(std::size_t length) {
    SecureBytes out(length);
    if (!fill_random_bytes(out.data(), out.size())) {
        out.clear();
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return out;
}

SecureBytes CryptoCore::generate_dek() {
    return random_secure_bytes(AES_KEY_SIZE);
}

void CryptoCore::secure_zero(void* data, std::size_t length) noexcept {
    if (data != nullptr && length > 0) {
        OPENSSL_cleanse(data, length);
    }
}

bool CryptoCore::constant_time_equals(const std::uint8_t* lhs,
                                      std::size_t lhs_len,
                                      const std::uint8_t* rhs,
                                      std::size_t rhs_len) noexcept {
    if (lhs_len != rhs_len) {
        return false;
    }
    if (lhs_len == 0) {
        return true;
    }
    if (lhs == nullptr || rhs == nullptr) {
        return false;
    }
    return CRYPTO_memcmp(lhs, rhs, lhs_len) == 0;
}

bool CryptoCore::constant_time_equals(const Bytes& lhs, const Bytes& rhs) noexcept {
    return constant_time_equals(lhs.data(), lhs.size(), rhs.data(), rhs.size());
}

bool CryptoCore::constant_time_equals(const SecureBytes& lhs, const SecureBytes& rhs) noexcept {
    return constant_time_equals(lhs.data(), lhs.size(), rhs.data(), rhs.size());
}

bool CryptoCore::constant_time_equals(std::string_view lhs, std::string_view rhs) noexcept {
    return constant_time_equals(reinterpret_cast<const std::uint8_t*>(lhs.data()),
                                lhs.size(),
                                reinterpret_cast<const std::uint8_t*>(rhs.data()),
                                rhs.size());
}

// ============================================================================
// CryptoCore: Payload Packing
// ============================================================================

Bytes CryptoCore::pack_payload(const EncryptedPayload& payload) {
    Bytes packed;
    packed.reserve(AES_GCM_NONCE_SIZE + payload.ciphertext.size() + AES_GCM_TAG_SIZE);
    packed.insert(packed.end(), payload.nonce.begin(), payload.nonce.end());
    packed.insert(packed.end(), payload.ciphertext.begin(), payload.ciphertext.end());
    packed.insert(packed.end(), payload.tag.begin(), payload.tag.end());
    return packed;
}

std::optional<EncryptedPayload> CryptoCore::unpack_payload(const Bytes& packed) {
    if (packed.size() < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE) {
        return std::nullopt;
    }

    EncryptedPayload payload;
    const std::size_t ciphertext_len = packed.size() - AES_GCM_NONCE_SIZE - AES_GCM_TAG_SIZE;

    std::copy_n(packed.begin(), AES_GCM_NONCE_SIZE, payload.nonce.begin());
    payload.ciphertext.assign(packed.begin() + static_cast<std::ptrdiff_t>(AES_GCM_NONCE_SIZE),
                              packed.begin() +
                                  static_cast<std::ptrdiff_t>(AES_GCM_NONCE_SIZE + ciphertext_len));
    std::copy_n(packed.begin() + static_cast<std::ptrdiff_t>(AES_GCM_NONCE_SIZE + ciphertext_len),
                AES_GCM_TAG_SIZE,
                payload.tag.begin());
    return payload;
}

// ============================================================================
// CryptoCore: AES-256-GCM (In-Memory)
// ============================================================================

std::optional<EncryptedPayload> CryptoCore::encrypt_aes_gcm(const std::uint8_t* plaintext,
                                                            std::size_t plaintext_len,
                                                            const SecureBytes& key,
                                                            const Bytes& aad) {
    if (key.size() != AES_KEY_SIZE) {
        return std::nullopt;
    }
    if (plaintext_len > 0 && plaintext == nullptr) {
        return std::nullopt;
    }

    EncryptedPayload payload;
    if (!fill_random_bytes(payload.nonce.data(), payload.nonce.size())) {
        return std::nullopt;
    }

    UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return std::nullopt;
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_NONCE_SIZE),
                            nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), payload.nonce.data()) != 1) {
        return std::nullopt;
    }

    if (!feed_aad(ctx.get(), aad, true)) {
        return std::nullopt;
    }

    payload.ciphertext.resize(plaintext_len);
    std::size_t offset = 0;
    std::size_t total_written = 0;

    while (offset < plaintext_len) {
        const int chunk =
            static_cast<int>(std::min(plaintext_len - offset, MAX_OPENSSL_INT_CHUNK));
        int out_len = 0;
        if (EVP_EncryptUpdate(ctx.get(),
                              payload.ciphertext.data() + total_written,
                              &out_len,
                              plaintext + offset,
                              chunk) != 1) {
            return std::nullopt;
        }
        total_written += static_cast<std::size_t>(out_len);
        offset += static_cast<std::size_t>(chunk);
    }

    int final_len = 0;
    std::uint8_t dummy_buf = 0;
    std::uint8_t* final_ptr =
        (total_written < payload.ciphertext.size())
            ? (payload.ciphertext.data() + total_written)
            : &dummy_buf;
    if (EVP_EncryptFinal_ex(ctx.get(), final_ptr, &final_len) != 1) {
        return std::nullopt;
    }
    total_written += static_cast<std::size_t>(final_len);
    payload.ciphertext.resize(total_written);

    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(AES_GCM_TAG_SIZE),
                            payload.tag.data()) != 1) {
        return std::nullopt;
    }

    return payload;
}

std::optional<EncryptedPayload> CryptoCore::encrypt_aes_gcm(const Bytes& plaintext,
                                                            const SecureBytes& key,
                                                            const Bytes& aad) {
    return encrypt_aes_gcm(plaintext.data(), plaintext.size(), key, aad);
}

std::optional<SecureBytes> CryptoCore::decrypt_aes_gcm_secure(const EncryptedPayload& payload,
                                                              const SecureBytes& key,
                                                              const Bytes& aad) {
    if (key.size() != AES_KEY_SIZE) {
        return std::nullopt;
    }

    UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return std::nullopt;
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_NONCE_SIZE),
                            nullptr) != 1) {
        return std::nullopt;
    }
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), payload.nonce.data()) != 1) {
        return std::nullopt;
    }

    if (!feed_aad(ctx.get(), aad, false)) {
        return std::nullopt;
    }

    SecureBytes plaintext(payload.ciphertext.size());
    std::size_t offset = 0;
    std::size_t total_written = 0;

    while (offset < payload.ciphertext.size()) {
        const int chunk = static_cast<int>(
            std::min(payload.ciphertext.size() - offset, MAX_OPENSSL_INT_CHUNK));
        int out_len = 0;
        if (EVP_DecryptUpdate(ctx.get(),
                              plaintext.data() + total_written,
                              &out_len,
                              payload.ciphertext.data() + offset,
                              chunk) != 1) {
            plaintext.clear();
            return std::nullopt;
        }
        total_written += static_cast<std::size_t>(out_len);
        offset += static_cast<std::size_t>(chunk);
    }

    std::array<std::uint8_t, AES_GCM_TAG_SIZE> expected_tag = payload.tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(AES_GCM_TAG_SIZE),
                            expected_tag.data()) != 1) {
        plaintext.clear();
        return std::nullopt;
    }

    int final_len = 0;
    std::uint8_t dummy_buf = 0;
    std::uint8_t* final_ptr =
        (total_written < plaintext.size()) ? (plaintext.data() + total_written) : &dummy_buf;
    if (EVP_DecryptFinal_ex(ctx.get(), final_ptr, &final_len) != 1) {
        plaintext.clear();
        return std::nullopt;
    }

    total_written += static_cast<std::size_t>(final_len);
    plaintext.resize(total_written);
    return plaintext;
}

std::optional<Bytes> CryptoCore::decrypt_aes_gcm(const EncryptedPayload& payload,
                                                 const SecureBytes& key,
                                                 const Bytes& aad) {
    auto secure_plain = decrypt_aes_gcm_secure(payload, key, aad);
    if (!secure_plain.has_value()) {
        return std::nullopt;
    }
    Bytes out(secure_plain->begin(), secure_plain->end());
    secure_plain->clear();
    return out;
}

// ============================================================================
// CryptoCore: AES-256-GCM (Binary File Streaming)
// ============================================================================

bool CryptoCore::encrypt_file(const std::filesystem::path& input_path,
                              const std::filesystem::path& output_path,
                              const SecureBytes& dek,
                              const Bytes& aad,
                              FileEncryptionMetadata* metadata_out) {
    if (dek.size() != AES_KEY_SIZE) {
        return false;
    }

    std::ifstream in(input_path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }

    std::array<std::uint8_t, AES_GCM_NONCE_SIZE> nonce{};
    if (!fill_random_bytes(nonce.data(), nonce.size())) {
        return false;
    }

    UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return false;
    }
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(),
                            EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(AES_GCM_NONCE_SIZE),
                            nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, dek.data(), nonce.data()) != 1 ||
        !feed_aad(ctx.get(), aad, true)) {
        return false;
    }

    UniqueMdCtx md_ctx;
    if (metadata_out != nullptr) {
        md_ctx.reset(EVP_MD_CTX_new());
        if (!md_ctx || EVP_DigestInit_ex(md_ctx.get(), EVP_sha256(), nullptr) != 1) {
            return false;
        }
    }

    const std::filesystem::path temp_path = make_temp_sibling_path(output_path);
    auto cleanup_temp = [&temp_path]() noexcept {
        std::error_code ec;
        std::filesystem::remove(temp_path, ec);
    };

    std::array<std::uint8_t, AES_GCM_TAG_SIZE> tag{};
    std::uint64_t total_written = 0;

    {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }

        auto write_and_hash = [&](const std::uint8_t* data, std::size_t len) -> bool {
            if (len == 0) {
                return true;
            }
            out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
            if (!out.good()) {
                return false;
            }
            if (md_ctx && EVP_DigestUpdate(md_ctx.get(), data, len) != 1) {
                return false;
            }
            total_written += static_cast<std::uint64_t>(len);
            return true;
        };

        // Write 12-byte Nonce header
        if (!write_and_hash(nonce.data(), nonce.size())) {
            out.close();
            cleanup_temp();
            return false;
        }

        SecureBytes in_buf(FILE_STREAM_CHUNK_SIZE);
        Bytes out_buf(FILE_STREAM_CHUNK_SIZE);

        while (true) {
            in.read(reinterpret_cast<char*>(in_buf.data()),
                    static_cast<std::streamsize>(in_buf.size()));
            const std::streamsize bytes_read = in.gcount();
            if (bytes_read > 0) {
                int out_len = 0;
                if (EVP_EncryptUpdate(ctx.get(),
                                      out_buf.data(),
                                      &out_len,
                                      in_buf.data(),
                                      static_cast<int>(bytes_read)) != 1) {
                    out.close();
                    cleanup_temp();
                    return false;
                }
                if (out_len > 0 &&
                    !write_and_hash(out_buf.data(), static_cast<std::size_t>(out_len))) {
                    out.close();
                    cleanup_temp();
                    return false;
                }
            }
            if (in.eof()) {
                break;
            }
            if (in.fail()) {
                out.close();
                cleanup_temp();
                return false;
            }
        }

        std::array<std::uint8_t, 16> final_buf{};
        int final_len = 0;
        if (EVP_EncryptFinal_ex(ctx.get(), final_buf.data(), &final_len) != 1) {
            out.close();
            cleanup_temp();
            return false;
        }
        if (final_len > 0 &&
            !write_and_hash(final_buf.data(), static_cast<std::size_t>(final_len))) {
            out.close();
            cleanup_temp();
            return false;
        }

        if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_GET_TAG,
                                static_cast<int>(AES_GCM_TAG_SIZE),
                                tag.data()) != 1) {
            out.close();
            cleanup_temp();
            return false;
        }

        // Append 16-byte Auth Tag footer
        if (!write_and_hash(tag.data(), tag.size())) {
            out.close();
            cleanup_temp();
            return false;
        }

        out.flush();
        if (!out.good()) {
            out.close();
            cleanup_temp();
            return false;
        }
    }

    // Close input handle before replacing output_path (required for in-place overwrite on Windows)
    in.close();

    FileEncryptionMetadata staged_meta;
    if (metadata_out != nullptr) {
        std::array<std::uint8_t, SHA256_DIGEST_SIZE> digest{};
        unsigned int digest_len = 0;
        if (EVP_DigestFinal_ex(md_ctx.get(), digest.data(), &digest_len) != 1 ||
            digest_len != SHA256_DIGEST_SIZE) {
            cleanup_temp();
            return false;
        }
        staged_meta.nonce = nonce;
        staged_meta.tag = tag;
        staged_meta.iv_b64 = base64_encode(nonce.data(), nonce.size());
        staged_meta.auth_tag_b64 = base64_encode(tag.data(), tag.size());
        staged_meta.ciphertext_sha256 = bytes_to_hex(digest.data(), digest.size());
        staged_meta.encrypted_file_size = total_written;
    }

    if (!replace_file_atomically(temp_path, output_path)) {
        cleanup_temp();
        return false;
    }

    if (metadata_out != nullptr) {
        *metadata_out = std::move(staged_meta);
    }
    return true;
}

bool CryptoCore::decrypt_file(const std::filesystem::path& input_path,
                              const std::filesystem::path& output_path,
                              const SecureBytes& dek,
                              const Bytes& aad) {
    if (dek.size() != AES_KEY_SIZE) {
        return false;
    }

    std::error_code size_ec;
    const std::uintmax_t raw_size = std::filesystem::file_size(input_path, size_ec);
    if (size_ec || raw_size < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE) {
        return false;
    }
    const std::uintmax_t ciphertext_total = raw_size - AES_GCM_NONCE_SIZE - AES_GCM_TAG_SIZE;

    std::ifstream in(input_path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }

    std::array<std::uint8_t, AES_GCM_NONCE_SIZE> nonce{};
    in.read(reinterpret_cast<char*>(nonce.data()), static_cast<std::streamsize>(nonce.size()));
    if (in.gcount() != static_cast<std::streamsize>(nonce.size())) {
        return false;
    }

    std::array<std::uint8_t, AES_GCM_TAG_SIZE> tag{};
    in.seekg(static_cast<std::streamoff>(raw_size - AES_GCM_TAG_SIZE), std::ios::beg);
    if (!in.good()) {
        return false;
    }
    in.read(reinterpret_cast<char*>(tag.data()), static_cast<std::streamsize>(tag.size()));
    if (in.gcount() != static_cast<std::streamsize>(tag.size())) {
        return false;
    }

    auto make_decrypt_ctx = [&]() -> UniqueCipherCtx {
        UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
        if (!ctx) {
            return nullptr;
        }
        if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(AES_GCM_NONCE_SIZE),
                                nullptr) != 1 ||
            EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, dek.data(), nonce.data()) != 1 ||
            !feed_aad(ctx.get(), aad, false)) {
            return nullptr;
        }
        return ctx;
    };

    // --- Pass 1: Verify-only in RAM (never creates a temp file or writes unauthenticated bytes) ---
    {
        in.clear();
        in.seekg(static_cast<std::streamoff>(AES_GCM_NONCE_SIZE), std::ios::beg);
        if (!in.good()) {
            return false;
        }

        UniqueCipherCtx verify_ctx = make_decrypt_ctx();
        if (!verify_ctx) {
            return false;
        }

        Bytes in_buf(FILE_STREAM_CHUNK_SIZE);
        SecureBytes discard_plain_buf(FILE_STREAM_CHUNK_SIZE);

        std::uintmax_t remaining = ciphertext_total;
        while (remaining > 0) {
            const std::size_t to_read = static_cast<std::size_t>(
                std::min<std::uintmax_t>(remaining, in_buf.size()));
            in.read(reinterpret_cast<char*>(in_buf.data()), static_cast<std::streamsize>(to_read));
            if (in.gcount() != static_cast<std::streamsize>(to_read)) {
                return false;
            }
            int out_len = 0;
            if (EVP_DecryptUpdate(verify_ctx.get(),
                                  discard_plain_buf.data(),
                                  &out_len,
                                  in_buf.data(),
                                  static_cast<int>(to_read)) != 1) {
                return false;
            }
            remaining -= to_read;
        }

        std::array<std::uint8_t, AES_GCM_TAG_SIZE> verify_tag = tag;
        if (EVP_CIPHER_CTX_ctrl(verify_ctx.get(),
                                EVP_CTRL_GCM_SET_TAG,
                                static_cast<int>(AES_GCM_TAG_SIZE),
                                verify_tag.data()) != 1) {
            return false;
        }

        SecureBytes final_buf(16);
        int final_len = 0;
        if (EVP_DecryptFinal_ex(verify_ctx.get(), final_buf.data(), &final_len) != 1) {
            return false;
        }
    }

    // --- Pass 2: Stream authenticated plaintext to temp file & re-verify Tag against TOCTOU ---
    in.clear();
    in.seekg(static_cast<std::streamoff>(AES_GCM_NONCE_SIZE), std::ios::beg);
    if (!in.good()) {
        return false;
    }

    UniqueCipherCtx ctx = make_decrypt_ctx();
    if (!ctx) {
        return false;
    }

    const std::filesystem::path temp_path = make_temp_sibling_path(output_path);
    auto cleanup_temp = [&temp_path]() noexcept {
        std::error_code ec;
        std::filesystem::remove(temp_path, ec);
    };

    {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }

        Bytes in_buf(FILE_STREAM_CHUNK_SIZE);
        SecureBytes out_buf(FILE_STREAM_CHUNK_SIZE);

        std::uintmax_t remaining = ciphertext_total;
        while (remaining > 0) {
            const std::size_t to_read = static_cast<std::size_t>(
                std::min<std::uintmax_t>(remaining, in_buf.size()));
            in.read(reinterpret_cast<char*>(in_buf.data()), static_cast<std::streamsize>(to_read));
            if (in.gcount() != static_cast<std::streamsize>(to_read)) {
                out.close();
                cleanup_temp();
                return false;
            }
            int out_len = 0;
            if (EVP_DecryptUpdate(ctx.get(),
                                  out_buf.data(),
                                  &out_len,
                                  in_buf.data(),
                                  static_cast<int>(to_read)) != 1) {
                out.close();
                cleanup_temp();
                return false;
            }
            if (out_len > 0) {
                out.write(reinterpret_cast<const char*>(out_buf.data()),
                          static_cast<std::streamsize>(out_len));
                if (!out.good()) {
                    out.close();
                    cleanup_temp();
                    return false;
                }
            }
            remaining -= to_read;
        }

        std::array<std::uint8_t, AES_GCM_TAG_SIZE> expected_tag = tag;
        if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_SET_TAG,
                                static_cast<int>(AES_GCM_TAG_SIZE),
                                expected_tag.data()) != 1) {
            out.close();
            cleanup_temp();
            return false;
        }

        SecureBytes final_buf(16);
        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx.get(), final_buf.data(), &final_len) != 1) {
            out.close();
            cleanup_temp();
            return false;
        }
        if (final_len > 0) {
            out.write(reinterpret_cast<const char*>(final_buf.data()),
                      static_cast<std::streamsize>(final_len));
        }

        out.flush();
        if (!out.good()) {
            out.close();
            cleanup_temp();
            return false;
        }
    }

    // Close input handle before replacing output_path (required for in-place overwrite on Windows)
    in.close();

    if (!replace_file_atomically(temp_path, output_path)) {
        cleanup_temp();
        return false;
    }
    return true;
}

// ============================================================================
// CryptoCore: E2EE X25519 + HKDF-SHA256
// ============================================================================

std::optional<X25519KeyPair> CryptoCore::generate_x25519_keypair() {
    UniquePkeyCtx pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    if (!pctx) {
        return std::nullopt;
    }
    if (EVP_PKEY_keygen_init(pctx.get()) != 1) {
        return std::nullopt;
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
        return std::nullopt;
    }
    UniquePkey pkey(raw_pkey);

    X25519KeyPair pair;
    pair.private_key.resize(X25519_KEY_SIZE);

    std::size_t priv_len = pair.private_key.size();
    std::size_t pub_len = pair.public_key.size();

    if (EVP_PKEY_get_raw_private_key(pkey.get(), pair.private_key.data(), &priv_len) != 1 ||
        priv_len != X25519_KEY_SIZE) {
        return std::nullopt;
    }
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.public_key.data(), &pub_len) != 1 ||
        pub_len != X25519_KEY_SIZE) {
        return std::nullopt;
    }

    return pair;
}

std::optional<SecureBytes> CryptoCore::compute_x25519_shared_secret(
    const SecureBytes& my_private_key,
    const std::array<std::uint8_t, X25519_KEY_SIZE>& peer_public_key) {
    if (my_private_key.size() != X25519_KEY_SIZE) {
        return std::nullopt;
    }

    UniquePkey my_pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,
                                                    nullptr,
                                                    my_private_key.data(),
                                                    my_private_key.size()));
    if (!my_pkey) {
        return std::nullopt;
    }

    UniquePkey peer_pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,
                                                     nullptr,
                                                     peer_public_key.data(),
                                                     peer_public_key.size()));
    if (!peer_pkey) {
        return std::nullopt;
    }

    UniquePkeyCtx dctx(EVP_PKEY_CTX_new(my_pkey.get(), nullptr));
    if (!dctx) {
        return std::nullopt;
    }

    if (EVP_PKEY_derive_init(dctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(dctx.get(), peer_pkey.get()) != 1) {
        return std::nullopt;
    }

    std::size_t secret_len = 0;
    if (EVP_PKEY_derive(dctx.get(), nullptr, &secret_len) != 1 || secret_len != X25519_KEY_SIZE) {
        return std::nullopt;
    }

    SecureBytes secret(secret_len);
    if (EVP_PKEY_derive(dctx.get(), secret.data(), &secret_len) != 1 ||
        secret_len != X25519_KEY_SIZE) {
        secret.clear();
        return std::nullopt;
    }

    // Reject all-zero low-order shared secret per RFC 7748
    static constexpr std::array<std::uint8_t, X25519_KEY_SIZE> ALL_ZERO{};
    if (CRYPTO_memcmp(secret.data(), ALL_ZERO.data(), ALL_ZERO.size()) == 0) {
        secret.clear();
        return std::nullopt;
    }

    return secret;
}

std::optional<SecureBytes> CryptoCore::derive_session_key_hkdf(
    const SecureBytes& shared_secret,
    const Bytes& salt,
    std::string_view info,
    std::size_t output_len) {
    if (shared_secret.empty() || output_len == 0) {
        return std::nullopt;
    }

    UniqueKdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) {
        return std::nullopt;
    }

    UniqueKdfCtx kctx(EVP_KDF_CTX_new(kdf.get()));
    if (!kctx) {
        return std::nullopt;
    }

    char digest_name[] = "SHA256";
    std::uint8_t empty_byte = 0;
    void* salt_ptr = salt.empty() ? static_cast<void*>(&empty_byte)
                                  : const_cast<void*>(static_cast<const void*>(salt.data()));
    void* info_ptr = info.empty() ? static_cast<void*>(&empty_byte)
                                  : const_cast<void*>(static_cast<const void*>(info.data()));
    std::array<OSSL_PARAM, 5> params = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<std::uint8_t*>(shared_secret.data()),
                                          shared_secret.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt_ptr, salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info_ptr, info.size()),
        OSSL_PARAM_construct_end(),
    };

    SecureBytes derived(output_len);
    if (EVP_KDF_derive(kctx.get(), derived.data(), derived.size(), params.data()) != 1) {
        derived.clear();
        return std::nullopt;
    }

    return derived;
}

std::optional<SecureBytes> CryptoCore::derive_session_key_hkdf(
    const SecureBytes& shared_secret,
    const std::array<std::uint8_t, HKDF_SALT_SIZE>& salt,
    std::string_view info,
    std::size_t output_len) {
    const Bytes salt_vec(salt.begin(), salt.end());
    return derive_session_key_hkdf(shared_secret, salt_vec, info, output_len);
}

std::optional<WrappedDekPackage> CryptoCore::wrap_dek_e2ee(
    const SecureBytes& dek,
    const std::array<std::uint8_t, X25519_KEY_SIZE>& recipient_public_key,
    std::string_view info) {
    if (dek.size() != AES_KEY_SIZE) {
        return std::nullopt;
    }

    auto ephemeral = generate_x25519_keypair();
    if (!ephemeral.has_value()) {
        return std::nullopt;
    }

    auto shared_secret =
        compute_x25519_shared_secret(ephemeral->private_key, recipient_public_key);
    // Destroy ephemeral private key immediately once shared secret is computed
    ephemeral->private_key.clear();
    if (!shared_secret.has_value()) {
        return std::nullopt;
    }

    std::array<std::uint8_t, HKDF_SALT_SIZE> salt{};
    if (!fill_random_bytes(salt.data(), salt.size())) {
        return std::nullopt;
    }

    auto session_key = derive_session_key_hkdf(*shared_secret, salt, info, SESSION_KEY_SIZE);
    shared_secret->clear();
    if (!session_key.has_value()) {
        return std::nullopt;
    }

    auto wrapped = encrypt_aes_gcm(dek.data(), dek.size(), *session_key);
    session_key->clear();
    if (!wrapped.has_value()) {
        return std::nullopt;
    }

    WrappedDekPackage package;
    package.sender_ephemeral_pub = ephemeral->public_key;
    package.kdf_salt = salt;
    package.wrapped_dek = std::move(*wrapped);
    return package;
}

std::optional<SecureBytes> CryptoCore::unwrap_dek_e2ee(const WrappedDekPackage& package,
                                                       const SecureBytes& recipient_private_key,
                                                       std::string_view info) {
    if (recipient_private_key.size() != X25519_KEY_SIZE) {
        return std::nullopt;
    }

    auto shared_secret =
        compute_x25519_shared_secret(recipient_private_key, package.sender_ephemeral_pub);
    if (!shared_secret.has_value()) {
        return std::nullopt;
    }

    auto session_key =
        derive_session_key_hkdf(*shared_secret, package.kdf_salt, info, SESSION_KEY_SIZE);
    shared_secret->clear();
    if (!session_key.has_value()) {
        return std::nullopt;
    }

    auto dek = decrypt_aes_gcm_secure(package.wrapped_dek, *session_key);
    session_key->clear();
    if (!dek.has_value() || dek->size() != AES_KEY_SIZE) {
        if (dek.has_value()) {
            dek->clear();
        }
        return std::nullopt;
    }

    return dek;
}

// ============================================================================
// CryptoCore: SHA-256 & Base64 / Base64URL
// ============================================================================

std::string CryptoCore::sha256_hex(const std::uint8_t* data, std::size_t length) {
    if (length > 0 && data == nullptr) {
        throw std::invalid_argument("sha256_hex received null pointer with non-zero length");
    }

    UniqueMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("EVP_DigestInit_ex(SHA-256) failed");
    }
    if (length > 0 && EVP_DigestUpdate(ctx.get(), data, length) != 1) {
        throw std::runtime_error("EVP_DigestUpdate failed");
    }

    std::array<std::uint8_t, SHA256_DIGEST_SIZE> digest{};
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1 ||
        digest_len != SHA256_DIGEST_SIZE) {
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }

    return bytes_to_hex(digest.data(), digest.size());
}

std::string CryptoCore::sha256_hex(const Bytes& data) {
    return sha256_hex(data.data(), data.size());
}

std::string CryptoCore::sha256_hex(std::string_view data) {
    return sha256_hex(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::optional<std::string> CryptoCore::sha256_file_hex(const std::filesystem::path& file_path) {
    std::ifstream in(file_path, std::ios::binary);
    if (!in.is_open()) {
        return std::nullopt;
    }

    UniqueMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
    }

    Bytes buf(FILE_STREAM_CHUNK_SIZE);
    while (true) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const std::streamsize bytes_read = in.gcount();
        if (bytes_read > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(bytes_read)) !=
                1) {
                return std::nullopt;
            }
        }
        if (in.eof()) {
            break;
        }
        if (in.fail()) {
            return std::nullopt;
        }
    }

    std::array<std::uint8_t, SHA256_DIGEST_SIZE> digest{};
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1 ||
        digest_len != SHA256_DIGEST_SIZE) {
        return std::nullopt;
    }

    return bytes_to_hex(digest.data(), digest.size());
}

std::string CryptoCore::base64_encode(const std::uint8_t* data, std::size_t length) {
    static constexpr char STD_ALPHABET[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return encode_base64_impl(data, length, STD_ALPHABET, true);
}

std::string CryptoCore::base64_encode(const Bytes& data) {
    return base64_encode(data.data(), data.size());
}

std::optional<Bytes> CryptoCore::base64_decode(std::string_view encoded) {
    return decode_base64_impl(encoded, false, true);
}

std::optional<SecureBytes> CryptoCore::base64_decode_secure(std::string_view encoded) {
    return decode_base64_secure_impl(encoded, false, true);
}

std::string CryptoCore::base64url_encode(const std::uint8_t* data, std::size_t length) {
    static constexpr char URL_ALPHABET[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return encode_base64_impl(data, length, URL_ALPHABET, false);
}

std::string CryptoCore::base64url_encode(const Bytes& data) {
    return base64url_encode(data.data(), data.size());
}

std::optional<Bytes> CryptoCore::base64url_decode(std::string_view encoded) {
    return decode_base64_impl(encoded, true, false);
}

std::optional<SecureBytes> CryptoCore::base64url_decode_secure(std::string_view encoded) {
    return decode_base64_secure_impl(encoded, true, false);
}

}  // namespace crypto_lab02::crypto
