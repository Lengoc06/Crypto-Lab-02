#include "access/token_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace crypto_lab02::access {

namespace {

constexpr char kBase64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

constexpr char kHexLowerAlphabet[] = "0123456789abcdef";

bool is_base64url_char(char ch) {
    const unsigned char uch = static_cast<unsigned char>(ch);
    return (uch >= 'A' && uch <= 'Z') ||
           (uch >= 'a' && uch <= 'z') ||
           (uch >= '0' && uch <= '9') ||
           uch == '-' || uch == '_';
}

}  // namespace

std::string base64url_encode(const std::uint8_t* data, std::size_t length) {
    if (data == nullptr || length == 0) {
        return {};
    }

    std::string out;
    out.reserve(((length + 2) / 3) * 4);

    std::size_t idx = 0;
    while (idx + 3 <= length) {
        const std::uint32_t triple =
            (static_cast<std::uint32_t>(data[idx]) << 16) |
            (static_cast<std::uint32_t>(data[idx + 1]) << 8) |
            static_cast<std::uint32_t>(data[idx + 2]);
        out.push_back(kBase64UrlAlphabet[(triple >> 18) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[(triple >> 12) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[(triple >> 6) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[triple & 0x3FU]);
        idx += 3;
    }

    const std::size_t remaining = length - idx;
    if (remaining == 1) {
        const std::uint32_t val = static_cast<std::uint32_t>(data[idx]) << 16;
        out.push_back(kBase64UrlAlphabet[(val >> 18) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[(val >> 12) & 0x3FU]);
    } else if (remaining == 2) {
        const std::uint32_t val =
            (static_cast<std::uint32_t>(data[idx]) << 16) |
            (static_cast<std::uint32_t>(data[idx + 1]) << 8);
        out.push_back(kBase64UrlAlphabet[(val >> 18) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[(val >> 12) & 0x3FU]);
        out.push_back(kBase64UrlAlphabet[(val >> 6) & 0x3FU]);
    }

    return out;
}

std::string bytes_to_hex_lower(const std::uint8_t* data, std::size_t length) {
    if (data == nullptr || length == 0) {
        return {};
    }

    std::string out;
    out.reserve(length * 2);
    for (std::size_t i = 0; i < length; ++i) {
        const std::uint8_t byte = data[i];
        out.push_back(kHexLowerAlphabet[(byte >> 4) & 0x0FU]);
        out.push_back(kHexLowerAlphabet[byte & 0x0FU]);
    }
    return out;
}

std::string format_uuid_v4(const std::array<std::uint8_t, 16>& random_bytes) {
    std::array<std::uint8_t, 16> uuid_bytes = random_bytes;
    uuid_bytes[6] = static_cast<std::uint8_t>((uuid_bytes[6] & 0x0FU) | 0x40U);
    uuid_bytes[8] = static_cast<std::uint8_t>((uuid_bytes[8] & 0x3FU) | 0x80U);

    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < uuid_bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        const std::uint8_t byte = uuid_bytes[i];
        out.push_back(kHexLowerAlphabet[(byte >> 4) & 0x0FU]);
        out.push_back(kHexLowerAlphabet[byte & 0x0FU]);
    }
    return out;
}

bool is_valid_token_format(const std::string& raw_token) {
    constexpr std::size_t MIN_TOKEN_LENGTH = 16;
    constexpr std::size_t MAX_TOKEN_LENGTH = 256;

    if (raw_token.size() < MIN_TOKEN_LENGTH || raw_token.size() > MAX_TOKEN_LENGTH) {
        return false;
    }
    for (char ch : raw_token) {
        if (!is_base64url_char(ch)) {
            return false;
        }
    }
    return true;
}

std::string build_share_url(const std::string& raw_token,
                            const std::string& base_path) {
    std::string clean_base = base_path.empty() ? std::string("/api/v1/shares") : base_path;
    while (clean_base.size() > 1 && clean_base.back() == '/') {
        clean_base.pop_back();
    }
    if (clean_base == "/") {
        return "/" + raw_token;
    }
    return clean_base + "/" + raw_token;
}

std::string strip_url_fragment(const std::string& input) {
    const std::size_t hash_pos = input.find('#');
    if (hash_pos == std::string::npos) {
        return input;
    }
    return input.substr(0, hash_pos);
}

}  // namespace crypto_lab02::access
