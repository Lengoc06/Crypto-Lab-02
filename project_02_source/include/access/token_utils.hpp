#pragma once

#include "access/access_types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace crypto_lab02::access {

std::string base64url_encode(const std::uint8_t* data, std::size_t length);
std::string bytes_to_hex_lower(const std::uint8_t* data, std::size_t length);
std::string format_uuid_v4(const std::array<std::uint8_t, 16>& random_bytes);
bool is_valid_token_format(const std::string& raw_token);
std::string build_share_url(const std::string& raw_token,
                            const std::string& base_path = "/api/v1/shares");
std::string strip_url_fragment(const std::string& input);

void secure_wipe(std::string& buffer);
void secure_wipe(std::vector<std::uint8_t>& buffer);

class ITokenProvider {
public:
    virtual ~ITokenProvider() = default;

    virtual bool generate_random_bytes(std::vector<std::uint8_t>& out,
                                       std::size_t length) const = 0;
    virtual std::optional<std::string> generate_share_token(
        std::size_t num_bytes = SHARE_TOKEN_BYTES) const = 0;
    virtual std::optional<std::string> generate_uuid_v4() const = 0;
    virtual std::optional<std::string> sha256_hex(const std::string& input) const = 0;
    virtual bool constant_time_equals(const std::string& lhs,
                                      const std::string& rhs) const = 0;
};

class OpenSslTokenProvider final : public ITokenProvider {
public:
    bool generate_random_bytes(std::vector<std::uint8_t>& out,
                               std::size_t length) const override;
    std::optional<std::string> generate_share_token(
        std::size_t num_bytes = SHARE_TOKEN_BYTES) const override;
    std::optional<std::string> generate_uuid_v4() const override;
    std::optional<std::string> sha256_hex(const std::string& input) const override;
    bool constant_time_equals(const std::string& lhs,
                              const std::string& rhs) const override;
};

}  // namespace crypto_lab02::access
