#include "client/ApiClient.hpp"

#include <utility>

#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

namespace {

constexpr int MOCK_TOKEN_EXPIRES_IN_SECONDS = 3600;
constexpr std::size_t MOCK_TOKEN_RANDOM_BYTES = 24;
constexpr int HTTP_CONNECT_TIMEOUT_SECONDS = 5;
constexpr int HTTP_IO_TIMEOUT_SECONDS = 15;

}  // namespace

ApiClient::ApiClient(const ClientConfig& config) : config_(config) {}

const ClientConfig& ApiClient::config() const noexcept {
    return config_;
}

httplib::Headers ApiClient::make_auth_headers(const std::string& jwt_token) {
    if (jwt_token.empty()) {
        return {};
    }
    return {{"Authorization", "Bearer " + jwt_token}};
}

httplib::Headers ApiClient::make_auth_headers(const SessionManager& session) {
    if (!session.is_authenticated()) {
        return {};
    }
    return make_auth_headers(session.jwt_token());
}

httplib::Client ApiClient::create_http_client() const {
    httplib::Client client(config_.server_host, config_.server_port);
    client.set_connection_timeout(HTTP_CONNECT_TIMEOUT_SECONDS, 0);
    client.set_read_timeout(HTTP_IO_TIMEOUT_SECONDS, 0);
    client.set_write_timeout(HTTP_IO_TIMEOUT_SECONDS, 0);
    return client;
}

ApiResult ApiClient::parse_http_result(const httplib::Result& res,
                                       const std::string& default_error) {
    ApiResult result;
    if (!res) {
        result.ok = false;
        result.status_code = 0;
        result.error_message = "HTTP request failed: " + httplib::to_string(res.error());
        return result;
    }

    result.status_code = res->status;
    if (!res->body.empty()) {
        try {
            result.data = nlohmann::json::parse(res->body);
        } catch (const nlohmann::json::parse_error&) {
            result.data = nlohmann::json::object();
        }
    }

    if (res->status >= 200 && res->status < 300) {
        result.ok = true;
        return result;
    }

    result.ok = false;
    if (result.data.is_object()) {
        if (result.data.contains("error") && result.data["error"].is_string()) {
            result.error_message = result.data["error"].get<std::string>();
        } else if (result.data.contains("message") && result.data["message"].is_string()) {
            result.error_message = result.data["message"].get<std::string>();
        }
    }
    if (result.error_message.empty()) {
        result.error_message = default_error + " (HTTP " + std::to_string(res->status) + ")";
    }
    return result;
}

ApiResult ApiClient::register_user(const std::string& username,
                                   const std::string& password,
                                   const std::string& public_key_b64) {
    if (config_.mock_mode) {
        if (username.empty() || password.empty() || public_key_b64.empty()) {
            return ApiResult{
                false,
                400,
                "username, password, and public_key are required",
                nlohmann::json{{"error", "username, password, and public_key are required"}},
            };
        }

        if (mock_users_.find(username) != mock_users_.end()) {
            return ApiResult{
                false,
                409,
                "Username already exists",
                nlohmann::json{{"error", "Username already exists"}},
            };
        }

        mock_users_.emplace(
            username,
            MockUserRecord{
                crypto_lab02::crypto::CryptoCore::sha256_hex(password),
                public_key_b64,
            });

        return ApiResult{
            true,
            201,
            "",
            nlohmann::json{
                {"message", "User registered successfully"},
                {"username", username},
            },
        };
    }

    nlohmann::json payload = {
        {"username", username},
        {"password", password},
        {"public_key", public_key_b64},
    };
    std::string body = payload.dump();

    auto client = create_http_client();
    auto res = client.Post("/api/v1/auth/register", body, "application/json");

    if (payload.contains("password") && payload["password"].is_string()) {
        auto& pw_ref = payload["password"].get_ref<std::string&>();
        crypto_lab02::crypto::CryptoCore::secure_zero(pw_ref.data(), pw_ref.size());
        pw_ref.clear();
    }
    crypto_lab02::crypto::CryptoCore::secure_zero(body.data(), body.size());
    body.clear();

    return parse_http_result(res, "Registration failed");
}

ApiResult ApiClient::login(const std::string& username, const std::string& password) {
    if (config_.mock_mode) {
        const auto it = mock_users_.find(username);
        const std::string candidate_hash = crypto_lab02::crypto::CryptoCore::sha256_hex(password);
        if (it == mock_users_.end() ||
            !crypto_lab02::crypto::CryptoCore::constant_time_equals(it->second.password_sha256,
                                                                    candidate_hash)) {
            return ApiResult{
                false,
                401,
                "Invalid username or password",
                nlohmann::json{{"error", "Invalid username or password"}},
            };
        }

        const auto random_part = crypto_lab02::crypto::CryptoCore::base64url_encode(
            crypto_lab02::crypto::CryptoCore::random_bytes(MOCK_TOKEN_RANDOM_BYTES));
        const std::string mock_jwt = "mock.jwt." + random_part;

        return ApiResult{
            true,
            200,
            "",
            nlohmann::json{
                {"access_token", mock_jwt},
                {"expires_in", MOCK_TOKEN_EXPIRES_IN_SECONDS},
            },
        };
    }

    nlohmann::json payload = {
        {"username", username},
        {"password", password},
    };
    std::string body = payload.dump();

    auto client = create_http_client();
    auto res = client.Post("/api/v1/auth/login", body, "application/json");

    if (payload.contains("password") && payload["password"].is_string()) {
        auto& pw_ref = payload["password"].get_ref<std::string&>();
        crypto_lab02::crypto::CryptoCore::secure_zero(pw_ref.data(), pw_ref.size());
        pw_ref.clear();
    }
    crypto_lab02::crypto::CryptoCore::secure_zero(body.data(), body.size());
    body.clear();

    return parse_http_result(res, "Login failed");
}

}  // namespace crypto_lab02::client
