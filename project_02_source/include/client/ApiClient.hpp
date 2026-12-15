#pragma once

#include <string>
#include <unordered_map>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "client/ClientConfig.hpp"
#include "client/SessionManager.hpp"

namespace crypto_lab02::client {

struct ApiResult {
    bool ok = false;
    int status_code = 0;
    std::string error_message;
    nlohmann::json data = nlohmann::json::object();
};

class ApiClient {
public:
    explicit ApiClient(const ClientConfig& config);

    const ClientConfig& config() const noexcept;

    ApiResult register_user(const std::string& username,
                            const std::string& password,
                            const std::string& public_key_b64);

    ApiResult login(const std::string& username, const std::string& password);

    static httplib::Headers make_auth_headers(const std::string& jwt_token);
    static httplib::Headers make_auth_headers(const SessionManager& session);

private:
    struct MockUserRecord {
        std::string password_sha256;
        std::string public_key_b64;
    };

    httplib::Client create_http_client() const;
    static ApiResult parse_http_result(const httplib::Result& res,
                                       const std::string& default_error);

    ClientConfig config_;
    std::unordered_map<std::string, MockUserRecord> mock_users_;
};

}  // namespace crypto_lab02::client

