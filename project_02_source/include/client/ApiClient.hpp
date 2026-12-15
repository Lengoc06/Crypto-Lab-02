#pragma once

#include <filesystem>
#include <optional>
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
    ~ApiClient() noexcept;

    ApiClient(const ApiClient&) = delete;
    ApiClient& operator=(const ApiClient&) = delete;

    const ClientConfig& config() const noexcept;

    ApiResult register_user(const std::string& username,
                            const std::string& password,
                            const std::string& public_key_b64);

    ApiResult login(const std::string& username, const std::string& password);

    ApiResult upload_note(const std::string& jwt_token,
                          const std::string& filename,
                          const std::string& encrypted_payload_b64,
                          const std::string& iv_b64,
                          const std::string& auth_tag_b64,
                          const std::string& ciphertext_sha256);

    ApiResult list_notes(const std::string& jwt_token);

    ApiResult download_note(const std::string& jwt_token, const std::string& note_id);

    ApiResult delete_note(const std::string& jwt_token, const std::string& note_id);

    static httplib::Headers make_auth_headers(const std::string& jwt_token);
    static httplib::Headers make_auth_headers(const SessionManager& session);

private:
    struct MockUserRecord {
        std::string password_sha256;
        std::string public_key_b64;
    };

    struct MockNoteRecord {
        std::string note_id;
        std::string owner_username;
        std::string filename;
        std::filesystem::path ciphertext_path;
        std::string iv_b64;
        std::string auth_tag_b64;
        std::string ciphertext_sha256;
        std::string created_at;
    };

    httplib::Client create_http_client() const;
    static ApiResult parse_http_result(const httplib::Result& res,
                                       const std::string& default_error);
    std::optional<std::string> resolve_mock_token(const std::string& jwt_token) const;
    bool ensure_mock_storage_dir();

    ClientConfig config_;
    std::filesystem::path mock_storage_dir_;
    std::unordered_map<std::string, MockUserRecord> mock_users_;
    std::unordered_map<std::string, std::string> mock_tokens_;
    std::unordered_map<std::string, MockNoteRecord> mock_notes_;
};

}  // namespace crypto_lab02::client
