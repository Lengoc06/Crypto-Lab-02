#pragma once

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "client/ClientConfig.hpp"
#include "client/SessionManager.hpp"
#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

struct ApiResult {
    bool ok = false;
    int status_code = 0;
    std::string error_message;
    nlohmann::json data = nlohmann::json::object();
};

struct ShareCreateRequest {
    int expires_in_seconds = 300;
    int max_views = 1;  // 0 = unlimited
    bool require_auth = false;
    std::optional<std::string> recipient_username;
    std::optional<crypto_lab02::crypto::WrappedDekPackage> wrapped_dek_package;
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

    ApiResult logout(const std::string& jwt_token);

    ApiResult get_user_public_key(const std::string& username,
                                  const std::string& jwt_token = "");

    ApiResult upload_note(const std::string& jwt_token,
                          const std::string& filename,
                          const std::string& encrypted_payload_b64,
                          const std::string& iv_b64,
                          const std::string& auth_tag_b64,
                          const std::string& ciphertext_sha256);

    ApiResult list_notes(const std::string& jwt_token);

    ApiResult download_note(const std::string& jwt_token, const std::string& note_id);

    ApiResult delete_note(const std::string& jwt_token, const std::string& note_id);

    ApiResult create_share(const std::string& jwt_token,
                           const std::string& note_id,
                           const ShareCreateRequest& req);

    ApiResult access_share(const std::string& share_token,
                           const std::string& jwt_token = "");

    ApiResult revoke_share(const std::string& jwt_token, const std::string& share_token);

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

    struct MockShareRecord {
        std::string token_hash;
        std::string note_id;
        std::string owner_username;
        std::chrono::system_clock::time_point expires_at;
        int max_views = 1;
        int current_views = 0;
        bool require_auth = false;
        bool is_revoked = false;
        std::optional<std::string> recipient_username;
        bool is_e2ee = false;
        std::string dh_sender_ephemeral_pub_b64;
        std::string dh_kdf_salt_b64;
        std::string wrapped_key_ciphertext_b64;
        std::string wrapped_key_iv_b64;
        std::string wrapped_key_tag_b64;
        std::string wrapped_dek_b64;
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
    std::unordered_map<std::string, MockShareRecord> mock_shares_;
};

}  // namespace crypto_lab02::client
