#include "client/ApiClient.hpp"

#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <utility>

#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

namespace {

constexpr int MOCK_TOKEN_EXPIRES_IN_SECONDS = 3600;
constexpr std::size_t MOCK_TOKEN_RANDOM_BYTES = 24;
constexpr std::size_t MOCK_SHARE_TOKEN_RANDOM_BYTES = 24;
constexpr std::size_t MOCK_ID_RANDOM_BYTES = 8;
constexpr int HTTP_CONNECT_TIMEOUT_SECONDS = 5;
constexpr int HTTP_IO_TIMEOUT_SECONDS = 30;

std::string format_utc_iso8601(std::chrono::system_clock::time_point tp) {
    const std::time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm utc_tm{};
#if defined(_WIN32)
    gmtime_s(&utc_tm, &t);
#else
    gmtime_r(&t, &utc_tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string current_utc_iso8601() {
    return format_utc_iso8601(std::chrono::system_clock::now());
}

std::string random_hex_id(std::size_t num_bytes) {
    const auto bytes = crypto_lab02::crypto::CryptoCore::random_bytes(num_bytes);
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        out.push_back(HEX[(b >> 4) & 0x0FU]);
        out.push_back(HEX[b & 0x0FU]);
    }
    return out;
}

bool write_binary_file(const std::filesystem::path& path,
                       const crypto_lab02::crypto::Bytes& data) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return false;
    }
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    return static_cast<bool>(ofs);
}

std::optional<crypto_lab02::crypto::Bytes> read_binary_file(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return std::nullopt;
    }
    const std::streampos end_pos = ifs.tellg();
    if (end_pos < 0) {
        return std::nullopt;
    }
    const auto size = static_cast<std::size_t>(end_pos);
    ifs.seekg(0, std::ios::beg);
    crypto_lab02::crypto::Bytes buffer(size);
    if (size > 0) {
        ifs.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(size));
        if (!ifs) {
            return std::nullopt;
        }
    }
    return buffer;
}

}  // namespace

ApiClient::ApiClient(const ClientConfig& config) : config_(config) {}

ApiClient::~ApiClient() noexcept {
    if (!mock_storage_dir_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(mock_storage_dir_, ec);
    }
}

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

std::optional<std::string> ApiClient::resolve_mock_token(const std::string& jwt_token) const {
    if (jwt_token.empty()) {
        return std::nullopt;
    }
    const auto it = mock_tokens_.find(jwt_token);
    if (it == mock_tokens_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool ApiClient::ensure_mock_storage_dir() {
    if (!mock_storage_dir_.empty() && std::filesystem::exists(mock_storage_dir_)) {
        return true;
    }
    std::error_code ec;
    const auto base_tmp = std::filesystem::temp_directory_path(ec);
    if (ec) {
        return false;
    }
    mock_storage_dir_ =
        base_tmp / ("crypto_lab02_mock_notes_" + random_hex_id(MOCK_ID_RANDOM_BYTES));
    std::filesystem::create_directories(mock_storage_dir_, ec);
    return !ec;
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
        if (username.size() < 3 || username.size() > 64) {
            return ApiResult{
                false,
                400,
                "username length must be between 3 and 64 characters",
                nlohmann::json{{"error", "username length must be between 3 and 64 characters"}},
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
        mock_tokens_[mock_jwt] = username;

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

ApiResult ApiClient::logout(const std::string& jwt_token) {
    if (jwt_token.empty()) {
        return ApiResult{
            false,
            401,
            "Unauthorized: missing JWT",
            nlohmann::json{{"error", "Unauthorized"}},
        };
    }

    if (config_.mock_mode) {
        const auto it = mock_tokens_.find(jwt_token);
        if (it == mock_tokens_.end()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or already revoked JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }
        mock_tokens_.erase(it);
        return ApiResult{true, 204, "", nlohmann::json::object()};
    }

    auto client = create_http_client();
    auto res = client.Post("/api/v1/auth/logout", make_auth_headers(jwt_token), "", "application/json");
    return parse_http_result(res, "Logout failed");
}

ApiResult ApiClient::get_user_public_key(const std::string& username,
                                         const std::string& jwt_token) {
    if (config_.mock_mode) {
        const auto it = mock_users_.find(username);
        if (it == mock_users_.end()) {
            return ApiResult{
                false,
                404,
                "User not found",
                nlohmann::json{{"error", "User not found"}},
            };
        }
        return ApiResult{
            true,
            200,
            "",
            nlohmann::json{
                {"username", username},
                {"public_key", it->second.public_key_b64},
            },
        };
    }

    auto client = create_http_client();
    auto res = client.Get("/api/v1/users/" + username + "/public-key",
                          make_auth_headers(jwt_token));
    return parse_http_result(res, "Get user public key failed");
}

ApiResult ApiClient::upload_note(const std::string& jwt_token,
                                 const std::string& filename,
                                 const std::string& encrypted_payload_b64,
                                 const std::string& iv_b64,
                                 const std::string& auth_tag_b64,
                                 const std::string& ciphertext_sha256) {
    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }
        if (filename.empty() || encrypted_payload_b64.empty()) {
            return ApiResult{
                false,
                400,
                "filename and encrypted_payload_b64 are required",
                nlohmann::json{{"error", "filename and encrypted_payload_b64 are required"}},
            };
        }

        const auto decoded_opt =
            crypto_lab02::crypto::CryptoCore::base64_decode(encrypted_payload_b64);
        if (!decoded_opt.has_value()) {
            return ApiResult{
                false,
                400,
                "Invalid Base64 encrypted_payload_b64",
                nlohmann::json{{"error", "Invalid Base64 encrypted_payload_b64"}},
            };
        }

        if (!ensure_mock_storage_dir()) {
            return ApiResult{
                false,
                500,
                "Failed to initialize mock temporary storage directory",
                nlohmann::json{{"error", "Mock storage unavailable"}},
            };
        }

        const std::string note_id = "note_" + random_hex_id(MOCK_ID_RANDOM_BYTES);
        const std::filesystem::path enc_path = mock_storage_dir_ / (note_id + ".enc");
        if (!write_binary_file(enc_path, *decoded_opt)) {
            return ApiResult{
                false,
                500,
                "Failed to write mock ciphertext file",
                nlohmann::json{{"error", "Mock storage write failed"}},
            };
        }

        const std::string created_at = current_utc_iso8601();
        mock_notes_.emplace(note_id,
                            MockNoteRecord{
                                note_id,
                                *owner_opt,
                                filename,
                                enc_path,
                                iv_b64,
                                auth_tag_b64,
                                ciphertext_sha256,
                                created_at,
                            });

        return ApiResult{
            true,
            201,
            "",
            nlohmann::json{
                {"note_id", note_id},
                {"filename", filename},
                {"created_at", created_at},
            },
        };
    }

    nlohmann::json payload = {
        {"filename", filename},
        {"encrypted_payload_b64", encrypted_payload_b64},
        {"iv_b64", iv_b64},
        {"auth_tag_b64", auth_tag_b64},
        {"ciphertext_sha256", ciphertext_sha256},
    };

    auto client = create_http_client();
    auto res = client.Post("/api/v1/notes", make_auth_headers(jwt_token), payload.dump(),
                           "application/json");
    return parse_http_result(res, "Upload note failed");
}

ApiResult ApiClient::list_notes(const std::string& jwt_token) {
    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }

        nlohmann::json notes = nlohmann::json::array();
        for (const auto& [id, record] : mock_notes_) {
            if (record.owner_username == *owner_opt) {
                notes.push_back(nlohmann::json{
                    {"note_id", record.note_id},
                    {"filename", record.filename},
                    {"created_at", record.created_at},
                });
            }
        }
        return ApiResult{true, 200, "", std::move(notes)};
    }

    auto client = create_http_client();
    auto res = client.Get("/api/v1/notes", make_auth_headers(jwt_token));
    return parse_http_result(res, "List notes failed");
}

ApiResult ApiClient::download_note(const std::string& jwt_token, const std::string& note_id) {
    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }

        const auto it = mock_notes_.find(note_id);
        if (it == mock_notes_.end()) {
            return ApiResult{
                false,
                404,
                "Note not found",
                nlohmann::json{{"error", "Note not found"}},
            };
        }
        if (it->second.owner_username != *owner_opt) {
            return ApiResult{
                false,
                403,
                "Forbidden: you do not own this note",
                nlohmann::json{{"error", "Forbidden"}},
            };
        }

        const auto bytes_opt = read_binary_file(it->second.ciphertext_path);
        if (!bytes_opt.has_value()) {
            return ApiResult{
                false,
                500,
                "Failed to read mock ciphertext file",
                nlohmann::json{{"error", "Mock storage read failed"}},
            };
        }

        const std::string payload_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(*bytes_opt);
        return ApiResult{
            true,
            200,
            "",
            nlohmann::json{
                {"note_id", it->second.note_id},
                {"filename", it->second.filename},
                {"encrypted_payload_b64", payload_b64},
                {"iv_b64", it->second.iv_b64},
                {"auth_tag_b64", it->second.auth_tag_b64},
                {"ciphertext_sha256", it->second.ciphertext_sha256},
            },
        };
    }

    auto client = create_http_client();
    auto res = client.Get("/api/v1/notes/" + note_id, make_auth_headers(jwt_token));
    return parse_http_result(res, "Download note failed");
}

ApiResult ApiClient::delete_note(const std::string& jwt_token, const std::string& note_id) {
    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }

        const auto it = mock_notes_.find(note_id);
        if (it == mock_notes_.end()) {
            return ApiResult{
                false,
                404,
                "Note not found",
                nlohmann::json{{"error", "Note not found"}},
            };
        }
        if (it->second.owner_username != *owner_opt) {
            return ApiResult{
                false,
                403,
                "Forbidden: you do not own this note",
                nlohmann::json{{"error", "Forbidden"}},
            };
        }

        std::error_code ec;
        std::filesystem::remove(it->second.ciphertext_path, ec);
        mock_notes_.erase(it);

        // Cascade delete associated share links (ON DELETE CASCADE)
        for (auto share_it = mock_shares_.begin(); share_it != mock_shares_.end();) {
            if (share_it->second.note_id == note_id) {
                share_it = mock_shares_.erase(share_it);
            } else {
                ++share_it;
            }
        }

        return ApiResult{true, 204, "", nlohmann::json::object()};
    }

    auto client = create_http_client();
    auto res = client.Delete("/api/v1/notes/" + note_id, make_auth_headers(jwt_token));
    return parse_http_result(res, "Delete note failed");
}

ApiResult ApiClient::create_share(const std::string& jwt_token,
                                  const std::string& note_id,
                                  const ShareCreateRequest& req) {
    if (req.expires_in_seconds <= 0 || req.max_views < 0) {
        return ApiResult{
            false,
            400,
            "Invalid share policy: expires_in_seconds must be > 0 and max_views >= 0",
            nlohmann::json{{"error", "Invalid share policy"}},
        };
    }

    std::string eph_pub_b64;
    std::string kdf_salt_b64;
    std::string wrapped_ct_b64;
    std::string wrapped_iv_b64;
    std::string wrapped_tag_b64;
    std::string wrapped_dek_b64;
    const bool is_e2ee = req.wrapped_dek_package.has_value();

    if (is_e2ee) {
        const auto& pkg = *req.wrapped_dek_package;
        eph_pub_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
            pkg.sender_ephemeral_pub.data(), pkg.sender_ephemeral_pub.size());
        kdf_salt_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(pkg.kdf_salt.data(),
                                                                       pkg.kdf_salt.size());
        wrapped_ct_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(pkg.wrapped_dek.ciphertext);
        wrapped_iv_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
            pkg.wrapped_dek.nonce.data(), pkg.wrapped_dek.nonce.size());
        wrapped_tag_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
            pkg.wrapped_dek.tag.data(), pkg.wrapped_dek.tag.size());
        wrapped_dek_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
            crypto_lab02::crypto::CryptoCore::pack_payload(pkg.wrapped_dek));
    }

    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }

        const auto note_it = mock_notes_.find(note_id);
        if (note_it == mock_notes_.end()) {
            return ApiResult{
                false,
                404,
                "Note not found",
                nlohmann::json{{"error", "Note not found"}},
            };
        }
        if (note_it->second.owner_username != *owner_opt) {
            return ApiResult{
                false,
                403,
                "Forbidden: you do not own this note",
                nlohmann::json{{"error", "Forbidden"}},
            };
        }

        const std::string share_token = crypto_lab02::crypto::CryptoCore::base64url_encode(
            crypto_lab02::crypto::CryptoCore::random_bytes(MOCK_SHARE_TOKEN_RANDOM_BYTES));
        const std::string token_hash = crypto_lab02::crypto::CryptoCore::sha256_hex(share_token);
        const auto expires_at =
            std::chrono::system_clock::now() + std::chrono::seconds(req.expires_in_seconds);

        MockShareRecord record;
        record.token_hash = token_hash;
        record.note_id = note_id;
        record.owner_username = *owner_opt;
        record.expires_at = expires_at;
        record.max_views = req.max_views;
        record.current_views = 0;
        record.require_auth = req.require_auth || is_e2ee;
        record.is_revoked = false;
        record.recipient_username = req.recipient_username;
        record.is_e2ee = is_e2ee;
        record.dh_sender_ephemeral_pub_b64 = eph_pub_b64;
        record.dh_kdf_salt_b64 = kdf_salt_b64;
        record.wrapped_key_ciphertext_b64 = wrapped_ct_b64;
        record.wrapped_key_iv_b64 = wrapped_iv_b64;
        record.wrapped_key_tag_b64 = wrapped_tag_b64;
        record.wrapped_dek_b64 = wrapped_dek_b64;

        mock_shares_.emplace(token_hash, std::move(record));

        const std::string base_url =
            "http://" + config_.server_host + ":" + std::to_string(config_.server_port);
        return ApiResult{
            true,
            201,
            "",
            nlohmann::json{
                {"share_token", share_token},
                {"share_url", base_url + "/share/" + share_token},
                {"expires_at", format_utc_iso8601(expires_at)},
            },
        };
    }

    nlohmann::json payload = {
        {"expires_in_seconds", req.expires_in_seconds},
        {"max_views", req.max_views},
        {"require_auth", req.require_auth || is_e2ee},
    };
    if (req.recipient_username.has_value() && !req.recipient_username->empty()) {
        payload["recipient_username"] = *req.recipient_username;
    }
    if (is_e2ee) {
        payload["e2ee_ephemeral_pub_b64"] = eph_pub_b64;
        payload["e2ee_kdf_salt_b64"] = kdf_salt_b64;
        payload["wrapped_dek_b64"] = wrapped_dek_b64;
        payload["dh_sender_ephemeral_pub_b64"] = eph_pub_b64;
        payload["dh_kdf_salt_b64"] = kdf_salt_b64;
        payload["wrapped_key_ciphertext_b64"] = wrapped_ct_b64;
        payload["wrapped_key_iv_b64"] = wrapped_iv_b64;
        payload["wrapped_key_tag_b64"] = wrapped_tag_b64;
    }

    auto client = create_http_client();
    auto res = client.Post("/api/v1/notes/" + note_id + "/share", make_auth_headers(jwt_token),
                           payload.dump(), "application/json");
    return parse_http_result(res, "Create share failed");
}

ApiResult ApiClient::access_share(const std::string& share_token, const std::string& jwt_token) {
    if (share_token.empty()) {
        return ApiResult{
            false,
            400,
            "share_token is required",
            nlohmann::json{{"error", "share_token is required"}},
        };
    }

    if (config_.mock_mode) {
        // Validation order strictly follows docs/specs/access-control-rules.md Section 2:
        // 1. Token existence (lookup by SHA-256 hash + constant-time verify) -> 404
        const std::string token_hash = crypto_lab02::crypto::CryptoCore::sha256_hex(share_token);
        const auto share_it = mock_shares_.find(token_hash);
        if (share_it == mock_shares_.end() ||
            !crypto_lab02::crypto::CryptoCore::constant_time_equals(share_it->second.token_hash,
                                                                    token_hash)) {
            return ApiResult{
                false,
                404,
                "Share link not found",
                nlohmann::json{{"error", "Share link not found"}},
            };
        }

        auto& share = share_it->second;

        // 2. Revoked check -> 410 Gone
        if (share.is_revoked) {
            return ApiResult{
                false,
                410,
                "Share link has been revoked",
                nlohmann::json{{"error", "Share link has been revoked"}},
            };
        }

        // 3. Expiration check -> 410 Gone
        if (std::chrono::system_clock::now() > share.expires_at) {
            return ApiResult{
                false,
                410,
                "Share link has expired",
                nlohmann::json{{"error", "Share link has expired"}},
            };
        }

        // 4. Authentication & recipient check -> 401 / 403
        if (share.require_auth || share.recipient_username.has_value()) {
            const auto caller_opt = resolve_mock_token(jwt_token);
            if (!caller_opt.has_value()) {
                return ApiResult{
                    false,
                    401,
                    "Authentication required to access this share link",
                    nlohmann::json{{"error", "Authentication required"}},
                };
            }
            if (share.recipient_username.has_value() && !share.recipient_username->empty() &&
                *caller_opt != *share.recipient_username) {
                return ApiResult{
                    false,
                    403,
                    "Forbidden: you are not the intended recipient",
                    nlohmann::json{{"error", "Forbidden"}},
                };
            }
        }

        // 5. Max views check & increment -> 410 Gone
        if (share.max_views > 0) {
            if (share.current_views >= share.max_views) {
                return ApiResult{
                    false,
                    410,
                    "Share link has exceeded maximum views",
                    nlohmann::json{{"error", "Max views exceeded"}},
                };
            }
            ++share.current_views;
        }

        const auto note_it = mock_notes_.find(share.note_id);
        if (note_it == mock_notes_.end()) {
            return ApiResult{
                false,
                404,
                "Underlying note no longer exists",
                nlohmann::json{{"error", "Note not found"}},
            };
        }

        const auto bytes_opt = read_binary_file(note_it->second.ciphertext_path);
        if (!bytes_opt.has_value()) {
            return ApiResult{
                false,
                500,
                "Failed to read mock ciphertext file",
                nlohmann::json{{"error", "Mock storage read failed"}},
            };
        }

        nlohmann::json data = {
            {"note_id", note_it->second.note_id},
            {"filename", note_it->second.filename},
            {"encrypted_payload_b64",
             crypto_lab02::crypto::CryptoCore::base64_encode(*bytes_opt)},
            {"is_e2ee", share.is_e2ee},
        };
        if (share.is_e2ee) {
            data["e2ee_ephemeral_pub_b64"] = share.dh_sender_ephemeral_pub_b64;
            data["e2ee_kdf_salt_b64"] = share.dh_kdf_salt_b64;
            data["wrapped_dek_b64"] = share.wrapped_dek_b64;
            data["dh_sender_ephemeral_pub_b64"] = share.dh_sender_ephemeral_pub_b64;
            data["dh_kdf_salt_b64"] = share.dh_kdf_salt_b64;
            data["wrapped_key_ciphertext_b64"] = share.wrapped_key_ciphertext_b64;
            data["wrapped_key_iv_b64"] = share.wrapped_key_iv_b64;
            data["wrapped_key_tag_b64"] = share.wrapped_key_tag_b64;
        }

        return ApiResult{true, 200, "", std::move(data)};
    }

    auto client = create_http_client();
    auto res = client.Get("/api/v1/shares/" + share_token, make_auth_headers(jwt_token));
    return parse_http_result(res, "Access share link failed");
}

ApiResult ApiClient::revoke_share(const std::string& jwt_token, const std::string& share_token) {
    if (share_token.empty()) {
        return ApiResult{
            false,
            400,
            "share_token is required",
            nlohmann::json{{"error", "share_token is required"}},
        };
    }

    if (config_.mock_mode) {
        const auto owner_opt = resolve_mock_token(jwt_token);
        if (!owner_opt.has_value()) {
            return ApiResult{
                false,
                401,
                "Unauthorized: invalid or missing JWT",
                nlohmann::json{{"error", "Unauthorized"}},
            };
        }

        const std::string token_hash = crypto_lab02::crypto::CryptoCore::sha256_hex(share_token);
        const auto share_it = mock_shares_.find(token_hash);
        if (share_it == mock_shares_.end()) {
            return ApiResult{
                false,
                404,
                "Share link not found",
                nlohmann::json{{"error", "Share link not found"}},
            };
        }
        if (share_it->second.owner_username != *owner_opt) {
            return ApiResult{
                false,
                403,
                "Forbidden: you do not own this share link",
                nlohmann::json{{"error", "Forbidden"}},
            };
        }
        if (share_it->second.is_revoked) {
            return ApiResult{
                false,
                410,
                "Share link is already revoked",
                nlohmann::json{{"error", "Already revoked"}},
            };
        }

        share_it->second.is_revoked = true;
        return ApiResult{true, 204, "", nlohmann::json::object()};
    }

    auto client = create_http_client();
    auto res = client.Delete("/api/v1/shares/" + share_token, make_auth_headers(jwt_token));
    return parse_http_result(res, "Revoke share failed");
}

}  // namespace crypto_lab02::client
