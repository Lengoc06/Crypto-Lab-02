#pragma once

#include <iostream>
#include <optional>
#include <string>
#include <unordered_map>

#include "client/ApiClient.hpp"
#include "client/ClientConfig.hpp"
#include "client/SessionManager.hpp"
#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

struct ParsedShareUrl {
    std::string token;
    std::string key_b64url;
};

class CliApp {
public:
    explicit CliApp(const ClientConfig& config,
                    std::istream& in = std::cin,
                    std::ostream& out = std::cout);
    ~CliApp() noexcept;

    CliApp(const CliApp&) = delete;
    CliApp& operator=(const CliApp&) = delete;

    int run();

    static std::optional<ParsedShareUrl> parse_share_url(const std::string& url);

private:
    struct LocalKeyRecord {
        std::string public_key_b64;
        crypto_lab02::crypto::SecureBytes private_key;
    };

    void print_unauthenticated_menu() const;
    void print_authenticated_menu() const;

    bool handle_unauthenticated_choice(const std::string& choice);
    bool handle_authenticated_choice(const std::string& choice);

    void handle_register();
    void handle_login();
    void handle_logout();
    void handle_upload_note();
    void handle_list_notes();
    void handle_download_note();
    void handle_share_note();
    void handle_revoke_share();
    void handle_delete_note();
    void handle_open_share_link();

    void print_share_error(const std::string& action, const ApiResult& res) const;
    std::string make_base_url() const;
    bool read_line(const std::string& prompt, std::string& out_value);
    std::string read_password_masked(const std::string& prompt);

    ClientConfig config_;
    SessionManager session_;
    ApiClient api_client_;
    std::unordered_map<std::string, LocalKeyRecord> local_keys_;
    std::istream& in_;
    std::ostream& out_;
};

}  // namespace crypto_lab02::client
