#pragma once

#include "client/vault.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <optional>
#include <sstream>

namespace crypto_lab02::client {

using Json = nlohmann::json;
inline constexpr char API[] = "/api/v1";

struct Secret {
    std::string value;
    ~Secret();
};

void prompt_secret(const char* label, Secret& secret);
std::string argument(std::istringstream& command);
int number(std::string_view value, int min, int max);
std::string account_name(std::string name);

class Cli {
public:
    Cli(std::filesystem::path vault_path, int port);
    void run();

private:
    Json request(const std::string& path, const char* method = "GET", const Json& body = {},
                 bool authenticated = true);
    Json auth_request(const char* path, Json body, Secret& password);
    void register_user(const std::string& account);
    void login(const std::string& account);
    void logout();
    void execute(const std::string& verb, std::istringstream& command);

    Vault& unlocked();
    std::string note_path(std::istringstream& command, std::string& id);
    void upload(const std::filesystem::path& file);
    static void save_plaintext(const std::filesystem::path& output, const Json& response,
                               const crypto::SecureBytes& key);
    void share(std::istringstream& command, bool e2ee);
    std::string share_path(std::string_view link) const;
    void open_share(const std::filesystem::path& output);

    std::filesystem::path path_;
    std::string origin_;
    httplib::Client http_;
    Secret token_;
    std::optional<Vault> vault_;
};

}  // namespace crypto_lab02::client
