#include "cli.hpp"

#include "access/token_utils.hpp"
#include "protocol.hpp"

#include <termios.h>
#include <unistd.h>

#include <charconv>
#include <iomanip>
#include <iostream>
#include <utility>

namespace crypto_lab02::client {

namespace fs = std::filesystem;
using crypto::CryptoCore;

namespace {
const char* HELP =
    "register USER            login USER                logout\n"
    "fingerprint              list                      quit\n"
    "upload FILE              download NOTE_ID OUTPUT   delete NOTE_ID\n"
    "share NOTE_ID SECONDS MAX_VIEWS [auth]\n"
    "share-e2ee NOTE_ID USER FINGERPRINT SECONDS MAX_VIEWS\n"
    "open OUTPUT              revoke\n"
    "Use quotes around filenames containing spaces. 0 views means unlimited.\n";

class HideInput {
public:
    HideInput() {
        if (::isatty(STDIN_FILENO) == 0) {
            return;
        }
        if (::tcgetattr(STDIN_FILENO, &original_) != 0) {
            throw std::runtime_error("Could not read terminal settings");
        }
        auto hidden = original_;
        hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0) {
            throw std::runtime_error("Could not hide terminal input");
        }
        active_ = true;
    }
    ~HideInput() {
        if (active_) {
            ::tcsetattr(STDIN_FILENO, TCSANOW, &original_);
            std::cout << '\n';
        }
    }

private:
    termios original_{};
    bool active_ = false;
};

}  // namespace

Secret::~Secret() { access::secure_wipe(value); }

void prompt_secret(const char* label, Secret& secret) {
    std::cout << label << std::flush;
    const HideInput hidden;
    if (!std::getline(std::cin, secret.value)) {
        throw std::runtime_error("Input ended");
    }
}

std::string argument(std::istringstream& command) {
    std::string value;
    if (!(command >> std::quoted(value)) || value.empty()) {
        throw std::invalid_argument("Missing argument. Type help for commands.");
    }
    return value;
}

int number(std::string_view value, int min, int max) {
    int result = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, result);
    if (parsed.ec != std::errc{} || parsed.ptr != end || result < min || result > max) {
        throw std::invalid_argument("Number out of range");
    }
    return result;
}

std::string account_name(std::string name) {
    if (name.size() < 3 || name.size() > 64) {
        throw std::invalid_argument("Invalid username");
    }
    for (auto& ch : name) {
        if (ch >= 'A' && ch <= 'Z') {
            ch += 'a' - 'A';
        }
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')) {
            throw std::invalid_argument("Invalid username");
        }
    }
    return name;
}

Cli::Cli(fs::path vault_path, int port)
    : path_(std::move(vault_path)), origin_("http://127.0.0.1:" + std::to_string(port)),
      http_("127.0.0.1", port) {
    http_.set_connection_timeout(3);
    http_.set_read_timeout(60);
    http_.set_payload_max_length(MAX_JSON_BYTES);
}

void Cli::run() {
    std::cout << HELP;
    std::string line;
    while (std::cout << "> " << std::flush, std::getline(std::cin, line)) {
        std::istringstream command(line);
        std::string verb;
        if (!(command >> verb)) {
            continue;
        }
        if (verb == "quit") {
            break;
        }
        try {
            execute(verb, command);
        } catch (const Json::exception&) {
            std::cerr << "Invalid response from server\n";
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
        }
    }
    if (!token_.value.empty()) {
        try {
            logout();
        } catch (...) {
            std::cerr << "The session will expire on the server\n";
        }
    }
}

Json Cli::request(const std::string& path, const char* method, const Json& body,
             bool authenticated) {
    httplib::Headers headers;
    if (authenticated && !token_.value.empty()) {
        headers.emplace("Authorization", "Bearer " + token_.value);
    }
    httplib::Result result;
    if (std::string_view(method) == "POST") {
        Secret serialized{body.dump()};
        result = http_.Post(path, headers, serialized.value, "application/json");
    } else if (std::string_view(method) == "DELETE") {
        result = http_.Delete(path, headers);
    } else {
        result = http_.Get(path, headers);
    }
    if (!result) {
        throw std::runtime_error("Could not reach local server");
    }
    if (result->status >= 200 && result->status < 300) {
        return result->body.empty() ? Json{} : Json::parse(result->body);
    }

    const auto error = Json::parse(result->body, nullptr, false);
    std::string message = "HTTP " + std::to_string(result->status);
    if (error.is_object() && error.contains("error") && error["error"].is_string()) {
        message += ". " + error["error"].get<std::string>();
    }
    throw std::runtime_error(message);
}

Json Cli::auth_request(const char* path, Json body, Secret& password) {
    auto& field = body["password"] = std::move(password.value);
    struct WipeField {
        std::string& value;
        ~WipeField() { access::secure_wipe(value); }
    };
    const WipeField wipe{field.get_ref<std::string&>()};
    return request(std::string(API) + path, "POST", body, false);
}

void Cli::register_user(const std::string& account) {
    Secret password, passphrase;
    prompt_secret("Account password: ", password);
    prompt_secret("Separate vault passphrase: ", passphrase);
    if (password.value == passphrase.value) {
        throw std::invalid_argument("Use distinct account and vault passwords");
    }
    if (password.value.size() < 12 || password.value.size() > 1024) {
        throw std::invalid_argument("Account password must be 12–1024 bytes");
    }
    auto vault = fs::exists(path_) ? Vault::open(path_, account, passphrase.value)
                                   : Vault::create(path_, account, passphrase.value);
    Json body{{"username", account},
              {"public_key", CryptoCore::base64_encode(vault.public_key().data(), vault.public_key().size())}};
    auth_request("/auth/register", std::move(body), password);
    std::cout << "Registered " << account << '\n';
}

void Cli::login(const std::string& account) {
    if (!token_.value.empty()) {
        throw std::runtime_error("Log out of the current session first");
    }
    Secret password, passphrase;
    prompt_secret("Account password: ", password);
    prompt_secret("Vault passphrase: ", passphrase);
    auto vault = Vault::open(path_, account, passphrase.value);
    Json body{{"username", account}};
    auto response = auth_request("/auth/login", std::move(body), password);
    token_.value = std::move(response.at("access_token").get_ref<std::string&>());
    vault_.emplace(std::move(vault));
    std::cout << "Logged in as " << account << '\n';
}

void Cli::logout() {
    try {
        request(std::string(API) + "/auth/logout", "POST", Json::object());
    } catch (...) {
        access::secure_wipe(token_.value);
        vault_.reset();
        throw;
    }
    access::secure_wipe(token_.value);
    vault_.reset();
}

void Cli::execute(const std::string& verb, std::istringstream& command) {
    if (verb == "help") {
        std::cout << HELP;
    } else if (verb == "register") {
        register_user(account_name(argument(command)));
    } else if (verb == "login") {
        login(account_name(argument(command)));
    } else if (verb == "logout") {
        logout();
    } else if (verb == "fingerprint") {
        const auto& pub = unlocked().public_key();
        std::cout << CryptoCore::sha256_hex(pub.data(), pub.size()) << '\n';
    } else if (verb == "upload") {
        upload(argument(command));
    } else if (verb == "list") {
        const auto notes = request(std::string(API) + "/notes");
        for (const auto& note : notes) {
            std::cout << note.at("note_id").get<std::string>() << "  "
                      << note.at("filename").get<std::string>() << '\n';
        }
    } else if (verb == "download" || verb == "delete") {
        std::string id;
        const auto path = note_path(command, id);
        if (verb == "download") {
            const auto output = argument(command);
            save_plaintext(output, request(path), unlocked().note_key(id));
            std::cout << "Saved " << output << '\n';
        } else {
            auto& vault = unlocked();
            request(path, "DELETE");
            vault.delete_note(id);
            std::cout << "Deleted\n";
        }
    } else if (verb == "share" || verb == "share-e2ee") {
        share(command, verb == "share-e2ee");
    } else if (verb == "open") {
        const auto output = argument(command);
        open_share(output);
        std::cout << "Saved " << output << '\n';
    } else if (verb == "revoke") {
        Secret link;
        prompt_secret("Share URL: ", link);
        request(share_path(link.value), "DELETE");
        std::cout << "Revoked\n";
    } else {
        throw std::invalid_argument("Unknown command. Type help.");
    }
}


}  // namespace crypto_lab02::client
