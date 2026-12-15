#include "client/CliApp.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

#if defined(_WIN32)
#include <conio.h>
#include <cstdio>
#include <io.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace crypto_lab02::client {

namespace {

std::string trim(std::string value) {
    const auto is_space = [](unsigned char ch) { return std::isspace(ch) != 0; };
    value.erase(value.begin(), std::find_if_not(value.begin(), value.end(), is_space));
    value.erase(std::find_if_not(value.rbegin(), value.rend(), is_space).base(), value.end());
    return value;
}

void wipe_string(std::string& secret) noexcept {
    if (!secret.empty()) {
        crypto_lab02::crypto::CryptoCore::secure_zero(secret.data(), secret.size());
        secret.clear();
    }
}

#if !defined(_WIN32)
class TermiosGuard {
public:
    explicit TermiosGuard(int fd) noexcept : fd_(fd) {
        if (::tcgetattr(fd_, &orig_) != 0) {
            return;
        }
        termios raw = orig_;
        raw.c_lflag &= ~static_cast<tcflag_t>(ECHO | ICANON);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (::tcsetattr(fd_, TCSANOW, &raw) == 0) {
            active_ = true;
        }
    }

    ~TermiosGuard() noexcept {
        if (active_) {
            (void)::tcsetattr(fd_, TCSANOW, &orig_);
        }
    }

    TermiosGuard(const TermiosGuard&) = delete;
    TermiosGuard& operator=(const TermiosGuard&) = delete;

    bool active() const noexcept { return active_; }

private:
    int fd_ = -1;
    termios orig_{};
    bool active_ = false;
};
#endif

}  // namespace

CliApp::CliApp(const ClientConfig& config, std::istream& in, std::ostream& out)
    : config_(config), api_client_(config), in_(in), out_(out) {}

CliApp::~CliApp() noexcept {
    session_.clear();
    local_keys_.clear();
}

int CliApp::run() {
    out_ << "=== Crypto-Lab-02 Secure Note Client ===\n";
    if (config_.mock_mode) {
        out_ << "Mode: MOCK (in-memory simulated API)\n";
    } else {
        out_ << "Mode: LIVE (" << config_.server_host << ":" << config_.server_port << ")\n";
    }

    bool running = true;
    while (running) {
        if (!session_.is_authenticated()) {
            print_unauthenticated_menu();
        } else {
            print_authenticated_menu();
        }

        std::string choice;
        if (!read_line("Select an option: ", choice)) {
            out_ << "\nExiting...\n";
            break;
        }
        choice = trim(std::move(choice));

        if (!session_.is_authenticated()) {
            running = handle_unauthenticated_choice(choice);
        } else {
            running = handle_authenticated_choice(choice);
        }
    }

    session_.clear();
    return 0;
}

void CliApp::print_unauthenticated_menu() const {
    out_ << "\n--- Main Menu (Not Logged In) ---\n"
         << "1. Register\n"
         << "2. Login\n"
         << "3. Open Share Link [TODO - Phase 2B]\n"
         << "0. Exit\n";
}

void CliApp::print_authenticated_menu() const {
    out_ << "\n--- Main Menu (User: " << session_.username() << ") ---\n"
         << "1. Upload Note [TODO - Phase 2B]\n"
         << "2. List Notes [TODO - Phase 2B]\n"
         << "3. Download & Decrypt [TODO - Phase 2B]\n"
         << "4. Share Note [TODO - Phase 2B]\n"
         << "5. Revoke Share [TODO - Phase 2B]\n"
         << "6. Delete Note [TODO - Phase 2B]\n"
         << "7. Logout\n"
         << "0. Exit\n";
}

bool CliApp::handle_unauthenticated_choice(const std::string& choice) {
    if (choice == "1") {
        handle_register();
        return true;
    }
    if (choice == "2") {
        handle_login();
        return true;
    }
    if (choice == "3") {
        out_ << "[TODO - Phase 2B] Open Share Link\n";
        return true;
    }
    if (choice == "0") {
        session_.clear();
        out_ << "Goodbye.\n";
        return false;
    }
    out_ << "Invalid option. Please try again.\n";
    return true;
}

bool CliApp::handle_authenticated_choice(const std::string& choice) {
    if (choice == "1") {
        out_ << "[TODO - Phase 2B] Upload Note\n";
        return true;
    }
    if (choice == "2") {
        out_ << "[TODO - Phase 2B] List Notes\n";
        return true;
    }
    if (choice == "3") {
        out_ << "[TODO - Phase 2B] Download & Decrypt\n";
        return true;
    }
    if (choice == "4") {
        out_ << "[TODO - Phase 2B] Share Note\n";
        return true;
    }
    if (choice == "5") {
        out_ << "[TODO - Phase 2B] Revoke Share\n";
        return true;
    }
    if (choice == "6") {
        out_ << "[TODO - Phase 2B] Delete Note\n";
        return true;
    }
    if (choice == "7") {
        handle_logout();
        return true;
    }
    if (choice == "0") {
        session_.clear();
        out_ << "Goodbye.\n";
        return false;
    }
    out_ << "Invalid option. Please try again.\n";
    return true;
}

void CliApp::handle_register() {
    std::string username;
    if (!read_line("Username: ", username)) {
        return;
    }
    username = trim(std::move(username));
    if (username.empty()) {
        out_ << "Error: Username cannot be empty.\n";
        return;
    }

    std::string password = read_password_masked("Password: ");
    if (password.empty()) {
        out_ << "Error: Password cannot be empty.\n";
        return;
    }

    auto keypair_opt = crypto_lab02::crypto::CryptoCore::generate_x25519_keypair();
    if (!keypair_opt.has_value()) {
        crypto_lab02::crypto::CryptoCore::secure_zero(password.data(), password.size());
        password.clear();
        out_ << "Error: Failed to generate X25519 keypair.\n";
        return;
    }

    const std::string public_key_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
        keypair_opt->public_key.data(), keypair_opt->public_key.size());

    const ApiResult res = api_client_.register_user(username, password, public_key_b64);
    crypto_lab02::crypto::CryptoCore::secure_zero(password.data(), password.size());
    password.clear();

    if (!res.ok) {
        out_ << "Register failed (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    local_keys_[username] = LocalKeyRecord{public_key_b64, std::move(keypair_opt->private_key)};
    out_ << "Registration successful for user '" << username << "'. You can now log in.\n";
}

void CliApp::handle_login() {
    std::string username;
    if (!read_line("Username: ", username)) {
        return;
    }
    username = trim(std::move(username));
    if (username.empty()) {
        out_ << "Error: Username cannot be empty.\n";
        return;
    }

    std::string password = read_password_masked("Password: ");
    if (password.empty()) {
        out_ << "Error: Password cannot be empty.\n";
        return;
    }

    ApiResult res = api_client_.login(username, password);
    crypto_lab02::crypto::CryptoCore::secure_zero(password.data(), password.size());
    password.clear();

    if (!res.ok) {
        out_ << "Login failed (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    if (!res.data.is_object() || !res.data.contains("access_token") ||
        !res.data["access_token"].is_string()) {
        out_ << "Login failed: Server response missing access_token.\n";
        return;
    }

    auto& token_ref = res.data["access_token"].get_ref<std::string&>();
    std::string jwt_token = std::move(token_ref);
    wipe_string(token_ref);

    std::string public_key_b64;
    crypto_lab02::crypto::SecureBytes private_key;

    const auto key_it = local_keys_.find(username);
    if (key_it != local_keys_.end()) {
        public_key_b64 = key_it->second.public_key_b64;
        private_key = crypto_lab02::crypto::SecureBytes(key_it->second.private_key.data(),
                                                        key_it->second.private_key.size());
    }

    session_.set_session(username, std::move(jwt_token), std::move(public_key_b64),
                         std::move(private_key));
    out_ << "Login successful. Welcome, " << session_.username() << "!\n";
}

void CliApp::handle_logout() {
    session_.clear();
    out_ << "Logged out. Session cleared from memory.\n";
}

bool CliApp::read_line(const std::string& prompt, std::string& out_value) {
    out_ << prompt;
    out_.flush();
    return static_cast<bool>(std::getline(in_, out_value));
}

std::string CliApp::read_password_masked(const std::string& prompt) {
    out_ << prompt;
    out_.flush();

    std::string password;

#if defined(_WIN32)
    if (&in_ == &std::cin && _isatty(_fileno(stdin))) {
        while (true) {
            const int ch = _getch();
            if (ch == '\r' || ch == '\n') {
                out_ << '\n';
                out_.flush();
                break;
            }
            if (ch == 3 || ch == 4 || ch == EOF) {
                wipe_string(password);
                out_ << '\n';
                out_.flush();
                break;
            }
            if (ch == 0 || ch == 0xE0) {
                (void)_getch();
                continue;
            }
            if (ch == '\b' || ch == 127) {
                if (!password.empty()) {
                    password.back() = '\0';
                    password.pop_back();
                    out_ << "\b \b";
                    out_.flush();
                }
                continue;
            }
            if (ch >= 32 && ch < 127) {
                password.push_back(static_cast<char>(ch));
                out_ << '*';
                out_.flush();
            }
        }
        return password;
    }
#else
    if (&in_ == &std::cin && ::isatty(STDIN_FILENO) != 0) {
        TermiosGuard guard(STDIN_FILENO);
        if (guard.active()) {
            char ch = '\0';
            while (::read(STDIN_FILENO, &ch, 1) == 1) {
                if (ch == '\r' || ch == '\n') {
                    out_ << '\n';
                    out_.flush();
                    break;
                }
                if (ch == 0x04) {  // Ctrl+D (EOF)
                    if (password.empty()) {
                        in_.setstate(std::ios::eofbit);
                    }
                    out_ << '\n';
                    out_.flush();
                    break;
                }
                if (ch == 127 || ch == '\b') {
                    if (!password.empty()) {
                        password.back() = '\0';
                        password.pop_back();
                        out_ << "\b \b";
                        out_.flush();
                    }
                    continue;
                }
                if (std::isprint(static_cast<unsigned char>(ch)) != 0) {
                    password.push_back(ch);
                    out_ << '*';
                    out_.flush();
                }
            }
            return password;
        }
    }
#endif

    if (std::getline(in_, password)) {
        if (!password.empty() && password.back() == '\r') {
            password.pop_back();
        }
    }
    return password;
}

}  // namespace crypto_lab02::client
