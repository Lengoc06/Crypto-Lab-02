#include "client/CliApp.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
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

std::string random_hex(std::size_t num_bytes) {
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

std::optional<std::filesystem::path> make_temp_enc_path(const std::string& prefix) {
    std::error_code ec;
    const auto temp_dir = std::filesystem::temp_directory_path(ec);
    if (ec) {
        return std::nullopt;
    }
    return temp_dir / ("crypto_lab02_" + prefix + "_" + random_hex(8) + ".enc");
}

class TempFileGuard {
public:
    explicit TempFileGuard(std::filesystem::path path) : path_(std::move(path)) {}

    ~TempFileGuard() noexcept { cleanup(); }

    TempFileGuard(const TempFileGuard&) = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;

    void cleanup() noexcept {
        if (!path_.empty()) {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
            path_.clear();
        }
    }

private:
    std::filesystem::path path_;
};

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

std::string json_id_to_string(const nlohmann::json& val) {
    if (val.is_string()) {
        return val.get<std::string>();
    }
    if (val.is_number_integer()) {
        return std::to_string(val.get<long long>());
    }
    if (val.is_number_unsigned()) {
        return std::to_string(val.get<unsigned long long>());
    }
    return "";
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
         << "1. Upload Note\n"
         << "2. List Notes\n"
         << "3. Download & Decrypt\n"
         << "4. Share Note [TODO - Phase 2B]\n"
         << "5. Revoke Share [TODO - Phase 2B]\n"
         << "6. Delete Note\n"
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
        handle_upload_note();
        return true;
    }
    if (choice == "2") {
        handle_list_notes();
        return true;
    }
    if (choice == "3") {
        handle_download_note();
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
        handle_delete_note();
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

void CliApp::handle_upload_note() {
    std::string input_path_str;
    if (!read_line("File path to upload: ", input_path_str)) {
        return;
    }
    input_path_str = trim(std::move(input_path_str));
    if (input_path_str.empty()) {
        out_ << "Error: File path cannot be empty.\n";
        return;
    }

    const std::filesystem::path input_path(input_path_str);
    std::error_code ec;
    if (!std::filesystem::exists(input_path, ec) ||
        !std::filesystem::is_regular_file(input_path, ec)) {
        out_ << "Error: Input file does not exist or is not a regular file.\n";
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("upload");
    if (!temp_enc_opt.has_value()) {
        out_ << "Error: Failed to allocate temporary file path.\n";
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    auto dek = crypto_lab02::crypto::CryptoCore::generate_dek();
    crypto_lab02::crypto::FileEncryptionMetadata meta{};
    if (!crypto_lab02::crypto::CryptoCore::encrypt_file(input_path, temp_enc_path, dek, {},
                                                        &meta)) {
        out_ << "Error: Failed to encrypt input file.\n";
        return;
    }

    const auto encrypted_bytes_opt = read_binary_file(temp_enc_path);
    temp_guard.cleanup();
    if (!encrypted_bytes_opt.has_value()) {
        out_ << "Error: Failed to read encrypted temporary file.\n";
        return;
    }

    const std::string encrypted_payload_b64 =
        crypto_lab02::crypto::CryptoCore::base64_encode(*encrypted_bytes_opt);
    const std::string filename = input_path.filename().string();

    const ApiResult res = api_client_.upload_note(session_.jwt_token(), filename,
                                                  encrypted_payload_b64, meta.iv_b64,
                                                  meta.auth_tag_b64, meta.ciphertext_sha256);
    if (!res.ok) {
        out_ << "Upload failed (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    std::string note_id;
    if (res.data.is_object() && res.data.contains("note_id")) {
        note_id = json_id_to_string(res.data["note_id"]);
    }
    if (note_id.empty()) {
        out_ << "Upload warning: Server response missing note_id; DEK not cached.\n";
        return;
    }

    session_.store_note_dek(note_id, std::move(dek));
    out_ << "Upload successful!\n"
         << "  Note ID  : " << note_id << "\n"
         << "  Filename : " << filename << "\n"
         << "  Size     : " << meta.encrypted_file_size << " bytes (encrypted)\n";
}

void CliApp::handle_list_notes() {
    const ApiResult res = api_client_.list_notes(session_.jwt_token());
    if (!res.ok) {
        out_ << "Failed to list notes (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    const nlohmann::json* notes_arr = nullptr;
    if (res.data.is_array()) {
        notes_arr = &res.data;
    } else if (res.data.is_object() && res.data.contains("notes") && res.data["notes"].is_array()) {
        notes_arr = &res.data["notes"];
    }

    if (notes_arr == nullptr || notes_arr->empty()) {
        out_ << "No notes found.\n";
        return;
    }

    out_ << "\n--- Your Notes (" << notes_arr->size() << ") ---\n";
    for (const auto& item : *notes_arr) {
        if (!item.is_object()) {
            continue;
        }
        const std::string note_id =
            item.contains("note_id") ? json_id_to_string(item["note_id"]) : "(unknown)";
        const std::string filename =
            (item.contains("filename") && item["filename"].is_string())
                ? item["filename"].get<std::string>()
                : "(unnamed)";
        const std::string created_at =
            (item.contains("created_at") && item["created_at"].is_string())
                ? item["created_at"].get<std::string>()
                : "";
        const bool has_dek = session_.has_note_dek(note_id);
        out_ << "  - ID: " << note_id << " | File: " << filename;
        if (!created_at.empty()) {
            out_ << " | Created: " << created_at;
        }
        out_ << (has_dek ? " | [DEK ready]" : " | [DEK not in session]") << "\n";
    }
}

void CliApp::handle_download_note() {
    std::string note_id;
    if (!read_line("Note ID to download: ", note_id)) {
        return;
    }
    note_id = trim(std::move(note_id));
    if (note_id.empty()) {
        out_ << "Error: Note ID cannot be empty.\n";
        return;
    }

    const auto* dek_ptr = session_.find_note_dek(note_id);
    if (dek_ptr == nullptr || dek_ptr->empty()) {
        out_ << "Error: DEK for note '" << note_id
             << "' is not available in current session memory.\n";
        return;
    }

    std::string output_path_str;
    if (!read_line("Output file path: ", output_path_str)) {
        return;
    }
    output_path_str = trim(std::move(output_path_str));
    if (output_path_str.empty()) {
        out_ << "Error: Output file path cannot be empty.\n";
        return;
    }

    const ApiResult res = api_client_.download_note(session_.jwt_token(), note_id);
    if (!res.ok) {
        out_ << "Download failed (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    if (!res.data.is_object() || !res.data.contains("encrypted_payload_b64") ||
        !res.data["encrypted_payload_b64"].is_string()) {
        out_ << "Download failed: Server response missing encrypted_payload_b64.\n";
        return;
    }

    const auto ciphertext_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
        res.data["encrypted_payload_b64"].get<std::string>());
    if (!ciphertext_opt.has_value()) {
        out_ << "Error: Downloaded ciphertext is not valid Base64.\n";
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("download");
    if (!temp_enc_opt.has_value()) {
        out_ << "Error: Failed to allocate temporary file path.\n";
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    if (!write_binary_file(temp_enc_path, *ciphertext_opt)) {
        out_ << "Error: Failed to write temporary ciphertext file.\n";
        return;
    }

    std::filesystem::path output_path(output_path_str);
    std::error_code ec;
    if (std::filesystem::is_directory(output_path, ec) && res.data.contains("filename") &&
        res.data["filename"].is_string()) {
        output_path /=
            std::filesystem::path(res.data["filename"].get<std::string>()).filename();
    }

    const bool existed_before = std::filesystem::exists(output_path, ec);
    const bool decrypted =
        crypto_lab02::crypto::CryptoCore::decrypt_file(temp_enc_path, output_path, *dek_ptr, {});
    temp_guard.cleanup();

    if (!decrypted) {
        if (!existed_before) {
            std::filesystem::remove(output_path, ec);
        }
        out_ << "Error: Decryption failed (invalid authentication tag, corrupted ciphertext, or "
                "wrong key). No corrupted output file was kept.\n";
        return;
    }

    out_ << "Note decrypted and saved to: " << output_path.string() << "\n";
}

void CliApp::handle_delete_note() {
    std::string note_id;
    if (!read_line("Note ID to delete: ", note_id)) {
        return;
    }
    note_id = trim(std::move(note_id));
    if (note_id.empty()) {
        out_ << "Error: Note ID cannot be empty.\n";
        return;
    }

    const ApiResult res = api_client_.delete_note(session_.jwt_token(), note_id);
    if (!res.ok) {
        out_ << "Delete failed (" << res.status_code << "): " << res.error_message << "\n";
        return;
    }

    session_.remove_note_dek(note_id);
    out_ << "Note '" << note_id << "' deleted successfully.\n";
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
