#include "client/CliApp.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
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

std::string format_created_at_field(const nlohmann::json& item) {
    if (!item.contains("created_at")) {
        return "";
    }
    const auto& val = item["created_at"];
    if (val.is_string()) {
        return val.get<std::string>();
    }
    if (val.is_number_integer()) {
        const auto epoch = static_cast<std::time_t>(val.get<long long>());
        std::tm utc_tm{};
#if defined(_WIN32)
        if (gmtime_s(&utc_tm, &epoch) != 0) {
            return std::to_string(val.get<long long>());
        }
#else
        if (gmtime_r(&epoch, &utc_tm) == nullptr) {
            return std::to_string(val.get<long long>());
        }
#endif
        std::ostringstream oss;
        oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
        return oss.str();
    }
    return "";
}

std::optional<crypto_lab02::crypto::WrappedDekPackage> extract_wrapped_dek_package(
    const nlohmann::json& data) {
    if (!data.is_object()) {
        return std::nullopt;
    }

    std::string eph_pub_b64;
    if (data.contains("dh_sender_ephemeral_pub_b64") &&
        data["dh_sender_ephemeral_pub_b64"].is_string()) {
        eph_pub_b64 = data["dh_sender_ephemeral_pub_b64"].get<std::string>();
    } else if (data.contains("e2ee_ephemeral_pub_b64") &&
               data["e2ee_ephemeral_pub_b64"].is_string()) {
        eph_pub_b64 = data["e2ee_ephemeral_pub_b64"].get<std::string>();
    } else {
        return std::nullopt;
    }

    std::string salt_b64;
    if (data.contains("dh_kdf_salt_b64") && data["dh_kdf_salt_b64"].is_string()) {
        salt_b64 = data["dh_kdf_salt_b64"].get<std::string>();
    } else if (data.contains("e2ee_kdf_salt_b64") && data["e2ee_kdf_salt_b64"].is_string()) {
        salt_b64 = data["e2ee_kdf_salt_b64"].get<std::string>();
    } else {
        return std::nullopt;
    }

    const auto eph_pub_opt = crypto_lab02::crypto::CryptoCore::base64_decode(eph_pub_b64);
    const auto salt_opt = crypto_lab02::crypto::CryptoCore::base64_decode(salt_b64);
    if (!eph_pub_opt.has_value() ||
        eph_pub_opt->size() != crypto_lab02::crypto::X25519_KEY_SIZE ||
        !salt_opt.has_value() || salt_opt->size() != crypto_lab02::crypto::HKDF_SALT_SIZE) {
        return std::nullopt;
    }

    crypto_lab02::crypto::WrappedDekPackage pkg;
    std::memcpy(pkg.sender_ephemeral_pub.data(), eph_pub_opt->data(),
                crypto_lab02::crypto::X25519_KEY_SIZE);
    std::memcpy(pkg.kdf_salt.data(), salt_opt->data(), crypto_lab02::crypto::HKDF_SALT_SIZE);

    if (data.contains("wrapped_key_ciphertext_b64") &&
        data["wrapped_key_ciphertext_b64"].is_string() &&
        data.contains("wrapped_key_iv_b64") && data["wrapped_key_iv_b64"].is_string() &&
        data.contains("wrapped_key_tag_b64") && data["wrapped_key_tag_b64"].is_string()) {
        const auto ct_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
            data["wrapped_key_ciphertext_b64"].get<std::string>());
        const auto iv_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
            data["wrapped_key_iv_b64"].get<std::string>());
        const auto tag_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
            data["wrapped_key_tag_b64"].get<std::string>());
        if (!ct_opt.has_value() || !iv_opt.has_value() ||
            iv_opt->size() != crypto_lab02::crypto::AES_GCM_NONCE_SIZE || !tag_opt.has_value() ||
            tag_opt->size() != crypto_lab02::crypto::AES_GCM_TAG_SIZE) {
            return std::nullopt;
        }
        pkg.wrapped_dek.ciphertext = *ct_opt;
        std::memcpy(pkg.wrapped_dek.nonce.data(), iv_opt->data(),
                    crypto_lab02::crypto::AES_GCM_NONCE_SIZE);
        std::memcpy(pkg.wrapped_dek.tag.data(), tag_opt->data(),
                    crypto_lab02::crypto::AES_GCM_TAG_SIZE);
        return pkg;
    }

    if (data.contains("wrapped_dek_b64") && data["wrapped_dek_b64"].is_string()) {
        const auto packed_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
            data["wrapped_dek_b64"].get<std::string>());
        if (!packed_opt.has_value()) {
            return std::nullopt;
        }
        const auto unpacked_opt = crypto_lab02::crypto::CryptoCore::unpack_payload(*packed_opt);
        if (!unpacked_opt.has_value()) {
            return std::nullopt;
        }
        pkg.wrapped_dek = *unpacked_opt;
        return pkg;
    }

    return std::nullopt;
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

std::optional<ParsedShareUrl> CliApp::parse_share_url(const std::string& url) {
    std::string trimmed = trim(url);
    if (trimmed.empty()) {
        return std::nullopt;
    }

    std::string before_hash = trimmed;
    std::string fragment;
    const std::size_t hash_pos = trimmed.find('#');
    if (hash_pos != std::string::npos) {
        before_hash = trimmed.substr(0, hash_pos);
        fragment = trimmed.substr(hash_pos + 1);
    }

    // Strip any query string from the path portion
    const std::size_t query_pos = before_hash.find('?');
    if (query_pos != std::string::npos) {
        before_hash.resize(query_pos);
    }

    if (before_hash.empty() || before_hash.back() == '/') {
        return std::nullopt;
    }

    std::string token = before_hash;
    const std::size_t scheme_pos = before_hash.find("://");
    if (scheme_pos != std::string::npos) {
        const std::size_t path_start = before_hash.find('/', scheme_pos + 3);
        if (path_start == std::string::npos) {
            return std::nullopt;
        }
        const std::size_t slash_pos = before_hash.rfind('/');
        token = before_hash.substr(slash_pos + 1);
        if (token == "share" || token == "shares") {
            return std::nullopt;
        }
    } else {
        const std::size_t slash_pos = before_hash.rfind('/');
        if (slash_pos != std::string::npos) {
            token = before_hash.substr(slash_pos + 1);
        }
    }

    if (token.empty()) {
        return std::nullopt;
    }
    for (unsigned char ch : token) {
        if (std::isspace(ch) != 0 || ch == '#') {
            return std::nullopt;
        }
    }

    // Extract key=<base64url_dek> from URL fragment (never sent to server)
    std::string key_b64url;
    if (!fragment.empty()) {
        std::size_t start = 0;
        while (start <= fragment.size()) {
            const std::size_t amp = fragment.find('&', start);
            const std::string param =
                (amp == std::string::npos) ? fragment.substr(start)
                                           : fragment.substr(start, amp - start);
            if (param.rfind("key=", 0) == 0) {
                key_b64url = param.substr(4);
                break;
            }
            if (amp == std::string::npos) {
                break;
            }
            start = amp + 1;
        }
    }

    return ParsedShareUrl{std::move(token), std::move(key_b64url)};
}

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
         << "3. Open Share Link\n"
         << "0. Exit\n";
}

void CliApp::print_authenticated_menu() const {
    out_ << "\n--- Main Menu (User: " << session_.username() << ") ---\n"
         << "1. Upload Note\n"
         << "2. List Notes\n"
         << "3. Download & Decrypt\n"
         << "4. Share Note\n"
         << "5. Revoke Share\n"
         << "6. Delete Note\n"
         << "7. Logout\n"
         << "8. Open Share Link\n"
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
        handle_open_share_link();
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
        handle_share_note();
        return true;
    }
    if (choice == "5") {
        handle_revoke_share();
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
    if (choice == "8") {
        handle_open_share_link();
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

std::string CliApp::make_base_url() const {
    return "http://" + config_.server_host + ":" + std::to_string(config_.server_port);
}

void CliApp::print_share_error(const std::string& action, const ApiResult& res) const {
    switch (res.status_code) {
        case 401:
            out_ << action
                 << " failed (401 Unauthorized): Authentication required or session expired.\n";
            break;
        case 403:
            out_ << action
                 << " failed (403 Forbidden): Access denied — you are not authorized for this "
                    "resource.\n";
            break;
        case 404:
            out_ << action << " failed (404 Not Found): Share link or note does not exist.\n";
            break;
        case 410:
            out_ << action
                 << " failed (410 Gone): Share link has expired, reached max views, or been "
                    "revoked.\n";
            break;
        default:
            out_ << action << " failed (" << res.status_code << "): " << res.error_message << "\n";
            break;
    }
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

    std::string password = read_password_masked("Password (min 12 chars): ");
    if (password.size() < 12 || password.size() > 1024) {
        wipe_string(password);
        out_ << "Error: Password must be between 12 and 1024 characters.\n";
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

    std::string password = read_password_masked("Password (min 12 chars): ");
    if (password.size() < 12 || password.size() > 1024) {
        wipe_string(password);
        out_ << "Error: Password must be between 12 and 1024 characters.\n";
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

    std::string jwt_token = res.data["access_token"].get<std::string>();
    wipe_string(res.data["access_token"].get_ref<std::string&>());

    std::string public_key_b64;
    crypto_lab02::crypto::SecureBytes private_key;

    const auto key_it = local_keys_.find(username);
    if (key_it != local_keys_.end()) {
        public_key_b64 = key_it->second.public_key_b64;
        private_key = crypto_lab02::crypto::SecureBytes(key_it->second.private_key.data(),
                                                        key_it->second.private_key.size());
    }

    session_.set_session(username, jwt_token, std::move(public_key_b64),
                         std::move(private_key));
    wipe_string(jwt_token);
    out_ << "Login successful. Welcome, " << session_.username() << "!\n";
}

void CliApp::handle_logout() {
    if (session_.is_authenticated()) {
        (void)api_client_.logout(session_.jwt_token());
    }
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
            item.contains("note_id")
                ? json_id_to_string(item["note_id"])
                : (item.contains("id") ? json_id_to_string(item["id"]) : "(unknown)");
        const std::string filename =
            (item.contains("filename") && item["filename"].is_string())
                ? item["filename"].get<std::string>()
                : ((item.contains("original_filename") && item["original_filename"].is_string())
                       ? item["original_filename"].get<std::string>()
                       : "(unnamed)");
        const std::string created_at = format_created_at_field(item);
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

void CliApp::handle_share_note() {
    std::string note_id;
    if (!read_line("Note ID to share: ", note_id)) {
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

    out_ << "Share mode:\n"
         << "  1. Temporary URL (Public / Auth Link with #key= fragment)\n"
         << "  2. E2EE Share (X25519 key exchange for a specific recipient)\n";
    std::string mode;
    if (!read_line("Select share mode (1 or 2): ", mode)) {
        return;
    }
    mode = trim(std::move(mode));
    if (mode != "1" && mode != "2") {
        out_ << "Error: Invalid share mode.\n";
        return;
    }

    ShareCreateRequest req;

    std::string ttl_str;
    if (!read_line("TTL in seconds (default 300): ", ttl_str)) {
        return;
    }
    ttl_str = trim(std::move(ttl_str));
    if (!ttl_str.empty()) {
        try {
            req.expires_in_seconds = std::stoi(ttl_str);
            if (req.expires_in_seconds <= 0) {
                out_ << "Error: TTL must be a positive integer.\n";
                return;
            }
        } catch (const std::exception&) {
            out_ << "Error: Invalid TTL value.\n";
            return;
        }
    }

    std::string max_views_str;
    if (!read_line("Max views (default 1, 0 = unlimited): ", max_views_str)) {
        return;
    }
    max_views_str = trim(std::move(max_views_str));
    if (!max_views_str.empty()) {
        try {
            req.max_views = std::stoi(max_views_str);
            if (req.max_views < 0) {
                out_ << "Error: Max views must be >= 0.\n";
                return;
            }
        } catch (const std::exception&) {
            out_ << "Error: Invalid max views value.\n";
            return;
        }
    }

    if (mode == "1") {
        std::string auth_str;
        if (!read_line("Require authentication to open? (y/N): ", auth_str)) {
            return;
        }
        auth_str = trim(std::move(auth_str));
        req.require_auth = (!auth_str.empty() && (auth_str[0] == 'y' || auth_str[0] == 'Y'));

        const ApiResult res = api_client_.create_share(session_.jwt_token(), note_id, req);
        if (!res.ok) {
            print_share_error("Create share", res);
            return;
        }

        if (!res.data.is_object() || !res.data.contains("share_token") ||
            !res.data["share_token"].is_string()) {
            out_ << "Create share failed: Server response missing share_token.\n";
            return;
        }

        const std::string share_token = res.data["share_token"].get<std::string>();
        std::string share_base_url = make_base_url() + "/api/v1/shares/" + share_token;
        if (res.data.contains("share_url") && res.data["share_url"].is_string() &&
            !res.data["share_url"].get<std::string>().empty()) {
            share_base_url = res.data["share_url"].get<std::string>();
            const std::size_t hash_pos = share_base_url.find('#');
            if (hash_pos != std::string::npos) {
                share_base_url.resize(hash_pos);
            }
            if (!share_base_url.empty() && share_base_url.front() == '/') {
                share_base_url = make_base_url() + share_base_url;
            }
        }
        std::string dek_b64url = crypto_lab02::crypto::CryptoCore::base64url_encode(
            dek_ptr->data(), dek_ptr->size());
        std::string full_url = share_base_url + "#key=" + dek_b64url;

        out_ << "Share link created (key stays in URL fragment and was NOT sent to server):\n"
             << "  Share Token : " << share_token << "\n"
             << "  Share URL   : " << full_url << "\n";

        wipe_string(dek_b64url);
        wipe_string(full_url);
        return;
    }

    // Mode 2: E2EE Share
    std::string recipient;
    if (!read_line("Recipient username: ", recipient)) {
        return;
    }
    recipient = trim(std::move(recipient));
    if (recipient.empty()) {
        out_ << "Error: Recipient username cannot be empty.\n";
        return;
    }

    const ApiResult pub_res = api_client_.get_user_public_key(recipient, session_.jwt_token());
    if (!pub_res.ok) {
        print_share_error("Fetch recipient public key", pub_res);
        return;
    }
    std::string pub_key_b64;
    if (pub_res.data.is_object()) {
        if (pub_res.data.contains("public_key") && pub_res.data["public_key"].is_string()) {
            pub_key_b64 = pub_res.data["public_key"].get<std::string>();
        } else if (pub_res.data.contains("dh_public_key_b64") &&
                   pub_res.data["dh_public_key_b64"].is_string()) {
            pub_key_b64 = pub_res.data["dh_public_key_b64"].get<std::string>();
        }
    }
    if (pub_key_b64.empty()) {
        out_ << "Error: Server response missing recipient public_key.\n";
        return;
    }

    const auto pub_bytes_opt = crypto_lab02::crypto::CryptoCore::base64_decode(pub_key_b64);
    if (!pub_bytes_opt.has_value() ||
        pub_bytes_opt->size() != crypto_lab02::crypto::X25519_KEY_SIZE) {
        out_ << "Error: Recipient public key is invalid.\n";
        return;
    }

    std::array<std::uint8_t, crypto_lab02::crypto::X25519_KEY_SIZE> recipient_pub{};
    std::memcpy(recipient_pub.data(), pub_bytes_opt->data(),
                crypto_lab02::crypto::X25519_KEY_SIZE);

    auto wrapped_opt = crypto_lab02::crypto::CryptoCore::wrap_dek_e2ee(*dek_ptr, recipient_pub);
    if (!wrapped_opt.has_value()) {
        out_ << "Error: Failed to wrap DEK for E2EE sharing.\n";
        return;
    }

    req.require_auth = true;
    req.recipient_username = recipient;
    req.wrapped_dek_package = std::move(*wrapped_opt);

    const ApiResult res = api_client_.create_share(session_.jwt_token(), note_id, req);
    if (!res.ok) {
        print_share_error("Create E2EE share", res);
        return;
    }
    if (!res.data.is_object() || !res.data.contains("share_token") ||
        !res.data["share_token"].is_string()) {
        out_ << "Create E2EE share failed: Server response missing share_token.\n";
        return;
    }

    const std::string share_token = res.data["share_token"].get<std::string>();
    std::string share_display_url = make_base_url() + "/api/v1/shares/" + share_token;
    if (res.data.contains("share_url") && res.data["share_url"].is_string() &&
        !res.data["share_url"].get<std::string>().empty()) {
        share_display_url = res.data["share_url"].get<std::string>();
        if (!share_display_url.empty() && share_display_url.front() == '/') {
            share_display_url = make_base_url() + share_display_url;
        }
    }
    out_ << "E2EE share created for recipient '" << recipient << "':\n"
         << "  Share Token : " << share_token << "\n"
         << "  Share URL   : " << share_display_url << "\n";
}

void CliApp::handle_open_share_link() {
    std::string raw_url;
    if (!read_line("Share URL (or token): ", raw_url)) {
        return;
    }

    auto parsed_opt = parse_share_url(raw_url);
    wipe_string(raw_url);

    if (!parsed_opt.has_value()) {
        out_ << "Error: Invalid share URL or token.\n";
        return;
    }

    std::string output_path_str;
    if (!read_line("Output file path: ", output_path_str)) {
        wipe_string(parsed_opt->key_b64url);
        return;
    }
    output_path_str = trim(std::move(output_path_str));
    if (output_path_str.empty()) {
        wipe_string(parsed_opt->key_b64url);
        out_ << "Error: Output file path cannot be empty.\n";
        return;
    }

    // Only send share token to Server; #key= fragment NEVER leaves the client.
    static const std::string empty_jwt;
    const std::string& jwt = session_.is_authenticated() ? session_.jwt_token() : empty_jwt;
    const ApiResult res = api_client_.access_share(parsed_opt->token, jwt);
    if (!res.ok) {
        wipe_string(parsed_opt->key_b64url);
        print_share_error("Open share link", res);
        return;
    }

    if (!res.data.is_object() || !res.data.contains("encrypted_payload_b64") ||
        !res.data["encrypted_payload_b64"].is_string()) {
        wipe_string(parsed_opt->key_b64url);
        out_ << "Error: Server response missing encrypted_payload_b64.\n";
        return;
    }

    crypto_lab02::crypto::SecureBytes dek;
    const auto wrapped_pkg_opt = extract_wrapped_dek_package(res.data);
    if (wrapped_pkg_opt.has_value()) {
        wipe_string(parsed_opt->key_b64url);
        if (!session_.is_authenticated() || session_.private_key().empty()) {
            out_ << "Error: This is an E2EE share. Please log in with the recipient account "
                    "holding the X25519 private key.\n";
            return;
        }
        auto unwrapped_opt = crypto_lab02::crypto::CryptoCore::unwrap_dek_e2ee(
            *wrapped_pkg_opt, session_.private_key());
        if (!unwrapped_opt.has_value()) {
            out_ << "Error: Failed to unwrap E2EE DEK (wrong recipient private key or tampered "
                    "key package).\n";
            return;
        }
        dek = std::move(*unwrapped_opt);
    } else {
        if (parsed_opt->key_b64url.empty()) {
            out_ << "Error: Missing #key=<base64url_dek> fragment in share URL.\n";
            return;
        }
        auto decoded_dek_opt =
            crypto_lab02::crypto::CryptoCore::base64url_decode_secure(parsed_opt->key_b64url);
        wipe_string(parsed_opt->key_b64url);
        if (!decoded_dek_opt.has_value() ||
            decoded_dek_opt->size() != crypto_lab02::crypto::AES_KEY_SIZE) {
            out_ << "Error: Invalid decryption key in URL fragment.\n";
            return;
        }
        dek = std::move(*decoded_dek_opt);
    }

    const auto ciphertext_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
        res.data["encrypted_payload_b64"].get<std::string>());
    if (!ciphertext_opt.has_value()) {
        dek.clear();
        out_ << "Error: Downloaded ciphertext is not valid Base64.\n";
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("share_open");
    if (!temp_enc_opt.has_value()) {
        dek.clear();
        out_ << "Error: Failed to allocate temporary file path.\n";
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    if (!write_binary_file(temp_enc_path, *ciphertext_opt)) {
        dek.clear();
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
        crypto_lab02::crypto::CryptoCore::decrypt_file(temp_enc_path, output_path, dek, {});
    dek.clear();
    temp_guard.cleanup();

    if (!decrypted) {
        if (!existed_before) {
            std::filesystem::remove(output_path, ec);
        }
        out_ << "Error: Decryption failed (invalid authentication tag, corrupted ciphertext, or "
                "wrong key). No corrupted output file was kept.\n";
        return;
    }

    out_ << "Shared note decrypted and saved to: " << output_path.string() << "\n";
}

void CliApp::handle_revoke_share() {
    std::string raw_input;
    if (!read_line("Share token or URL to revoke: ", raw_input)) {
        return;
    }

    auto parsed_opt = parse_share_url(raw_input);
    wipe_string(raw_input);
    if (!parsed_opt.has_value()) {
        out_ << "Error: Invalid share token or URL.\n";
        return;
    }
    wipe_string(parsed_opt->key_b64url);

    const ApiResult res = api_client_.revoke_share(session_.jwt_token(), parsed_opt->token);
    if (!res.ok) {
        print_share_error("Revoke share", res);
        return;
    }

    out_ << "Share link revoked successfully.\n";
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
