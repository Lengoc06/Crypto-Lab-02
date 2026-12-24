#include "client/TuiApp.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <ftxui/component/captured_mouse.hpp>
#include <ftxui/component/component.hpp>
#include <ftxui/component/component_base.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/component/mouse.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>

#include "client/CliApp.hpp"

namespace crypto_lab02::client {

namespace {

std::string trim(std::string value) {
    const auto is_space = [](unsigned char ch) { return std::isspace(ch) != 0; };
    value.erase(value.begin(), std::find_if_not(value.begin(), value.end(), is_space));
    value.erase(std::find_if_not(value.rbegin(), value.rend(), is_space).base(), value.end());
    return value;
}

std::string normalize_path_input(std::string value) {
    value = trim(std::move(value));
    if (value.size() >= 2 &&
        ((value.front() == '"' && value.back() == '"') ||
         (value.front() == '\'' && value.back() == '\''))) {
        value = trim(value.substr(1, value.size() - 2));
    }
    return value;
}

std::string to_lower_ascii(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (unsigned char ch : value) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

bool is_valid_username_client(std::string_view username) {
    return username.size() >= 3 && username.size() <= 64 &&
           std::all_of(username.begin(), username.end(), [](char ch) {
               return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
           });
}

std::size_t prev_utf8_char(const std::string& text, std::size_t pos) {
    if (pos == 0) {
        return 0;
    }
    std::size_t idx = std::min(pos, text.size()) - 1;
    while (idx > 0 && (static_cast<unsigned char>(text[idx]) & 0xC0U) == 0x80U) {
        --idx;
    }
    return idx;
}

std::size_t next_utf8_char(const std::string& text, std::size_t pos) {
    if (pos >= text.size()) {
        return text.size();
    }
    std::size_t idx = pos + 1;
    while (idx < text.size() && (static_cast<unsigned char>(text[idx]) & 0xC0U) == 0x80U) {
        ++idx;
    }
    return idx;
}

enum class InputFilter {
    AsciiIdentifier,  // [a-zA-Z0-9_-]
    AsciiPassword,    // printable ASCII 0x20..0x7E
    DigitsOnly,       // [0-9]
    AsciiNoSpace,     // printable non-space ASCII 0x21..0x7E
    Utf8Path,         // UTF-8 / spaces allowed; control chars rejected
};

bool input_filter_allows(InputFilter filter, const std::string& ch) {
    if (ch.empty()) {
        return false;
    }
    if (filter == InputFilter::Utf8Path) {
        if (ch.size() == 1) {
            const unsigned char byte = static_cast<unsigned char>(ch[0]);
            return byte >= 0x20U && byte != 0x7FU;
        }
        return true;
    }
    if (ch.size() != 1) {
        return false;
    }
    const unsigned char byte = static_cast<unsigned char>(ch[0]);
    switch (filter) {
        case InputFilter::AsciiIdentifier:
            return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                   (byte >= '0' && byte <= '9') || byte == '_' || byte == '-';
        case InputFilter::AsciiPassword:
            return byte >= 0x20U && byte <= 0x7EU;
        case InputFilter::DigitsOnly:
            return byte >= '0' && byte <= '9';
        case InputFilter::AsciiNoSpace:
            return byte >= 0x21U && byte <= 0x7EU;
        case InputFilter::Utf8Path:
            return true;
    }
    return false;
}

struct StyledInputConfig {
    std::string* content = nullptr;
    std::string placeholder;
    InputFilter filter = InputFilter::Utf8Path;
    bool password = false;
    std::size_t min_len_hint = 0;
    std::function<void()> on_enter;
    std::function<void(const std::string&)> on_rejected;
};

class SingleLineInputBase : public ftxui::ComponentBase {
public:
    explicit SingleLineInputBase(StyledInputConfig cfg) : cfg_(std::move(cfg)) {}

    ftxui::Element Render() override {
        using namespace ftxui;

        const bool is_focused = Focused();
        const std::string& val = *cfg_.content;
        if (cursor_ > val.size()) {
            cursor_ = val.size();
        }

        Element inner;
        if (val.empty()) {
            if (is_focused) {
                inner = hbox({
                            text("█") | bold | color(Color::CyanLight) | blink |
                                focusCursorBlockBlinking,
                            text(cfg_.placeholder) | color(Color::GrayLight) | dim,
                        }) |
                        xflex | frame;
            } else {
                inner = text(cfg_.placeholder) | color(Color::GrayLight) | dim | xflex | frame;
            }
        } else if (cfg_.password) {
            if (is_focused) {
                const std::string before(cursor_, '*');
                if (cursor_ < val.size()) {
                    const std::string after(val.size() - cursor_ - 1, '*');
                    inner = hbox({
                                text(before) | color(Color::White),
                                text("*") | inverted | bold | color(Color::CyanLight) |
                                    focusCursorBlockBlinking,
                                text(after) | color(Color::White),
                            }) |
                            xflex | frame;
                } else {
                    inner = hbox({
                                text(before) | color(Color::White),
                                text("█") | bold | color(Color::CyanLight) | blink |
                                    focusCursorBlockBlinking,
                            }) |
                            xflex | frame;
                }
            } else {
                inner = text(std::string(val.size(), '*')) | color(Color::White) | xflex | frame;
            }
        } else {
            if (is_focused) {
                const std::string before = val.substr(0, cursor_);
                if (cursor_ < val.size()) {
                    const std::size_t next = next_utf8_char(val, cursor_);
                    const std::string at_cursor = val.substr(cursor_, next - cursor_);
                    const std::string after = val.substr(next);
                    inner = hbox({
                                text(before) | color(Color::White),
                                text(at_cursor) | inverted | bold | color(Color::CyanLight) |
                                    focusCursorBlockBlinking,
                                text(after) | color(Color::White),
                            }) |
                            xflex | frame;
                } else {
                    inner = hbox({
                                text(before) | color(Color::White),
                                text("█") | bold | color(Color::CyanLight) | blink |
                                    focusCursorBlockBlinking,
                            }) |
                            xflex | frame;
                }
            } else {
                inner = text(val) | color(Color::White) | xflex | frame;
            }
        }

        Element badge = text("");
        if (cfg_.password) {
            if (cfg_.min_len_hint > 0) {
                const std::string label =
                    " (" + std::to_string(val.size()) + "/" + std::to_string(cfg_.min_len_hint) +
                    "+)";
                const Color badge_color =
                    val.size() >= cfg_.min_len_hint ? Color::GreenLight : Color::YellowLight;
                badge = text(label) | color(badge_color);
            } else if (!val.empty()) {
                badge = text(" (" + std::to_string(val.size()) + ")") | dim;
            }
        }

        if (is_focused) {
            return hbox({
                       text("[▸ ") | bold | color(Color::CyanLight),
                       std::move(inner) | flex,
                       std::move(badge),
                       text(" ]") | bold | color(Color::CyanLight),
                   }) |
                   reflect(box_);
        }
        if (hovered_) {
            return hbox({
                       text("[  ") | color(Color::GrayLight),
                       std::move(inner) | flex,
                       std::move(badge),
                       text(" ]") | color(Color::GrayLight),
                   }) |
                   bgcolor(Color::GrayDark) | reflect(box_);
        }
        return hbox({
                   text("[  ") | dim,
                   std::move(inner) | flex,
                   std::move(badge),
                   text(" ]") | dim,
               }) |
               reflect(box_);
    }

    bool OnEvent(ftxui::Event event) override {
        using namespace ftxui;

        std::string& val = *cfg_.content;
        if (cursor_ > val.size()) {
            cursor_ = val.size();
        }

        if (event.is_mouse()) {
            hovered_ = box_.Contain(event.mouse().x, event.mouse().y) && CaptureMouse(event);
            if (!hovered_) {
                return false;
            }
            if (event.mouse().button == Mouse::Left && event.mouse().motion == Mouse::Pressed) {
                TakeFocus();
                const int rel_x = std::max(0, event.mouse().x - (box_.x_min + 3));
                std::size_t pos = 0;
                for (int col = 0; col < rel_x && pos < val.size(); ++col) {
                    pos = next_utf8_char(val, pos);
                }
                cursor_ = pos;
                return true;
            }
            return false;
        }

        if (!Focused()) {
            return false;
        }

        if (event == Event::ArrowUp || event == Event::ArrowDown || event == Event::Tab ||
            event == Event::TabReverse) {
            return false;
        }

        if (event == Event::Return) {
            if (cfg_.on_enter) {
                cfg_.on_enter();
                return true;
            }
            return false;
        }

        if (event == Event::ArrowLeft) {
            if (cursor_ == 0) {
                return false;
            }
            cursor_ = prev_utf8_char(val, cursor_);
            return true;
        }

        if (event == Event::ArrowRight) {
            if (cursor_ >= val.size()) {
                return false;
            }
            cursor_ = next_utf8_char(val, cursor_);
            return true;
        }

        if (event == Event::Home) {
            cursor_ = 0;
            return true;
        }

        if (event == Event::End) {
            cursor_ = val.size();
            return true;
        }

        if (event == Event::Backspace) {
            if (cursor_ > 0) {
                const std::size_t prev = prev_utf8_char(val, cursor_);
                val.erase(prev, cursor_ - prev);
                cursor_ = prev;
            }
            return true;
        }

        if (event == Event::Delete) {
            if (cursor_ < val.size()) {
                const std::size_t next = next_utf8_char(val, cursor_);
                val.erase(cursor_, next - cursor_);
            }
            return true;
        }

        if (event.is_character()) {
            const std::string ch = event.character();
            if (!input_filter_allows(cfg_.filter, ch)) {
                if (cfg_.on_rejected) {
                    cfg_.on_rejected(ch);
                }
                return true;
            }
            val.insert(cursor_, ch);
            cursor_ += ch.size();
            return true;
        }

        return false;
    }

    bool Focusable() const final { return true; }

private:
    StyledInputConfig cfg_;
    std::size_t cursor_ = 0;
    bool hovered_ = false;
    ftxui::Box box_;
};

ftxui::Component make_styled_input(StyledInputConfig cfg) {
    return ftxui::Make<SingleLineInputBase>(std::move(cfg));
}

ftxui::Elements wrap_text_lines(const std::string& value, std::size_t chunk_width) {
    ftxui::Elements lines;
    if (value.empty() || chunk_width == 0) {
        return lines;
    }
    for (std::size_t pos = 0; pos < value.size(); pos += chunk_width) {
        lines.push_back(ftxui::text(value.substr(pos, chunk_width)) |
                        ftxui::color(ftxui::Color::YellowLight));
    }
    return lines;
}

bool cycle_focus(const std::vector<ftxui::Component>& order, bool reverse) {
    std::vector<ftxui::Component> visible;
    visible.reserve(order.size());
    for (const auto& comp : order) {
        if (comp && comp->Focusable()) {
            visible.push_back(comp);
        }
    }
    if (visible.empty()) {
        return false;
    }

    std::size_t current = visible.size();
    for (std::size_t i = 0; i < visible.size(); ++i) {
        if (visible[i]->Focused()) {
            current = i;
            break;
        }
    }

    std::size_t target = 0;
    if (current < visible.size()) {
        target = reverse ? ((current + visible.size() - 1) % visible.size())
                         : ((current + 1) % visible.size());
    } else if (reverse) {
        target = visible.size() - 1;
    }

    visible[target]->TakeFocus();
    return true;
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
    return temp_dir / ("crypto_lab02_tui_" + prefix + "_" + random_hex(8) + ".enc");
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

}  // namespace

TuiApp::TuiApp(const ClientConfig& config) : config_(config), api_client_(config) {}

TuiApp::~TuiApp() noexcept {
    wipe_and_remove_saved_share_url_file();
    clear_sensitive_ui_buffers();
    session_.clear();
    local_keys_.clear();
}

void TuiApp::wipe_and_remove_saved_share_url_file() noexcept {
    if (saved_share_url_path_.empty()) {
        return;
    }
    try {
        std::error_code ec;
        const auto file_size = std::filesystem::file_size(saved_share_url_path_, ec);
        if (!ec && file_size > 0) {
            std::fstream fs(saved_share_url_path_,
                            std::ios::binary | std::ios::in | std::ios::out);
            if (fs.is_open()) {
                constexpr std::size_t kZeroChunkSize = 4096;
                const std::array<char, kZeroChunkSize> zeros{};
                std::uintmax_t remaining = file_size;
                while (remaining > 0 && fs) {
                    const auto chunk = static_cast<std::streamsize>(
                        std::min<std::uintmax_t>(remaining, kZeroChunkSize));
                    fs.write(zeros.data(), chunk);
                    remaining -= static_cast<std::uintmax_t>(chunk);
                }
                fs.flush();
                fs.close();
            }
        }
        std::filesystem::remove(saved_share_url_path_, ec);
    } catch (...) {
        // Destructor/cleanup path must never throw.
    }
    saved_share_url_path_.clear();
}

void TuiApp::clear_sensitive_ui_buffers() noexcept {
    wipe_and_remove_saved_share_url_file();
    wipe_string(login_password_);
    wipe_string(register_password_);
    wipe_string(share_url_);
    wipe_string(last_share_url_);
    wipe_string(revoke_token_input_);
    last_share_token_.clear();
    last_share_kind_.clear();
}

std::string TuiApp::make_base_url() const {
    return "http://" + config_.server_host + ":" + std::to_string(config_.server_port);
}

void TuiApp::set_status(StatusLevel level, std::string message) {
    status_level_ = level;
    status_message_ = std::move(message);
}

void TuiApp::format_share_error(const std::string& action, const ApiResult& res) {
    switch (res.status_code) {
        case 401:
            set_status(StatusLevel::Error,
                       action + " failed (401 Unauthorized): Login required or session expired.");
            break;
        case 403:
            set_status(StatusLevel::Error,
                       action + " failed (403 Forbidden): You are not authorized for this item.");
            break;
        case 404:
            set_status(StatusLevel::Error,
                       action + " failed (404 Not Found): Share link or note does not exist.");
            break;
        case 410:
            set_status(StatusLevel::Error,
                       action +
                           " failed (410 Gone): Share link expired, reached max views, or was "
                           "revoked.");
            break;
        default:
            set_status(StatusLevel::Error,
                       action + " failed (" + std::to_string(res.status_code) +
                           "): " + res.error_message);
            break;
    }
}

void TuiApp::refresh_notes(bool announce_status) {
    notes_.clear();
    note_labels_.clear();
    selected_note_index_ = 0;

    if (!session_.is_authenticated()) {
        return;
    }

    const ApiResult res = api_client_.list_notes(session_.jwt_token());
    if (!res.ok) {
        if (announce_status) {
            set_status(StatusLevel::Error,
                       "Failed to load notes (" + std::to_string(res.status_code) +
                           "): " + res.error_message);
        }
        return;
    }

    const nlohmann::json* arr = nullptr;
    if (res.data.is_array()) {
        arr = &res.data;
    } else if (res.data.is_object() && res.data.contains("notes") && res.data["notes"].is_array()) {
        arr = &res.data["notes"];
    }

    if (arr != nullptr) {
        for (const auto& item : *arr) {
            if (!item.is_object()) {
                continue;
            }
            NoteListItem note;
            note.note_id = item.contains("note_id")
                               ? json_id_to_string(item["note_id"])
                               : (item.contains("id") ? json_id_to_string(item["id"]) : "(unknown)");
            note.filename =
                (item.contains("filename") && item["filename"].is_string())
                    ? item["filename"].get<std::string>()
                    : ((item.contains("original_filename") && item["original_filename"].is_string())
                           ? item["original_filename"].get<std::string>()
                           : "(unnamed)");
            note.created_at = format_created_at_field(item);
            const bool has_dek = session_.has_note_dek(note.note_id);
            std::string label =
                note.filename + "  [" + note.note_id + "]  " + (has_dek ? "(DEK ready)" : "(no DEK)");
            note_labels_.push_back(std::move(label));
            notes_.push_back(std::move(note));
        }
    }

    if (announce_status) {
        set_status(StatusLevel::Info,
                   "Loaded " + std::to_string(notes_.size()) + " note(s) for " +
                       session_.username() + ".");
    }
}

const TuiApp::NoteListItem* TuiApp::selected_note() const noexcept {
    if (notes_.empty() || selected_note_index_ < 0 ||
        selected_note_index_ >= static_cast<int>(notes_.size())) {
        return nullptr;
    }
    return &notes_[static_cast<std::size_t>(selected_note_index_)];
}

void TuiApp::on_login_submit() {
    const std::string username = trim(login_username_);
    if (username.empty() || login_password_.empty()) {
        wipe_string(login_password_);
        set_status(StatusLevel::Error, "Username and password are required.");
        return;
    }

    ApiResult res = api_client_.login(username, login_password_);
    crypto_lab02::crypto::CryptoCore::secure_zero(login_password_.data(), login_password_.size());
    login_password_.clear();

    if (!res.ok) {
        if (res.status_code == 401) {
            set_status(StatusLevel::Error,
                       "Login failed (401 Unauthorized): Invalid username or password.");
        } else {
            set_status(StatusLevel::Error,
                       "Login failed (" + std::to_string(res.status_code) +
                           "): " + res.error_message);
        }
        return;
    }

    if (!res.data.is_object() || !res.data.contains("access_token") ||
        !res.data["access_token"].is_string()) {
        set_status(StatusLevel::Error, "Login failed: Server response missing access_token.");
        return;
    }

    std::string jwt_token = res.data["access_token"].get<std::string>();
    wipe_string(res.data["access_token"].get_ref<std::string&>());

    std::string public_key_b64;
    crypto_lab02::crypto::SecureBytes private_key;
    const auto key_it = local_keys_.find(to_lower_ascii(username));
    if (key_it != local_keys_.end()) {
        public_key_b64 = key_it->second.public_key_b64;
        private_key = crypto_lab02::crypto::SecureBytes(key_it->second.private_key.data(),
                                                        key_it->second.private_key.size());
    }

    session_.set_session(username, jwt_token, std::move(public_key_b64),
                         std::move(private_key));
    wipe_string(jwt_token);
    nav_index_ = 0;
    screen_index_ = 1;
    refresh_notes(false);
    set_status(StatusLevel::Success, "Login successful. Welcome, " + session_.username() + "!");
}

void TuiApp::on_register_submit() {
    const std::string username = trim(register_username_);
    if (username.empty() || register_password_.empty()) {
        wipe_string(register_password_);
        set_status(StatusLevel::Error, "Username and password are required.");
        return;
    }
    if (!is_valid_username_client(username)) {
        wipe_string(register_password_);
        set_status(StatusLevel::Error,
                   "Username must be 3-64 ASCII characters ([a-zA-Z0-9_-] only).");
        return;
    }
    if (register_password_.size() < 12 || register_password_.size() > 1024) {
        wipe_string(register_password_);
        set_status(StatusLevel::Error, "Password must be between 12 and 1024 characters.");
        return;
    }

    auto keypair_opt = crypto_lab02::crypto::CryptoCore::generate_x25519_keypair();
    if (!keypair_opt.has_value()) {
        crypto_lab02::crypto::CryptoCore::secure_zero(register_password_.data(),
                                                      register_password_.size());
        register_password_.clear();
        set_status(StatusLevel::Error, "Failed to generate X25519 keypair.");
        return;
    }

    const std::string public_key_b64 = crypto_lab02::crypto::CryptoCore::base64_encode(
        keypair_opt->public_key.data(), keypair_opt->public_key.size());

    const ApiResult res = api_client_.register_user(username, register_password_, public_key_b64);
    crypto_lab02::crypto::CryptoCore::secure_zero(register_password_.data(),
                                                  register_password_.size());
    register_password_.clear();

    if (!res.ok) {
        if (res.status_code == 409) {
            set_status(StatusLevel::Error,
                       "Registration failed (409 Conflict): Username already exists.");
        } else {
            set_status(StatusLevel::Error,
                       "Registration failed (" + std::to_string(res.status_code) +
                           "): " + res.error_message);
        }
        return;
    }

    local_keys_[to_lower_ascii(username)] =
        LocalKeyRecord{public_key_b64, std::move(keypair_opt->private_key)};
    login_username_ = username;
    register_username_.clear();
    unauth_tab_index_ = 0;
    set_status(StatusLevel::Success,
               "Registered '" + username + "' (X25519 keypair generated). Please log in.");
}

void TuiApp::on_upload_note_submit() {
    const std::string input_path_str = normalize_path_input(upload_file_path_);
    if (input_path_str.empty()) {
        set_status(StatusLevel::Error, "Please enter a local file path to upload.");
        return;
    }

    const std::filesystem::path input_path(input_path_str);
    std::error_code ec;
    if (!std::filesystem::exists(input_path, ec) ||
        !std::filesystem::is_regular_file(input_path, ec)) {
        set_status(StatusLevel::Error, "File does not exist or is not a regular file.");
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("upload");
    if (!temp_enc_opt.has_value()) {
        set_status(StatusLevel::Error, "Failed to allocate temporary .enc file path.");
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    auto dek = crypto_lab02::crypto::CryptoCore::generate_dek();
    crypto_lab02::crypto::FileEncryptionMetadata meta{};
    if (!crypto_lab02::crypto::CryptoCore::encrypt_file(input_path, temp_enc_path, dek, {},
                                                        &meta)) {
        set_status(StatusLevel::Error, "AES-256-GCM file encryption failed.");
        return;
    }

    const auto encrypted_bytes_opt = read_binary_file(temp_enc_path);
    temp_guard.cleanup();
    if (!encrypted_bytes_opt.has_value()) {
        set_status(StatusLevel::Error, "Failed to read encrypted temporary file.");
        return;
    }

    const std::string encrypted_payload_b64 =
        crypto_lab02::crypto::CryptoCore::base64_encode(*encrypted_bytes_opt);
    const std::string filename = input_path.filename().string();

    const ApiResult res = api_client_.upload_note(session_.jwt_token(), filename,
                                                  encrypted_payload_b64, meta.iv_b64,
                                                  meta.auth_tag_b64, meta.ciphertext_sha256);
    if (!res.ok) {
        set_status(StatusLevel::Error,
                   "Upload failed (" + std::to_string(res.status_code) + "): " + res.error_message);
        return;
    }

    std::string note_id;
    if (res.data.is_object() && res.data.contains("note_id")) {
        note_id = json_id_to_string(res.data["note_id"]);
    }
    if (note_id.empty()) {
        set_status(StatusLevel::Error, "Upload succeeded but server response missing note_id.");
        return;
    }

    session_.store_note_dek(note_id, std::move(dek));
    upload_file_path_.clear();
    refresh_notes(false);
    nav_index_ = 0;  // Return to My Notes to show the uploaded note
    set_status(StatusLevel::Success,
               "Uploaded & encrypted '" + filename + "' (ID: " + note_id + ", " +
                   std::to_string(meta.encrypted_file_size) + " bytes).");
}

void TuiApp::on_download_selected_note() {
    const NoteListItem* note = selected_note();
    if (note == nullptr) {
        set_status(StatusLevel::Error, "No note selected.");
        return;
    }

    const auto* dek_ptr = session_.find_note_dek(note->note_id);
    if (dek_ptr == nullptr || dek_ptr->empty()) {
        set_status(StatusLevel::Error,
                   "DEK for '" + note->note_id + "' is not available in current session RAM.");
        return;
    }

    const std::string output_path_str = normalize_path_input(download_output_path_);
    if (output_path_str.empty()) {
        set_status(StatusLevel::Error, "Please enter a destination file path to save to.");
        return;
    }

    const ApiResult res = api_client_.download_note(session_.jwt_token(), note->note_id);
    if (!res.ok) {
        set_status(StatusLevel::Error,
                   "Download failed (" + std::to_string(res.status_code) +
                       "): " + res.error_message);
        return;
    }

    if (!res.data.is_object() || !res.data.contains("encrypted_payload_b64") ||
        !res.data["encrypted_payload_b64"].is_string()) {
        set_status(StatusLevel::Error, "Download failed: Missing encrypted_payload_b64.");
        return;
    }

    const auto ciphertext_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
        res.data["encrypted_payload_b64"].get<std::string>());
    if (!ciphertext_opt.has_value()) {
        set_status(StatusLevel::Error, "Downloaded ciphertext is not valid Base64.");
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("download");
    if (!temp_enc_opt.has_value()) {
        set_status(StatusLevel::Error, "Failed to allocate temporary ciphertext path.");
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    if (!write_binary_file(temp_enc_path, *ciphertext_opt)) {
        set_status(StatusLevel::Error, "Failed to write temporary ciphertext file.");
        return;
    }

    std::filesystem::path output_path(output_path_str);
    std::error_code ec;
    if (std::filesystem::is_directory(output_path, ec)) {
        output_path /= std::filesystem::path(note->filename).filename();
    }

    const bool existed_before = std::filesystem::exists(output_path, ec);
    const bool decrypted =
        crypto_lab02::crypto::CryptoCore::decrypt_file(temp_enc_path, output_path, *dek_ptr, {});
    temp_guard.cleanup();

    if (!decrypted) {
        if (!existed_before) {
            std::filesystem::remove(output_path, ec);
        }
        set_status(StatusLevel::Error,
                   "Decryption failed (invalid auth tag, corrupted ciphertext, or wrong key).");
        return;
    }

    set_status(StatusLevel::Success, "Decrypted note saved to: " + output_path.string());
}

void TuiApp::on_create_share_for_selected_note() {
    const NoteListItem* note = selected_note();
    if (note == nullptr) {
        set_status(StatusLevel::Error, "No note selected to share.");
        return;
    }

    const auto* dek_ptr = session_.find_note_dek(note->note_id);
    if (dek_ptr == nullptr || dek_ptr->empty()) {
        set_status(StatusLevel::Error,
                   "DEK for '" + note->note_id + "' is not available in current session RAM.");
        return;
    }

    ShareCreateRequest req;
    const std::string ttl_trimmed = trim(share_ttl_str_);
    if (!ttl_trimmed.empty()) {
        try {
            req.expires_in_seconds = std::stoi(ttl_trimmed);
            if (req.expires_in_seconds <= 0 || req.expires_in_seconds > 2592000) {
                set_status(StatusLevel::Error, "TTL must be between 1 and 2592000 seconds.");
                return;
            }
        } catch (const std::exception&) {
            set_status(StatusLevel::Error, "Invalid TTL value.");
            return;
        }
    }

    const std::string views_trimmed = trim(share_max_views_str_);
    if (!views_trimmed.empty()) {
        try {
            req.max_views = std::stoi(views_trimmed);
            if (req.max_views < 0) {
                set_status(StatusLevel::Error, "Max views must be >= 0 (0 = unlimited).");
                return;
            }
        } catch (const std::exception&) {
            set_status(StatusLevel::Error, "Invalid max views value.");
            return;
        }
    }

    if (share_mode_index_ == 0) {
        // Temporary URL (Public / Auth Link with #key= fragment)
        req.require_auth = share_require_auth_;
        const ApiResult res = api_client_.create_share(session_.jwt_token(), note->note_id, req);
        if (!res.ok) {
            format_share_error("Create share", res);
            return;
        }
        if (!res.data.is_object() || !res.data.contains("share_token") ||
            !res.data["share_token"].is_string()) {
            set_status(StatusLevel::Error, "Server response missing share_token.");
            return;
        }

        const std::string token = res.data["share_token"].get<std::string>();
        std::string share_base_url = make_base_url() + "/api/v1/shares/" + token;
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
        std::string dek_b64url =
            crypto_lab02::crypto::CryptoCore::base64url_encode(dek_ptr->data(), dek_ptr->size());

        wipe_string(last_share_url_);
        last_share_kind_ =
            req.require_auth ? "Auth Link (#key= stays local)" : "Public Link (#key= stays local)";
        last_share_token_ = token;
        last_share_url_ = share_base_url + "#key=" + dek_b64url;
        revoke_token_input_ = token;
        wipe_string(dek_b64url);

        set_status(StatusLevel::Success,
                   "Temporary share link created for '" + note->filename + "'.");
        return;
    }

    // E2EE Share (X25519 + HKDF-SHA256 + AES-256-GCM DEK wrap)
    const std::string recipient = trim(share_recipient_);
    if (recipient.empty()) {
        set_status(StatusLevel::Error, "Recipient username is required for E2EE share.");
        return;
    }

    const ApiResult pub_res = api_client_.get_user_public_key(recipient, session_.jwt_token());
    if (!pub_res.ok) {
        format_share_error("Fetch recipient public key", pub_res);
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
        set_status(StatusLevel::Error, "Server response missing recipient public_key.");
        return;
    }

    const auto pub_bytes_opt = crypto_lab02::crypto::CryptoCore::base64_decode(pub_key_b64);
    if (!pub_bytes_opt.has_value() ||
        pub_bytes_opt->size() != crypto_lab02::crypto::X25519_KEY_SIZE) {
        set_status(StatusLevel::Error, "Recipient X25519 public key is invalid.");
        return;
    }

    std::array<std::uint8_t, crypto_lab02::crypto::X25519_KEY_SIZE> recipient_pub{};
    std::memcpy(recipient_pub.data(), pub_bytes_opt->data(),
                crypto_lab02::crypto::X25519_KEY_SIZE);

    auto wrapped_opt = crypto_lab02::crypto::CryptoCore::wrap_dek_e2ee(*dek_ptr, recipient_pub);
    if (!wrapped_opt.has_value()) {
        set_status(StatusLevel::Error, "Failed to wrap DEK via X25519 E2EE.");
        return;
    }

    req.require_auth = true;
    req.recipient_username = recipient;
    req.wrapped_dek_package = std::move(*wrapped_opt);

    const ApiResult res = api_client_.create_share(session_.jwt_token(), note->note_id, req);
    if (!res.ok) {
        format_share_error("Create E2EE share", res);
        return;
    }
    if (!res.data.is_object() || !res.data.contains("share_token") ||
        !res.data["share_token"].is_string()) {
        set_status(StatusLevel::Error, "Server response missing share_token.");
        return;
    }

    const std::string token = res.data["share_token"].get<std::string>();
    std::string share_display_url = make_base_url() + "/api/v1/shares/" + token;
    if (res.data.contains("share_url") && res.data["share_url"].is_string() &&
        !res.data["share_url"].get<std::string>().empty()) {
        share_display_url = res.data["share_url"].get<std::string>();
        if (!share_display_url.empty() && share_display_url.front() == '/') {
            share_display_url = make_base_url() + share_display_url;
        }
    }
    wipe_string(last_share_url_);
    last_share_kind_ = "E2EE Share for '" + recipient + "'";
    last_share_token_ = token;
    last_share_url_ = share_display_url;
    revoke_token_input_ = token;

    set_status(StatusLevel::Success,
               "E2EE share created for recipient '" + recipient + "'.");
}

void TuiApp::on_revoke_share_submit() {
    auto parsed_opt = CliApp::parse_share_url(revoke_token_input_);
    wipe_string(revoke_token_input_);
    if (!parsed_opt.has_value()) {
        set_status(StatusLevel::Error, "Enter a valid share token or share URL to revoke.");
        return;
    }
    wipe_string(parsed_opt->key_b64url);

    const ApiResult res = api_client_.revoke_share(session_.jwt_token(), parsed_opt->token);
    if (!res.ok) {
        format_share_error("Revoke share", res);
        return;
    }

    if (last_share_token_ == parsed_opt->token) {
        on_clear_share_result();
    }
    set_status(StatusLevel::Success, "Share link revoked successfully.");
}

void TuiApp::on_delete_selected_note() {
    const NoteListItem* note = selected_note();
    if (note == nullptr) {
        set_status(StatusLevel::Error, "No note selected to delete.");
        return;
    }

    const std::string deleted_id = note->note_id;
    const std::string deleted_name = note->filename;

    const ApiResult res = api_client_.delete_note(session_.jwt_token(), deleted_id);
    if (!res.ok) {
        set_status(StatusLevel::Error,
                   "Delete failed (" + std::to_string(res.status_code) + "): " + res.error_message);
        return;
    }

    session_.remove_note_dek(deleted_id);
    refresh_notes(false);
    set_status(StatusLevel::Success,
               "Deleted note '" + deleted_name + "' (" + deleted_id + ") and wiped DEK.");
}

void TuiApp::on_copy_share_url() {
    if (last_share_url_.empty()) {
        set_status(StatusLevel::Error, "No active share URL to copy.");
        return;
    }

    std::string encoded = crypto_lab02::crypto::CryptoCore::base64_encode(
        reinterpret_cast<const std::uint8_t*>(last_share_url_.data()), last_share_url_.size());
    std::cout << "\033]52;c;" << encoded << "\a" << std::flush;
    wipe_string(encoded);

    set_status(StatusLevel::Success,
               "Copied share URL to clipboard via OSC 52 (or use 'Save URL to File' if terminal "
               "blocks OSC 52).");
}

void TuiApp::on_save_share_url_to_file() {
    if (last_share_url_.empty()) {
        set_status(StatusLevel::Error, "No active share URL to save.");
        return;
    }

    wipe_and_remove_saved_share_url_file();

    std::error_code ec;
    const auto temp_dir = std::filesystem::temp_directory_path(ec);
    if (ec) {
        set_status(StatusLevel::Error, "Failed to resolve temporary directory.");
        return;
    }

    const auto rand_bytes = crypto_lab02::crypto::CryptoCore::random_bytes(16);
    const std::string suffix = crypto_lab02::crypto::CryptoCore::base64url_encode(rand_bytes);
    const auto out_path = temp_dir / ("crypto_lab02_share_" + suffix + ".txt");

    std::string payload = last_share_url_ + "\n";

#ifndef _WIN32
    const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        wipe_string(payload);
        set_status(StatusLevel::Error, "Failed to securely create temporary share URL file.");
        return;
    }

    bool write_ok = true;
    std::size_t total_written = 0;
    while (total_written < payload.size()) {
        const ssize_t n =
            ::write(fd, payload.data() + total_written, payload.size() - total_written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            write_ok = false;
            break;
        }
        total_written += static_cast<std::size_t>(n);
    }
    const int close_rc = ::close(fd);
    wipe_string(payload);

    if (!write_ok || close_rc != 0) {
        std::filesystem::remove(out_path, ec);
        set_status(StatusLevel::Error, "Failed to write share URL to temporary file.");
        return;
    }
#else
    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        wipe_string(payload);
        set_status(StatusLevel::Error, "Failed to open file for saving share URL.");
        return;
    }
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    ofs.flush();
    ofs.close();
    wipe_string(payload);
    if (!ofs) {
        std::filesystem::remove(out_path, ec);
        set_status(StatusLevel::Error, "Failed to write share URL to file.");
        return;
    }
#endif

    saved_share_url_path_ = out_path;
    set_status(StatusLevel::Success,
               "Saved share URL (0600) to: " + saved_share_url_path_.string() +
                   " (auto-wiped on Clear/Logout/Quit).");
}

void TuiApp::on_clear_share_result() {
    wipe_and_remove_saved_share_url_file();
    wipe_string(last_share_url_);
    last_share_token_.clear();
    last_share_kind_.clear();
}

void TuiApp::on_open_share_submit() {
    auto parsed_opt = CliApp::parse_share_url(share_url_);
    if (!parsed_opt.has_value()) {
        set_status(StatusLevel::Error, "Invalid share URL or token format.");
        return;
    }

    const std::string output_path_str = normalize_path_input(share_output_path_);
    if (output_path_str.empty()) {
        wipe_string(parsed_opt->key_b64url);
        set_status(StatusLevel::Error, "Output file path is required.");
        return;
    }

    static const std::string empty_jwt;
    const std::string& jwt = session_.is_authenticated() ? session_.jwt_token() : empty_jwt;
    const ApiResult res = api_client_.access_share(parsed_opt->token, jwt);
    if (!res.ok) {
        wipe_string(parsed_opt->key_b64url);
        format_share_error("Open share link", res);
        return;
    }

    if (!res.data.is_object() || !res.data.contains("encrypted_payload_b64") ||
        !res.data["encrypted_payload_b64"].is_string()) {
        wipe_string(parsed_opt->key_b64url);
        set_status(StatusLevel::Error, "Server response missing encrypted_payload_b64.");
        return;
    }

    crypto_lab02::crypto::SecureBytes dek;
    const auto wrapped_pkg_opt = extract_wrapped_dek_package(res.data);
    if (wrapped_pkg_opt.has_value()) {
        wipe_string(parsed_opt->key_b64url);
        if (!session_.is_authenticated() || session_.private_key().empty()) {
            set_status(StatusLevel::Error,
                       "E2EE share requires logging in with the recipient account.");
            return;
        }
        auto unwrapped_opt = crypto_lab02::crypto::CryptoCore::unwrap_dek_e2ee(
            *wrapped_pkg_opt, session_.private_key());
        if (!unwrapped_opt.has_value()) {
            set_status(StatusLevel::Error,
                       "Failed to unwrap E2EE DEK (wrong private key or tampered package).");
            return;
        }
        dek = std::move(*unwrapped_opt);
    } else {
        if (parsed_opt->key_b64url.empty()) {
            set_status(StatusLevel::Error,
                       "Missing #key=<base64url_dek> fragment in share URL.");
            return;
        }
        auto decoded_dek =
            crypto_lab02::crypto::CryptoCore::base64url_decode_secure(parsed_opt->key_b64url);
        wipe_string(parsed_opt->key_b64url);
        if (!decoded_dek.has_value() ||
            decoded_dek->size() != crypto_lab02::crypto::AES_KEY_SIZE) {
            set_status(StatusLevel::Error, "Invalid decryption key in URL fragment.");
            return;
        }
        dek = std::move(*decoded_dek);
    }

    const auto ciphertext_opt = crypto_lab02::crypto::CryptoCore::base64_decode(
        res.data["encrypted_payload_b64"].get<std::string>());
    if (!ciphertext_opt.has_value()) {
        dek.clear();
        set_status(StatusLevel::Error, "Downloaded ciphertext is not valid Base64.");
        return;
    }

    const auto temp_enc_opt = make_temp_enc_path("share");
    if (!temp_enc_opt.has_value()) {
        dek.clear();
        set_status(StatusLevel::Error, "Failed to allocate temporary ciphertext path.");
        return;
    }
    const std::filesystem::path temp_enc_path = *temp_enc_opt;
    TempFileGuard temp_guard(temp_enc_path);

    if (!write_binary_file(temp_enc_path, *ciphertext_opt)) {
        dek.clear();
        set_status(StatusLevel::Error, "Failed to write temporary ciphertext file.");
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
        set_status(StatusLevel::Error,
                   "Decryption failed (invalid auth tag, tampered ciphertext, or wrong key).");
        return;
    }

    wipe_string(share_url_);
    set_status(StatusLevel::Success,
               "Shared note decrypted and saved to: " + output_path.string());
}

void TuiApp::on_logout() {
    if (session_.is_authenticated()) {
        (void)api_client_.logout(session_.jwt_token());
    }
    clear_sensitive_ui_buffers();
    session_.clear();
    notes_.clear();
    note_labels_.clear();
    selected_note_index_ = 0;
    upload_file_path_.clear();
    download_output_path_.clear();
    share_recipient_.clear();
    screen_index_ = 0;
    unauth_tab_index_ = 0;
    set_status(StatusLevel::Info, "Logged out. JWT, private key, and DEKs wiped from RAM.");
}

int TuiApp::run() {
    using namespace ftxui;

    auto screen = ScreenInteractive::Fullscreen();
    auto quit_and_clean = [&] {
        clear_sensitive_ui_buffers();
        session_.clear();
        screen.ExitLoopClosure()();
    };

    auto on_non_ascii_rejected = [this](const std::string& ch) {
        if (ch.size() > 1 || (!ch.empty() && static_cast<unsigned char>(ch[0]) >= 0x80U)) {
            set_status(StatusLevel::Error,
                       "Telex/non-ASCII input blocked in this field — switch IME to English.");
        } else {
            set_status(StatusLevel::Error,
                       "Unsupported character ignored in this field.");
        }
    };

    auto on_digits_rejected = [this](const std::string& ch) {
        if (ch.size() > 1 || (!ch.empty() && static_cast<unsigned char>(ch[0]) >= 0x80U)) {
            set_status(StatusLevel::Error,
                       "Telex/non-ASCII input blocked — digits [0-9] only.");
        } else {
            set_status(StatusLevel::Error, "Digits [0-9] only in this field.");
        }
    };

    // =========================================================================
    // 1. UNAUTHENTICATED SCREEN (3 Tabs: Login | Register | Open Share Link)
    // =========================================================================
    std::vector<std::string> unauth_tab_titles = {"F1: Login", "F2: Register",
                                                  "F3: Open Share Link"};
    auto tab_toggle = Toggle(&unauth_tab_titles, &unauth_tab_index_);

    // Tab 0: Login
    Component login_pw_input;
    auto login_user_input = make_styled_input(StyledInputConfig{
        &login_username_,
        "username (ASCII)",
        InputFilter::AsciiIdentifier,
        false,
        0,
        [&] {
            if (login_pw_input) {
                login_pw_input->TakeFocus();
            }
        },
        on_non_ascii_rejected,
    });
    login_pw_input = make_styled_input(StyledInputConfig{
        &login_password_,
        "password (ASCII)",
        InputFilter::AsciiPassword,
        true,
        0,
        [this] { on_login_submit(); },
        on_non_ascii_rejected,
    });
    auto login_submit_btn = Button("  Login  ", [this] { on_login_submit(); });

    auto login_tab = Container::Vertical({
        login_user_input,
        login_pw_input,
        login_submit_btn,
    });

    auto login_renderer = Renderer(login_tab, [&] {
        return vbox({
            text("Sign in to your account") | bold | color(Color::CyanLight),
            separator(),
            hbox({text(" Username : ") | size(WIDTH, EQUAL, 14), login_user_input->Render() | flex}),
            hbox({text(" Password : ") | size(WIDTH, EQUAL, 14), login_pw_input->Render() | flex}),
            text(" Tip: Switch IME to English (ASCII) before typing credentials.") | dim,
            text(""),
            hbox({filler(), login_submit_btn->Render(), filler()}),
        });
    });

    // Tab 1: Register
    Component reg_pw_input;
    auto reg_user_input = make_styled_input(StyledInputConfig{
        &register_username_,
        "3-64 chars [a-zA-Z0-9_-]",
        InputFilter::AsciiIdentifier,
        false,
        0,
        [&] {
            if (reg_pw_input) {
                reg_pw_input->TakeFocus();
            }
        },
        on_non_ascii_rejected,
    });
    auto submit_register_and_focus = [&] {
        on_register_submit();
        if (unauth_tab_index_ == 0 && login_pw_input) {
            login_pw_input->TakeFocus();
        }
    };
    reg_pw_input = make_styled_input(StyledInputConfig{
        &register_password_,
        "min 12 ASCII chars",
        InputFilter::AsciiPassword,
        true,
        12,
        submit_register_and_focus,
        on_non_ascii_rejected,
    });
    auto reg_submit_btn = Button("  Register  ", submit_register_and_focus);

    auto register_tab = Container::Vertical({
        reg_user_input,
        reg_pw_input,
        reg_submit_btn,
    });

    auto register_renderer = Renderer(register_tab, [&] {
        return vbox({
            text("Create a new account (auto-generates X25519 keypair)") | bold |
                color(Color::CyanLight),
            separator(),
            hbox({text(" Username : ") | size(WIDTH, EQUAL, 14), reg_user_input->Render() | flex}),
            hbox({text(" Password : ") | size(WIDTH, EQUAL, 14), reg_pw_input->Render() | flex}),
            text(" Password must be 12-1024 ASCII chars. Username: 3-64 [a-zA-Z0-9_-].") | dim,
            text(""),
            hbox({filler(), reg_submit_btn->Render(), filler()}),
        });
    });

    // Tab 2: Open Share Link (Unauthenticated)
    Component unauth_share_out_input;
    auto unauth_share_url_input = make_styled_input(StyledInputConfig{
        &share_url_,
        "http://127.0.0.1:8080/api/v1/shares/<token>#key=...",
        InputFilter::AsciiNoSpace,
        false,
        0,
        [&] {
            if (unauth_share_out_input) {
                unauth_share_out_input->TakeFocus();
            }
        },
        on_non_ascii_rejected,
    });
    unauth_share_out_input = make_styled_input(StyledInputConfig{
        &share_output_path_,
        "/path/to/decrypted_output",
        InputFilter::Utf8Path,
        false,
        0,
        [this] { on_open_share_submit(); },
        nullptr,
    });
    auto unauth_share_btn = Button("  Download & Decrypt  ", [this] { on_open_share_submit(); });

    auto unauth_share_tab = Container::Vertical({
        unauth_share_url_input,
        unauth_share_out_input,
        unauth_share_btn,
    });

    auto unauth_share_renderer = Renderer(unauth_share_tab, [&] {
        return vbox({
            text("Open a temporary share link (#key= stays local, never sent to server)") | bold |
                color(Color::CyanLight),
            separator(),
            hbox({text(" Share URL : ") | size(WIDTH, EQUAL, 14),
                  unauth_share_url_input->Render() | flex}),
            hbox({text(" Save To   : ") | size(WIDTH, EQUAL, 14),
                  unauth_share_out_input->Render() | flex}),
            text(""),
            hbox({filler(), unauth_share_btn->Render(), filler()}),
        });
    });

    auto unauth_tabs_container = Container::Tab(
        {
            login_renderer,
            register_renderer,
            unauth_share_renderer,
        },
        &unauth_tab_index_);

    auto quit_btn_unauth = Button(" Quit ", quit_and_clean);
    auto unauth_container = Container::Vertical({
        tab_toggle,
        unauth_tabs_container,
        quit_btn_unauth,
    });

    auto unauth_renderer = Renderer(unauth_container, [&] {
        return vbox({
            hbox({filler(), tab_toggle->Render(), filler()}) | border,
            unauth_tabs_container->Render() | border | flex,
            hbox({filler(), quit_btn_unauth->Render()}),
        });
    });

    // =========================================================================
    // 2. AUTHENTICATED 2-COLUMN DASHBOARD
    // =========================================================================
    // Left Column: Navigation Menu + Logout / Quit
    std::vector<std::string> nav_entries = {
        "F1: My Notes",
        "F2: Upload Note",
        "F3: Open Share",
    };
    auto nav_menu = Menu(&nav_entries, &nav_index_);
    auto sidebar_logout_btn = Button(" Logout ", [this] { on_logout(); });
    auto sidebar_quit_btn = Button(" Quit ", quit_and_clean);

    auto sidebar_container = Container::Vertical({
        nav_menu,
        sidebar_logout_btn,
        sidebar_quit_btn,
    });

    auto sidebar_renderer = Renderer(sidebar_container, [&] {
        return vbox({
                   text(" Navigation ") | bold | color(Color::CyanLight),
                   separator(),
                   nav_menu->Render(),
                   filler(),
                   separator(),
                   sidebar_logout_btn->Render() | center,
                   sidebar_quit_btn->Render() | center,
               }) |
               border | size(WIDTH, EQUAL, 22);
    });

    // Right Column Panel 0: My Notes
    auto refresh_btn = Button(" Refresh ", [this] { refresh_notes(true); });
    auto delete_btn = Button(" Delete Note ", [this] { on_delete_selected_note(); });
    auto notes_list_menu = Menu(&note_labels_, &selected_note_index_);

    auto dl_path_input = make_styled_input(StyledInputConfig{
        &download_output_path_,
        "/path/to/save_file",
        InputFilter::Utf8Path,
        false,
        0,
        [this] { on_download_selected_note(); },
        nullptr,
    });
    auto dl_btn = Button(" Download & Decrypt ", [this] { on_download_selected_note(); });

    std::vector<std::string> share_mode_titles = {"Temporary URL (#key=)", "E2EE (X25519)"};
    auto share_mode_toggle = Toggle(&share_mode_titles, &share_mode_index_);

    Component share_views_input;
    Component share_auth_checkbox;
    Component share_recipient_input;
    auto share_ttl_input = make_styled_input(StyledInputConfig{
        &share_ttl_str_,
        "300",
        InputFilter::DigitsOnly,
        false,
        0,
        [&] {
            if (share_views_input) {
                share_views_input->TakeFocus();
            }
        },
        on_digits_rejected,
    });
    share_views_input = make_styled_input(StyledInputConfig{
        &share_max_views_str_,
        "1",
        InputFilter::DigitsOnly,
        false,
        0,
        [&] {
            if (share_mode_index_ == 0 && share_auth_checkbox) {
                share_auth_checkbox->TakeFocus();
            } else if (share_mode_index_ == 1 && share_recipient_input) {
                share_recipient_input->TakeFocus();
            }
        },
        on_digits_rejected,
    });
    share_auth_checkbox = Checkbox("Require login", &share_require_auth_);
    share_recipient_input = make_styled_input(StyledInputConfig{
        &share_recipient_,
        "recipient username",
        InputFilter::AsciiIdentifier,
        false,
        0,
        [this] { on_create_share_for_selected_note(); },
        on_non_ascii_rejected,
    });
    auto share_mode_specific_tab =
        Container::Tab({share_auth_checkbox, share_recipient_input}, &share_mode_index_);
    auto create_share_btn =
        Button(" Create Share ", [this] { on_create_share_for_selected_note(); });

    auto revoke_input = make_styled_input(StyledInputConfig{
        &revoke_token_input_,
        "paste share token or URL",
        InputFilter::AsciiNoSpace,
        false,
        0,
        [this] { on_revoke_share_submit(); },
        on_non_ascii_rejected,
    });
    auto revoke_btn = Button(" Revoke ", [this] { on_revoke_share_submit(); });

    auto copy_share_url_btn =
        Maybe(Button(" Copy URL ", [this] { on_copy_share_url(); }),
              [this] { return !last_share_url_.empty(); });
    auto save_share_url_btn =
        Maybe(Button(" Save URL to File ", [this] { on_save_share_url_to_file(); }),
              [this] { return !last_share_url_.empty(); });
    auto clear_share_box_btn =
        Maybe(Button(" Clear ", [this] { on_clear_share_result(); }),
              [this] { return !last_share_url_.empty(); });

    auto my_notes_container = Container::Vertical({
        Container::Horizontal({refresh_btn, delete_btn}),
        notes_list_menu,
        Container::Horizontal({dl_path_input, dl_btn}),
        share_mode_toggle,
        Container::Horizontal({share_ttl_input, share_views_input}),
        share_mode_specific_tab,
        create_share_btn,
        Container::Horizontal({revoke_input, revoke_btn}),
        Container::Horizontal({copy_share_url_btn, save_share_url_btn, clear_share_box_btn}),
    });

    auto my_notes_renderer = Renderer(my_notes_container, [&] {
        const NoteListItem* sel = selected_note();

        Element list_elem = notes_.empty()
                                ? (text("  (No notes yet. Use 'Upload Note' to add a file.)") | dim)
                                : (notes_list_menu->Render() | vscroll_indicator | frame |
                                   size(HEIGHT, LESS_THAN, 7));

        Element selected_banner =
            sel != nullptr
                ? hbox({text(" Selected: ") | bold, text(sel->filename) | color(Color::YellowLight),
                        text("  ID: " + sel->note_id) | dim})
                : (text(" Selected: (none)") | dim);

        Element share_extra_row =
            (share_mode_index_ == 0)
                ? hbox({text(" Auth      : "), share_auth_checkbox->Render()})
                : hbox({text(" Recipient : "), share_recipient_input->Render() | flex});

        Elements sections = {
            hbox({text(" My Notes (" + std::to_string(notes_.size()) + ") ") | bold |
                      color(Color::CyanLight),
                  filler(), refresh_btn->Render(), text(" "), delete_btn->Render()}),
            separator(),
            list_elem,
            separator(),
            selected_banner,
            hbox({text(" Save To   : "), dl_path_input->Render() | flex, text(" "),
                  dl_btn->Render()}),
            separator(),
            hbox({text(" Share Mode: "), share_mode_toggle->Render()}),
            hbox({text(" TTL (sec) : "), share_ttl_input->Render() | size(WIDTH, EQUAL, 14),
                  text("  Max Views (0=inf): "),
                  share_views_input->Render() | size(WIDTH, EQUAL, 12)}),
            share_extra_row,
            hbox({text("             "), create_share_btn->Render()}),
            separator(),
            hbox({text(" Revoke    : "), revoke_input->Render() | flex, text(" "),
                  revoke_btn->Render()}),
        };

        if (!last_share_url_.empty()) {
            Elements url_lines = wrap_text_lines(last_share_url_, 50);
            sections.push_back(
                vbox({
                    hbox({text(" Share Result — " + last_share_kind_ + " ") | bold |
                              color(Color::GreenLight),
                          filler(), copy_share_url_btn->Render(), text(" "),
                          save_share_url_btn->Render(), text(" "),
                          clear_share_box_btn->Render()}),
                    separator(),
                    hbox({text(" Token : ") | dim, text(last_share_token_)}),
                    text(" URL (wrapped — use 'Copy URL' or 'Save URL to File'):") | bold,
                    vbox(std::move(url_lines)) | borderLight,
                }) |
                border);
        }

        return vbox(std::move(sections)) | vscroll_indicator | yframe;
    });

    // Right Column Panel 1: Upload Note
    auto upload_path_input = make_styled_input(StyledInputConfig{
        &upload_file_path_,
        "/path/to/note.txt (.pdf, .docx, ...)",
        InputFilter::Utf8Path,
        false,
        0,
        [this] { on_upload_note_submit(); },
        nullptr,
    });
    auto upload_submit_btn =
        Button("  Encrypt (AES-256-GCM) & Upload  ", [this] { on_upload_note_submit(); });

    auto upload_container = Container::Vertical({
        upload_path_input,
        upload_submit_btn,
    });

    auto upload_renderer = Renderer(upload_container, [&] {
        return vbox({
            text(" Upload & Encrypt Local File ") | bold | color(Color::CyanLight),
            separator(),
            paragraph("Client generates a random 256-bit DEK, encrypts the file with AES-256-GCM "
                      "in binary mode, uploads only ciphertext + metadata, and keeps DEK in RAM.") |
                dim,
            text(""),
            hbox({text(" File Path : ") | size(WIDTH, EQUAL, 14),
                  upload_path_input->Render() | flex}),
            text(""),
            hbox({filler(), upload_submit_btn->Render(), filler()}),
        });
    });

    // Right Column Panel 2: Open Share Link (Authenticated — supports Public, Auth & E2EE)
    Component auth_share_out_input;
    auto auth_share_url_input = make_styled_input(StyledInputConfig{
        &share_url_,
        "http://127.0.0.1:8080/api/v1/shares/<token>[#key=...]",
        InputFilter::AsciiNoSpace,
        false,
        0,
        [&] {
            if (auth_share_out_input) {
                auth_share_out_input->TakeFocus();
            }
        },
        on_non_ascii_rejected,
    });
    auth_share_out_input = make_styled_input(StyledInputConfig{
        &share_output_path_,
        "/path/to/decrypted_output",
        InputFilter::Utf8Path,
        false,
        0,
        [this] { on_open_share_submit(); },
        nullptr,
    });
    auto auth_share_btn = Button("  Download & Decrypt  ", [this] { on_open_share_submit(); });

    auto auth_share_container = Container::Vertical({
        auth_share_url_input,
        auth_share_out_input,
        auth_share_btn,
    });

    auto auth_share_renderer = Renderer(auth_share_container, [&] {
        return vbox({
            text(" Open Share Link (Public / Auth / E2EE) ") | bold | color(Color::CyanLight),
            separator(),
            paragraph("Supports #key=<base64url> links and E2EE shares addressed to your account "
                      "(unwraps DEK using your X25519 private key in RAM).") |
                dim,
            text(""),
            hbox({text(" Share URL : ") | size(WIDTH, EQUAL, 14),
                  auth_share_url_input->Render() | flex}),
            hbox({text(" Save To   : ") | size(WIDTH, EQUAL, 14),
                  auth_share_out_input->Render() | flex}),
            text(""),
            hbox({filler(), auth_share_btn->Render(), filler()}),
        });
    });

    auto right_pane_tabs = Container::Tab(
        {
            my_notes_renderer,
            upload_renderer,
            auth_share_renderer,
        },
        &nav_index_);

    auto dashboard_container = Container::Horizontal({
        sidebar_renderer,
        right_pane_tabs,
    });

    auto dashboard_renderer = Renderer(dashboard_container, [&] {
        return hbox({
                   sidebar_renderer->Render(),
                   right_pane_tabs->Render() | border | flex,
               }) |
               flex;
    });

    // =========================================================================
    // 3. ROOT LAYOUT + BOTTOM STATUS BAR
    // =========================================================================
    auto root_tabs = Container::Tab({unauth_renderer, dashboard_renderer}, &screen_index_);

    // Focus directly on Login Username at startup
    login_user_input->TakeFocus();

    auto main_renderer = Renderer(root_tabs, [&] {
        const std::string mode_label =
            config_.mock_mode
                ? "MOCK"
                : ("LIVE " + config_.server_host + ":" + std::to_string(config_.server_port));

        const std::string user_label =
            session_.is_authenticated() ? ("User: " + session_.username()) : "Not logged in";

        Color status_color = Color::GrayLight;
        std::string status_prefix = "[INFO] ";
        if (status_level_ == StatusLevel::Success) {
            status_color = Color::GreenLight;
            status_prefix = "[OK] ";
        } else if (status_level_ == StatusLevel::Error) {
            status_color = Color::RedLight;
            status_prefix = "[ERROR] ";
        }

        auto header = hbox({
                          text(" Crypto-Lab-02 Secure Note TUI ") | bold | color(Color::CyanLight),
                          filler(),
                          text(" " + user_label + " | " + mode_label + " ") | color(Color::YellowLight),
                      }) |
                      border;

        auto status_bar =
            hbox({
                text(" " + status_prefix) | bold | color(status_color),
                paragraph(status_message_) | color(status_color) | flex,
            }) |
            border;

        auto footer =
            hbox({
                text(" [Tab/Shift+Tab] Next/Prev  [Arrows] Move  [Enter] Next/Submit  "
                     "[F1-F3] Tabs  [Ctrl+Q/F10] Quit ") |
                    dim,
            }) |
            center;

        return vbox({
                   header,
                   root_tabs->Render() | flex,
                   status_bar,
                   footer,
               });
    });

    const Event kCtrlQ = Event::Special(std::string(1, '\x11'));

    auto app_component = CatchEvent(main_renderer, [&](Event event) {
        if (event == kCtrlQ || event == Event::F10) {
            quit_and_clean();
            return true;
        }

        if (event == Event::Escape) {
            if (screen_index_ == 0) {
                tab_toggle->TakeFocus();
            } else {
                nav_menu->TakeFocus();
            }
            set_status(StatusLevel::Info,
                       "Focus returned to menu. Press Ctrl+Q / F10 or click Quit to exit.");
            return true;
        }

        if (event == Event::F1) {
            if (screen_index_ == 0) {
                unauth_tab_index_ = 0;
                login_user_input->TakeFocus();
            } else {
                nav_index_ = 0;
                if (!notes_.empty()) {
                    notes_list_menu->TakeFocus();
                } else {
                    refresh_btn->TakeFocus();
                }
            }
            return true;
        }

        if (event == Event::F2) {
            if (screen_index_ == 0) {
                unauth_tab_index_ = 1;
                reg_user_input->TakeFocus();
            } else {
                nav_index_ = 1;
                upload_path_input->TakeFocus();
            }
            return true;
        }

        if (event == Event::F3) {
            if (screen_index_ == 0) {
                unauth_tab_index_ = 2;
                unauth_share_url_input->TakeFocus();
            } else {
                nav_index_ = 2;
                auth_share_url_input->TakeFocus();
            }
            return true;
        }

        if (event == Event::Tab || event == Event::TabReverse) {
            const bool reverse = (event == Event::TabReverse);
            if (screen_index_ == 0) {
                if (unauth_tab_index_ == 0) {
                    return cycle_focus(
                        {tab_toggle, login_user_input, login_pw_input, login_submit_btn,
                         quit_btn_unauth},
                        reverse);
                }
                if (unauth_tab_index_ == 1) {
                    return cycle_focus(
                        {tab_toggle, reg_user_input, reg_pw_input, reg_submit_btn, quit_btn_unauth},
                        reverse);
                }
                return cycle_focus(
                    {tab_toggle, unauth_share_url_input, unauth_share_out_input, unauth_share_btn,
                     quit_btn_unauth},
                    reverse);
            }

            if (nav_index_ == 0) {
                Component share_extra_focus =
                    (share_mode_index_ == 0) ? share_auth_checkbox : share_recipient_input;
                return cycle_focus(
                    {nav_menu, sidebar_logout_btn, sidebar_quit_btn, refresh_btn, delete_btn,
                     notes_list_menu, dl_path_input, dl_btn, share_mode_toggle, share_ttl_input,
                     share_views_input, share_extra_focus, create_share_btn, revoke_input,
                     revoke_btn, copy_share_url_btn, save_share_url_btn, clear_share_box_btn},
                    reverse);
            }
            if (nav_index_ == 1) {
                return cycle_focus(
                    {nav_menu, sidebar_logout_btn, sidebar_quit_btn, upload_path_input,
                     upload_submit_btn},
                    reverse);
            }
            return cycle_focus(
                {nav_menu, sidebar_logout_btn, sidebar_quit_btn, auth_share_url_input,
                 auth_share_out_input, auth_share_btn},
                reverse);
        }

        return false;
    });

    screen.Loop(app_component);

    clear_sensitive_ui_buffers();
    session_.clear();
    return 0;
}

}  // namespace crypto_lab02::client
