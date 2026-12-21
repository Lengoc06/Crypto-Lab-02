#pragma once

#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

#include "client/ApiClient.hpp"
#include "client/ClientConfig.hpp"
#include "client/SessionManager.hpp"
#include "crypto/CryptoCore.h"

namespace crypto_lab02::client {

class TuiApp {
public:
    explicit TuiApp(const ClientConfig& config);
    ~TuiApp() noexcept;

    TuiApp(const TuiApp&) = delete;
    TuiApp& operator=(const TuiApp&) = delete;

    int run();

private:
    enum class StatusLevel {
        Info,
        Success,
        Error,
    };

    struct LocalKeyRecord {
        std::string public_key_b64;
        crypto_lab02::crypto::SecureBytes private_key;
    };

    struct NoteListItem {
        std::string note_id;
        std::string filename;
        std::string created_at;
    };

    void set_status(StatusLevel level, std::string message);
    void format_share_error(const std::string& action, const ApiResult& res);
    std::string make_base_url() const;
    void wipe_and_remove_saved_share_url_file() noexcept;
    void clear_sensitive_ui_buffers() noexcept;

    void refresh_notes(bool announce_status = false);
    const NoteListItem* selected_note() const noexcept;

    void on_login_submit();
    void on_register_submit();
    void on_open_share_submit();
    void on_upload_note_submit();
    void on_download_selected_note();
    void on_create_share_for_selected_note();
    void on_revoke_share_submit();
    void on_delete_selected_note();
    void on_copy_share_url();
    void on_save_share_url_to_file();
    void on_clear_share_result();
    void on_logout();

    ClientConfig config_;
    SessionManager session_;
    ApiClient api_client_;
    std::unordered_map<std::string, LocalKeyRecord> local_keys_;

    // Screen & navigation state
    int screen_index_ = 0;      // 0 = Unauthenticated, 1 = Authenticated Dashboard
    int unauth_tab_index_ = 0;  // 0 = Login, 1 = Register, 2 = Open Share Link
    int nav_index_ = 0;         // 0 = My Notes, 1 = Upload Note, 2 = Open Share Link

    // Unauthenticated inputs
    std::string login_username_;
    std::string login_password_;
    std::string register_username_;
    std::string register_password_;

    // Shared "Open Share Link" inputs (used in both unauth & dashboard)
    std::string share_url_;
    std::string share_output_path_;

    // Dashboard: My Notes state
    std::vector<NoteListItem> notes_;
    std::vector<std::string> note_labels_;
    int selected_note_index_ = 0;

    std::string download_output_path_;

    int share_mode_index_ = 0;  // 0 = Temporary URL (#key=), 1 = E2EE (X25519)
    std::string share_ttl_str_ = "300";
    std::string share_max_views_str_ = "1";
    bool share_require_auth_ = false;
    std::string share_recipient_;

    std::string revoke_token_input_;

    // Share Result Box (cleared & zeroized on dismiss/logout/quit)
    std::string last_share_kind_;
    std::string last_share_token_;
    std::string last_share_url_;
    std::filesystem::path saved_share_url_path_;

    // Dashboard: Upload Note state
    std::string upload_file_path_;

    // Status bar
    StatusLevel status_level_ = StatusLevel::Info;
    std::string status_message_ =
        "Ready. Tab/Arrows: navigate | Enter: next/submit | F1-F3: tabs | Ctrl+Q/F10: quit.";
};

}  // namespace crypto_lab02::client
