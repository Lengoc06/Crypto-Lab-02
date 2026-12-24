#pragma once

#include "access/access_manager.hpp"
#include "access/share_cleanup_scheduler.hpp"
#include "access/sqlite_share_store.hpp"
#include "auth/auth_service.hpp"
#include "server/note_store.hpp"

#include <httplib.h>

namespace crypto_lab02::server {

class Application {
public:
    Application(const std::filesystem::path& data_directory, std::string pepper,
                std::string jwt_secret, auth::Clock clock = access::AccessManager::system_utc_now);

    httplib::Server& http() { return http_; }

private:
    void register_auth_routes();
    void register_note_routes();
    void register_share_routes();

    auth::Clock clock_;
    db::Database db_;
    auth::AuthService auth_;
    NoteStore notes_;
    access::SqliteShareStore share_store_;
    access::OpenSslTokenProvider token_generator_;
    access::AccessManager shares_;
    access::ShareCleanupScheduler cleanup_;
    httplib::Server http_;
};

}  // namespace crypto_lab02::server
