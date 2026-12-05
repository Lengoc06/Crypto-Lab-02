#pragma once

#include <sqlite3.h>
#include <string>

namespace crypto_lab02::db {

inline constexpr const char* kConnectionPragmasSql = R"SQL(
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA secure_delete = ON;
)SQL";

inline constexpr const char* kSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS users (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE COLLATE NOCASE
                      CHECK (length(username) BETWEEN 3 AND 64),
    password_hash     TEXT NOT NULL
                      CHECK (length(password_hash) > 0),
    password_salt     TEXT NOT NULL
                      CHECK (length(password_salt) >= 16),
    dh_public_key_b64 TEXT,
    dh_key_algorithm  TEXT NOT NULL DEFAULT 'X25519'
                      CHECK (dh_key_algorithm IN ('X25519', 'ECDH-P256', 'FFDH-2048')),
    created_at        INTEGER NOT NULL CHECK (created_at > 0),
    updated_at        INTEGER NOT NULL CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    jti_hash    TEXT NOT NULL UNIQUE CHECK (length(jti_hash) = 64),
    issued_at   INTEGER NOT NULL CHECK (issued_at > 0),
    expires_at  INTEGER NOT NULL CHECK (expires_at > issued_at),
    revoked_at  INTEGER CHECK (revoked_at IS NULL OR revoked_at >= issued_at)
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);

CREATE TABLE IF NOT EXISTS notes (
    id                TEXT PRIMARY KEY,
    owner_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL CHECK (length(original_filename) BETWEEN 1 AND 255),
    mime_type         TEXT NOT NULL DEFAULT 'application/octet-stream',
    file_size_bytes   INTEGER NOT NULL CHECK (file_size_bytes >= 0),
    storage_path      TEXT NOT NULL UNIQUE CHECK (length(storage_path) > 0),
    ciphertext_sha256 TEXT NOT NULL CHECK (length(ciphertext_sha256) = 64),
    cipher_algorithm  TEXT NOT NULL DEFAULT 'AES-256-GCM'
                      CHECK (cipher_algorithm IN ('AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305')),
    iv_b64            TEXT NOT NULL CHECK (length(iv_b64) >= 16),
    auth_tag_b64      TEXT NOT NULL CHECK (length(auth_tag_b64) >= 16),
    wrapped_dek_b64   TEXT,
    dek_wrap_iv_b64   TEXT,
    dek_wrap_tag_b64  TEXT,
    created_at        INTEGER NOT NULL CHECK (created_at > 0),
    updated_at        INTEGER NOT NULL CHECK (updated_at >= created_at),
    CHECK (
        (wrapped_dek_b64 IS NULL AND dek_wrap_iv_b64 IS NULL AND dek_wrap_tag_b64 IS NULL)
        OR
        (wrapped_dek_b64 IS NOT NULL AND dek_wrap_iv_b64 IS NOT NULL AND dek_wrap_tag_b64 IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_notes_owner_id ON notes(owner_id);

CREATE TABLE IF NOT EXISTS share_links (
    id                          TEXT PRIMARY KEY,
    note_id                     TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    created_by                  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash                  TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    share_type                  TEXT NOT NULL
                                CHECK (share_type IN ('url_public', 'url_auth', 'e2ee_direct')),
    require_auth                INTEGER NOT NULL DEFAULT 0 CHECK (require_auth IN (0, 1)),
    recipient_user_id           TEXT REFERENCES users(id) ON DELETE CASCADE,
    max_access_count            INTEGER CHECK (max_access_count IS NULL OR max_access_count > 0),
    access_count                INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
    expires_at                  INTEGER NOT NULL CHECK (expires_at > 0),
    auto_delete_note_on_expire  INTEGER NOT NULL DEFAULT 0 CHECK (auto_delete_note_on_expire IN (0, 1)),
    revoked_at                  INTEGER CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    dh_sender_ephemeral_pub_b64 TEXT,
    dh_kdf_salt_b64             TEXT,
    wrapped_key_ciphertext_b64  TEXT,
    wrapped_key_iv_b64          TEXT,
    wrapped_key_tag_b64         TEXT,
    created_at                  INTEGER NOT NULL CHECK (created_at > 0),
    CHECK (expires_at > created_at),
    CHECK (max_access_count IS NULL OR access_count <= max_access_count),
    CHECK (share_type != 'url_auth' OR require_auth = 1),
    CHECK (
        share_type != 'e2ee_direct' OR (
            require_auth = 1
            AND recipient_user_id IS NOT NULL
            AND dh_sender_ephemeral_pub_b64 IS NOT NULL
            AND dh_kdf_salt_b64 IS NOT NULL
            AND wrapped_key_ciphertext_b64 IS NOT NULL
            AND wrapped_key_iv_b64 IS NOT NULL
            AND wrapped_key_tag_b64 IS NOT NULL
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_share_links_note_id ON share_links(note_id);
CREATE INDEX IF NOT EXISTS idx_share_links_recipient_id ON share_links(recipient_user_id);
CREATE INDEX IF NOT EXISTS idx_share_links_expires_at ON share_links(expires_at);

CREATE TABLE IF NOT EXISTS dh_sessions (
    id                TEXT PRIMARY KEY,
    note_id           TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    initiator_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    responder_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    dh_algorithm      TEXT NOT NULL DEFAULT 'X25519'
                      CHECK (dh_algorithm IN ('X25519', 'ECDH-P256', 'FFDH-2048')),
    initiator_pub_b64 TEXT NOT NULL CHECK (length(initiator_pub_b64) > 0),
    responder_pub_b64 TEXT,
    status            TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'agreed', 'completed', 'expired', 'revoked')),
    expires_at        INTEGER NOT NULL CHECK (expires_at > created_at),
    created_at        INTEGER NOT NULL CHECK (created_at > 0),
    updated_at        INTEGER NOT NULL CHECK (updated_at >= created_at),
    CHECK (initiator_id != responder_id)
);

CREATE INDEX IF NOT EXISTS idx_dh_sessions_responder ON dh_sessions(responder_id, status);
CREATE INDEX IF NOT EXISTS idx_dh_sessions_expires_at ON dh_sessions(expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    action        TEXT NOT NULL CHECK (length(action) > 0),
    target_type   TEXT NOT NULL CHECK (target_type IN ('user', 'session', 'note', 'share', 'dh_session')),
    target_id     TEXT,
    status        TEXT NOT NULL CHECK (status IN ('SUCCESS', 'DENIED', 'ERROR')),
    detail        TEXT,
    created_at    INTEGER NOT NULL CHECK (created_at > 0)
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
)SQL";

inline bool exec_sql(sqlite3* db, const char* sql, std::string* err_out = nullptr) {
    char* raw_err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &raw_err);
    if (rc != SQLITE_OK) {
        if (err_out != nullptr) {
            *err_out = raw_err != nullptr ? raw_err : sqlite3_errmsg(db);
        }
        if (raw_err != nullptr) {
            sqlite3_free(raw_err);
        }
        return false;
    }
    return true;
}

inline bool init_database(sqlite3* db, std::string* err_out = nullptr) {
    if (db == nullptr) {
        if (err_out != nullptr) {
            *err_out = "sqlite3 handle is null";
        }
        return false;
    }
    return exec_sql(db, kConnectionPragmasSql, err_out) &&
           exec_sql(db, kSchemaSql, err_out);
}

}  // namespace crypto_lab02::db
