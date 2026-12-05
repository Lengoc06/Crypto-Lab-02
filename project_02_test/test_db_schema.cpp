#include "db/schema.hpp"

#include <httplib.h>
#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

struct SqliteDeleter {
    void operator()(sqlite3* db) const {
        if (db != nullptr) {
            (void)sqlite3_close(db);
        }
    }
};

struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) const {
        if (stmt != nullptr) {
            (void)sqlite3_finalize(stmt);
        }
    }
};

using UniqueDb = std::unique_ptr<sqlite3, SqliteDeleter>;
using UniqueStmt = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

void require_true(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "[FAIL] " << message << "\n";
        std::exit(1);
    }
}

UniqueDb open_memory_db() {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open(":memory:", &raw);
    UniqueDb db(raw);
    require_true(rc == SQLITE_OK && db != nullptr, "Failed to open in-memory SQLite DB");
    std::string err;
    require_true(crypto_lab02::db::init_database(db.get(), &err), "Schema init failed: " + err);
    return db;
}

bool exec_ok(sqlite3* db, const char* sql) {
    return crypto_lab02::db::exec_sql(db, sql);
}

int query_int(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw_stmt = nullptr;
    require_true(sqlite3_prepare_v2(db, sql, -1, &raw_stmt, nullptr) == SQLITE_OK,
                 std::string("Prepare failed: ") + sqlite3_errmsg(db));
    UniqueStmt stmt(raw_stmt);
    require_true(sqlite3_step(stmt.get()) == SQLITE_ROW, "Expected scalar row");
    return sqlite3_column_int(stmt.get(), 0);
}

std::string random_hex(std::size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    require_true(RAND_bytes(buf.data(), static_cast<int>(buf.size())) == 1,
                 "OpenSSL RAND_bytes failed");
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2);
    for (unsigned char b : buf) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    return out;
}

void test_server_libraries_integration() {
    // 1. nlohmann/json
    nlohmann::json payload = {{"app", "Crypto-Lab-02"}, {"encryption", "AES-256-GCM"}};
    require_true(payload["encryption"] == "AES-256-GCM", "nlohmann/json check failed");

    // 2. cpp-httplib (verify Server & SSLServer headers instantiate cleanly)
    httplib::Server srv;
    require_true(!srv.is_running(), "cpp-httplib Server should not be running before listen()");

    // 3. jwt-cpp with nlohmann/json traits & OpenSSL HS256 (ephemeral runtime secret)
    std::string ephemeral_hmac_material = random_hex(32);
    const auto now = std::chrono::system_clock::now();

    using JwtTraits = jwt::traits::nlohmann_json;

    const std::string token = jwt::create<JwtTraits>()
                                  .set_type("JWT")
                                  .set_issuer("crypto-lab-02")
                                  .set_subject("u-alice")
                                  .set_id("jti-test-001")
                                  .set_issued_at(now)
                                  .set_expires_at(now + std::chrono::minutes{10})
                                  .set_payload_claim("username", jwt::basic_claim<JwtTraits>(std::string("alice")))
                                  .sign(jwt::algorithm::hs256{ephemeral_hmac_material});

    const auto decoded = jwt::decode<JwtTraits>(token);
    const auto verifier = jwt::verify<JwtTraits>()
                              .allow_algorithm(jwt::algorithm::hs256{ephemeral_hmac_material})
                              .with_issuer("crypto-lab-02")
                              .with_subject("u-alice");
    std::error_code ec;
    verifier.verify(decoded, ec);
    require_true(!ec, "JWT verification failed: " + ec.message());

    // Tampered / wrong signing material must be rejected
    std::string wrong_material = random_hex(32);
    const auto bad_verifier = jwt::verify<JwtTraits>()
                                  .allow_algorithm(jwt::algorithm::hs256{wrong_material})
                                  .with_issuer("crypto-lab-02");
    std::error_code bad_ec;
    bad_verifier.verify(decoded, bad_ec);
    require_true(static_cast<bool>(bad_ec), "JWT with wrong signing key must be rejected");

    OPENSSL_cleanse(ephemeral_hmac_material.data(), ephemeral_hmac_material.size());
    OPENSSL_cleanse(wrong_material.data(), wrong_material.size());
}

void test_schema_constraints_and_access_control() {
    auto db = open_memory_db();

    require_true(query_int(db.get(), "PRAGMA foreign_keys;") == 1,
                 "PRAGMA foreign_keys must be enabled");

    // Seed 2 users
    require_true(exec_ok(db.get(),
        "INSERT INTO users(id, username, password_hash, password_salt, dh_public_key_b64, created_at, updated_at) "
        "VALUES ('u-alice', 'alice', '$scrypt$ln=15,r=8,p=1$hashA', 'c2FsdF9hbGljZV8xMjM0NTY=', 'pubA_b64', 1700000000, 1700000000);"),
        "Insert alice failed");
    require_true(exec_ok(db.get(),
        "INSERT INTO users(id, username, password_hash, password_salt, dh_public_key_b64, created_at, updated_at) "
        "VALUES ('u-bob', 'bob', '$scrypt$ln=15,r=8,p=1$hashB', 'c2FsdF9ib2JfMTIzNDU2Nzg=', 'pubB_b64', 1700000000, 1700000000);"),
        "Insert bob failed");

    // Duplicate username (case-insensitive) must fail
    require_true(!exec_ok(db.get(),
        "INSERT INTO users(id, username, password_hash, password_salt, created_at, updated_at) "
        "VALUES ('u-alice2', 'ALICE', '$scrypt$hash', 'c2FsdF9hbGljZV8xMjM0NTY=', 1700000000, 1700000000);"),
        "Case-insensitive duplicate username should be rejected");

    // Insert encrypted note (AES-256-GCM)
    const std::string cipher_sha(64, 'a');
    const std::string insert_note =
        "INSERT INTO notes(id, owner_id, original_filename, mime_type, file_size_bytes, storage_path, "
        "ciphertext_sha256, cipher_algorithm, iv_b64, auth_tag_b64, created_at, updated_at) VALUES "
        "('n-1', 'u-alice', 'secret.pdf', 'application/pdf', 2048, 'n-1.enc', '" + cipher_sha +
        "', 'AES-256-GCM', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000010, 1700000010);";
    require_true(exec_ok(db.get(), insert_note.c_str()), "Insert note failed");

    // Reject weak/unsupported cipher algorithm at DB level
    const std::string bad_cipher_note =
        "INSERT INTO notes(id, owner_id, original_filename, mime_type, file_size_bytes, storage_path, "
        "ciphertext_sha256, cipher_algorithm, iv_b64, auth_tag_b64, created_at, updated_at) VALUES "
        "('n-bad', 'u-alice', 'bad.txt', 'text/plain', 10, 'n-bad.enc', '" + cipher_sha +
        "', 'AES-256-ECB', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000010, 1700000010);";
    require_true(!exec_ok(db.get(), bad_cipher_note.c_str()),
                 "AES-256-ECB must be rejected by CHECK constraint");

    // Create time-limited & single-use share link
    const std::string tok_hash(64, 'b');
    const std::string insert_share =
        "INSERT INTO share_links(id, note_id, created_by, token_hash, share_type, require_auth, "
        "max_access_count, access_count, expires_at, created_at) VALUES "
        "('s-1', 'n-1', 'u-alice', '" + tok_hash + "', 'url_public', 0, 1, 0, 1700003600, 1700000020);";
    require_true(exec_ok(db.get(), insert_share.c_str()), "Insert share_link failed");

    // Atomic access increment before expiry succeeds once
    const std::string atomic_consume =
        "UPDATE share_links SET access_count = access_count + 1 "
        "WHERE token_hash = '" + tok_hash + "' AND revoked_at IS NULL AND expires_at > 1700001000 "
        "AND (max_access_count IS NULL OR access_count < max_access_count);";
    require_true(exec_ok(db.get(), atomic_consume.c_str()), "Atomic consume #1 failed");
    require_true(sqlite3_changes(db.get()) == 1, "First consume should affect 1 row");

    // Second consume hits max_access_count=1 and must update 0 rows
    require_true(exec_ok(db.get(), atomic_consume.c_str()), "Atomic consume #2 query failed");
    require_true(sqlite3_changes(db.get()) == 0, "Second consume must be denied (0 rows affected)");

    // Direct update bypassing limit must be blocked by CHECK constraint
    require_true(!exec_ok(db.get(),
        "UPDATE share_links SET access_count = 2 WHERE id = 's-1';"),
        "Exceeding max_access_count must be rejected by CHECK constraint");

    // E2EE direct share without DH metadata must be rejected
    const std::string tok_e2ee_bad(64, 'c');
    const std::string bad_e2ee =
        "INSERT INTO share_links(id, note_id, created_by, token_hash, share_type, require_auth, "
        "recipient_user_id, expires_at, created_at) VALUES "
        "('s-e2ee-bad', 'n-1', 'u-alice', '" + tok_e2ee_bad + "', 'e2ee_direct', 1, 'u-bob', 1700003600, 1700000020);";
    require_true(!exec_ok(db.get(), bad_e2ee.c_str()),
                 "e2ee_direct without DH wrapped key fields must be rejected");

    // Valid E2EE direct share succeeds
    const std::string tok_e2ee_ok(64, 'd');
    const std::string ok_e2ee =
        "INSERT INTO share_links(id, note_id, created_by, token_hash, share_type, require_auth, "
        "recipient_user_id, expires_at, dh_sender_ephemeral_pub_b64, dh_kdf_salt_b64, "
        "wrapped_key_ciphertext_b64, wrapped_key_iv_b64, wrapped_key_tag_b64, created_at) VALUES "
        "('s-e2ee-ok', 'n-1', 'u-alice', '" + tok_e2ee_ok + "', 'e2ee_direct', 1, 'u-bob', 1700003600, "
        "'ephPub_b64', 'kdfSalt_b64', 'wrappedDek_b64', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000020);";
    require_true(exec_ok(db.get(), ok_e2ee.c_str()), "Valid e2ee_direct insert failed");

    // Deleting the note must cascade-delete all associated share_links
    require_true(exec_ok(db.get(), "DELETE FROM notes WHERE id = 'n-1';"), "Delete note failed");
    require_true(query_int(db.get(), "SELECT COUNT(*) FROM share_links;") == 0,
                 "ON DELETE CASCADE should remove share_links when note is deleted");
}

}  // namespace

int main() {
    try {
        test_server_libraries_integration();
        test_schema_constraints_and_access_control();
        std::cout << "[PASS] db_schema_and_server_stack tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[FAIL] Unknown unhandled exception.\n";
        return 1;
    }
}
