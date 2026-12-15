#include "access/access_manager.hpp"
#include "access/access_policy.hpp"
#include "access/access_types.hpp"
#include "access/in_memory_share_store.hpp"
#include "access/share_cleanup_scheduler.hpp"
#include "access/sqlite_share_store.hpp"
#include "access/token_utils.hpp"
#include "db/schema.hpp"

#include <sqlite3.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace crypto_lab02::access;

void require_true(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "[FAIL] " << message << "\n";
        std::exit(1);
    }
}

ActorContext make_actor(const std::string& user_id, const std::string& username) {
    return ActorContext{true, user_id, username};
}

E2eeMetadata make_sample_e2ee() {
    E2eeMetadata meta;
    meta.dh_sender_ephemeral_pub_b64 = "ephemeralPubBase64SampleValue";
    meta.dh_kdf_salt_b64 = "kdfSaltBase64SampleValue";
    meta.wrapped_key_ciphertext_b64 = "wrappedDekCiphertextBase64";
    meta.wrapped_key_iv_b64 = std::string(16, 'A');
    meta.wrapped_key_tag_b64 = std::string(22, 'A') + "==";
    return meta;
}

void test_token_utilities_and_openssl_provider() {
    OpenSslTokenProvider provider;

    const auto tok1 = provider.generate_share_token();
    const auto tok2 = provider.generate_share_token();
    require_true(tok1.has_value() && tok2.has_value(), "generate_share_token must succeed");
    require_true(tok1->size() == 43, "32-byte base64url token without padding must be 43 chars");
    require_true(*tok1 != *tok2, "Consecutive generated tokens must differ");
    require_true(is_valid_token_format(*tok1), "Generated token must pass format check");

    require_true(!is_valid_token_format(""), "Empty token must be rejected");
    require_true(!is_valid_token_format("short_tok"), "Short token must be rejected");
    require_true(!is_valid_token_format("bad/token+with=chars123456"),
                 "Non-base64url characters must be rejected");
    require_true(!is_valid_token_format("token_with_space 12345678"),
                 "Spaces in token must be rejected");
    require_true(!is_valid_token_format("token_with_frag#12345678"),
                 "Fragment marker in token must be rejected");

    const auto uuid1 = provider.generate_uuid_v4();
    const auto uuid2 = provider.generate_uuid_v4();
    require_true(uuid1.has_value() && uuid2.has_value(), "generate_uuid_v4 must succeed");
    require_true(uuid1->size() == 36, "UUIDv4 must be 36 chars");
    require_true((*uuid1)[8] == '-' && (*uuid1)[13] == '-' &&
                     (*uuid1)[18] == '-' && (*uuid1)[23] == '-',
                 "UUIDv4 hyphen positions invalid");
    require_true((*uuid1)[14] == '4', "UUIDv4 version nibble must be '4'");
    const char variant = (*uuid1)[19];
    require_true(variant == '8' || variant == '9' || variant == 'a' || variant == 'b',
                 "UUIDv4 variant nibble must be RFC 4122");
    require_true(*uuid1 != *uuid2, "Generated UUIDv4 values must differ");

    const auto empty_sha = provider.sha256_hex("");
    require_true(
        empty_sha.has_value() &&
            *empty_sha == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "SHA-256 empty string vector mismatch");
    const auto abc_sha = provider.sha256_hex("abc");
    require_true(
        abc_sha.has_value() &&
            *abc_sha == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "SHA-256 'abc' vector mismatch");

    require_true(provider.constant_time_equals("abcdef", "abcdef"),
                 "constant_time_equals should match equal strings");
    require_true(!provider.constant_time_equals("abcdef", "abcdeg"),
                 "constant_time_equals should reject mismatched strings");
    require_true(!provider.constant_time_equals("abcdef", "abcde"),
                 "constant_time_equals should reject different lengths");

    std::string wipe_str = "ephemeral_buffer_content";
    secure_wipe(wipe_str);
    require_true(wipe_str.empty(), "secure_wipe(string) must clear buffer");

    std::vector<std::uint8_t> wipe_vec{1, 2, 3, 4};
    secure_wipe(wipe_vec);
    require_true(wipe_vec.empty(), "secure_wipe(vector) must clear buffer");

    require_true(build_share_url(*tok1) == "/api/v1/shares/" + *tok1,
                 "build_share_url default path mismatch");
    require_true(build_share_url(*tok1, "/api/v1/shares/") == "/api/v1/shares/" + *tok1,
                 "build_share_url should strip trailing slash");
    require_true(strip_url_fragment("/api/v1/shares/abc#key=xyz") == "/api/v1/shares/abc",
                 "strip_url_fragment should remove #key fragment");
}

void test_rbac_and_create_validation() {
    OpenSslTokenProvider provider;
    InMemoryShareStore store;
    std::int64_t now_utc = 1700000000;
    AccessManager manager(store, provider, [&]() { return now_utc; });

    const ActorContext anon{};
    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext bob = make_actor("u-bob", "bob");

    require_true(manager.authorize_note_owner(anon, "u-alice") == AccessStatus::Unauthorized,
                 "Unauthenticated note check must return 401");
    require_true(manager.authorize_note_owner(bob, "u-alice") == AccessStatus::Forbidden,
                 "Non-owner note check must return 403 (IDOR protection)");
    require_true(manager.authorize_note_owner(alice, "u-alice") == AccessStatus::Ok,
                 "Owner note check must return 200");

    // Non-owner cannot create share
    CreateShareRequest req;
    req.note_id = "note-1";
    req.note_owner_id = "u-alice";
    req.expires_in_seconds = 300;
    req.max_views = 1;
    require_true(manager.create_share(bob, req).status == AccessStatus::Forbidden,
                 "Non-owner create_share must return 403");
    require_true(manager.create_share(anon, req).status == AccessStatus::Unauthorized,
                 "Unauthenticated create_share must return 401");

    // Invalid TTL / max_views / targeted / E2EE requests
    req.expires_in_seconds = 0;
    require_true(manager.create_share(alice, req).status == AccessStatus::BadRequest,
                 "TTL=0 must return 400");
    req.expires_in_seconds = MAX_SHARE_TTL_SECONDS + 1;
    require_true(manager.create_share(alice, req).status == AccessStatus::BadRequest,
                 "TTL above max must return 400");
    req.expires_in_seconds = 300;
    req.max_views = -1;
    require_true(manager.create_share(alice, req).status == AccessStatus::BadRequest,
                 "Negative max_views must return 400");
    req.max_views = 1;

    req.recipient_username = "bob";
    req.require_auth = false;
    require_true(manager.create_share(alice, req).status == AccessStatus::BadRequest,
                 "Targeted share without require_auth=true must return 400");

    req.require_auth = true;
    req.e2ee.dh_sender_ephemeral_pub_b64 = "partial_only";
    require_true(manager.create_share(alice, req).status == AccessStatus::BadRequest,
                 "Partial E2EE metadata must return 400");

    // Valid E2EE share
    req.recipient_user_id = "u-bob";
    req.e2ee = make_sample_e2ee();
    const CreateShareResult created = manager.create_share(alice, req);
    require_true(created.status == AccessStatus::Created,
                 "Valid E2EE share creation must return 201");
    require_true(!created.share_id.empty() && !created.raw_token.empty(),
                 "Created share must return share_id and raw_token");
    require_true(created.share_url == "/api/v1/shares/" + created.raw_token,
                 "Created share_url must match token");

    // Verify raw token is NOT stored in persistence; only SHA-256 hash is stored
    const auto stored_by_id = store.find_by_id(created.share_id);
    require_true(stored_by_id.has_value(), "Share must exist in store");
    require_true(stored_by_id->token_hash != created.raw_token,
                 "Raw token must never be stored in ShareRecord");
    require_true(stored_by_id->token_hash.size() == SHA256_HEX_LENGTH,
                 "Stored token_hash must be 64 hex chars");
    require_true(stored_by_id->share_type == ShareType::E2eeDirect,
                 "ShareType must resolve to E2eeDirect");
}

void test_five_step_access_order_and_limits() {
    OpenSslTokenProvider provider;
    InMemoryShareStore store;
    std::int64_t now_utc = 1700000000;
    AccessManager manager(store, provider, [&]() { return now_utc; });

    const ActorContext anon{};
    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext bob = make_actor("u-bob", "bob");
    const ActorContext bob_upper = make_actor("u-bob", "BOB");
    const ActorContext eve = make_actor("u-eve", "eve");

    // 1. Non-existent or malformed token -> 404
    require_true(manager.access_share("nonexistent_valid_format_token_123", anon).status ==
                     AccessStatus::NotFound,
                 "Unknown token must return 404");
    require_true(manager.access_share("bad/token", anon).status == AccessStatus::NotFound,
                 "Malformed token must return 404");

    // Create auth-required share for bob with max_views=2
    CreateShareRequest auth_req;
    auth_req.note_id = "note-auth";
    auth_req.note_owner_id = "u-alice";
    auth_req.expires_in_seconds = 600;
    auth_req.max_views = 2;
    auth_req.require_auth = true;
    auth_req.recipient_user_id = "u-bob";
    auth_req.recipient_username = "bob";

    const CreateShareResult auth_share = manager.create_share(alice, auth_req);
    require_true(auth_share.status == AccessStatus::Created, "Create auth share failed");

    // Step 4 failures must NOT consume views
    require_true(manager.access_share(auth_share.raw_token, anon).status ==
                     AccessStatus::Unauthorized,
                 "Missing auth on require_auth share must return 401");
    require_true(manager.access_share(auth_share.raw_token, eve).status ==
                     AccessStatus::Forbidden,
                 "Wrong recipient must return 403");
    require_true(store.find_by_id(auth_share.share_id)->access_count == 0,
                 "Failed auth/recipient checks must not increment access_count");

    // Valid recipient access #1 & #2 (case-insensitive username match)
    const AccessShareResult ok1 = manager.access_share(auth_share.raw_token, bob);
    require_true(ok1.status == AccessStatus::Ok && ok1.share.has_value() &&
                     ok1.share->access_count == 1,
                 "First valid access must return 200 and access_count=1");
    const AccessShareResult ok2 = manager.access_share(auth_share.raw_token, bob_upper);
    require_true(ok2.status == AccessStatus::Ok && ok2.share.has_value() &&
                     ok2.share->access_count == 2,
                 "Second valid access must return 200 and access_count=2");

    // Step 5: View limit reached -> 410 Gone
    require_true(manager.access_share(auth_share.raw_token, bob).status == AccessStatus::Gone,
                 "Third access past max_views=2 must return 410");

    // Verify Step 2 (revoked) beats Step 4 (auth)
    const CreateShareResult rev_share = manager.create_share(alice, auth_req);
    require_true(rev_share.status == AccessStatus::Created, "Create revoke-order share failed");
    require_true(manager.revoke_share_by_id(alice, rev_share.share_id).status ==
                     AccessStatus::NoContent,
                 "Owner revoke must return 204");
    require_true(manager.access_share(rev_share.raw_token, anon).status == AccessStatus::Gone,
                 "Revoked share must return 410 even for unauthenticated caller");

    // Verify Step 3 (expired) beats Step 4 (auth)
    const CreateShareResult exp_share = manager.create_share(alice, auth_req);
    require_true(exp_share.status == AccessStatus::Created, "Create expiry-order share failed");
    now_utc += 600;
    require_true(manager.access_share(exp_share.raw_token, anon).status == AccessStatus::Gone,
                 "Expired share (now == expires_at) must return 410 even without auth");
    now_utc += 10;
    require_true(manager.access_share(exp_share.raw_token, bob).status == AccessStatus::Gone,
                 "Expired share (now > expires_at) must return 410");

    // Unlimited views (max_views = 0)
    CreateShareRequest unlim_req;
    unlim_req.note_id = "note-pub";
    unlim_req.note_owner_id = "u-alice";
    unlim_req.expires_in_seconds = 600;
    unlim_req.max_views = 0;
    const CreateShareResult unlim_share = manager.create_share(alice, unlim_req);
    require_true(unlim_share.status == AccessStatus::Created, "Create unlimited share failed");
    for (int i = 1; i <= 5; ++i) {
        const auto res = manager.access_share(unlim_share.raw_token, anon);
        require_true(res.status == AccessStatus::Ok && res.share->access_count == i,
                     "Unlimited share access failed");
    }
}

void test_concurrent_race_condition_protection() {
    OpenSslTokenProvider provider;
    InMemoryShareStore store;
    std::int64_t now_utc = 1700000000;
    AccessManager manager(store, provider, [&]() { return now_utc; });

    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext anon{};

    auto run_concurrent_test = [&](std::int64_t max_views, int total_threads) {
        CreateShareRequest req;
        req.note_id = "note-race-" + std::to_string(max_views);
        req.note_owner_id = "u-alice";
        req.expires_in_seconds = 600;
        req.max_views = max_views;
        const CreateShareResult created = manager.create_share(alice, req);
        require_true(created.status == AccessStatus::Created, "Create race share failed");

        std::mutex start_mtx;
        std::condition_variable start_cv;
        bool go = false;
        std::atomic<int> ready_count{0};
        std::atomic<int> ok_count{0};
        std::atomic<int> gone_count{0};
        std::atomic<int> other_count{0};

        std::vector<std::thread> threads;
        threads.reserve(static_cast<std::size_t>(total_threads));
        for (int i = 0; i < total_threads; ++i) {
            threads.emplace_back([&]() {
                ready_count.fetch_add(1);
                {
                    std::unique_lock<std::mutex> lock(start_mtx);
                    start_cv.wait(lock, [&]() { return go; });
                }
                const AccessShareResult res = manager.access_share(created.raw_token, anon);
                if (res.status == AccessStatus::Ok) {
                    ok_count.fetch_add(1);
                } else if (res.status == AccessStatus::Gone) {
                    gone_count.fetch_add(1);
                } else {
                    other_count.fetch_add(1);
                }
            });
        }

        while (ready_count.load() < total_threads) {
            std::this_thread::yield();
        }
        {
            std::lock_guard<std::mutex> lock(start_mtx);
            go = true;
        }
        start_cv.notify_all();

        for (auto& t : threads) {
            t.join();
        }

        require_true(ok_count.load() == static_cast<int>(max_views),
                     "Concurrent consume allowed wrong number of successes");
        require_true(gone_count.load() == total_threads - static_cast<int>(max_views),
                     "Concurrent consume rejected wrong number of callers");
        require_true(other_count.load() == 0, "Unexpected status in concurrent consume");
        require_true(store.find_by_id(created.share_id)->access_count == max_views,
                     "Final stored access_count mismatch after concurrent race");
    };

    run_concurrent_test(1, 16);
    run_concurrent_test(3, 16);
}

void test_revoke_list_and_cascade_delete() {
    OpenSslTokenProvider provider;
    InMemoryShareStore store;
    std::int64_t now_utc = 1700000000;
    AccessManager manager(store, provider, [&]() { return now_utc; });

    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext eve = make_actor("u-eve", "eve");
    const ActorContext anon{};

    CreateShareRequest req;
    req.note_id = "note-manage";
    req.note_owner_id = "u-alice";
    req.expires_in_seconds = 600;
    const CreateShareResult s1 = manager.create_share(alice, req);
    const CreateShareResult s2 = manager.create_share(alice, req);
    require_true(s1.status == AccessStatus::Created && s2.status == AccessStatus::Created,
                 "Failed to create shares for revoke/list test");

    // List shares permissions
    require_true(manager.list_note_shares(eve, "note-manage", "u-alice").status ==
                     AccessStatus::Forbidden,
                 "Non-owner list_note_shares must return 403");
    const ListSharesResult list_ok = manager.list_note_shares(alice, "note-manage", "u-alice");
    require_true(list_ok.status == AccessStatus::Ok && list_ok.shares.size() == 2,
                 "Owner list_note_shares must return 2 shares");

    // Non-owner revoke must fail (403) and keep share usable
    require_true(manager.revoke_share_by_id(eve, s1.share_id).status ==
                     AccessStatus::Forbidden,
                 "Non-owner revoke_share_by_id must return 403");
    require_true(manager.revoke_share_by_token(eve, s2.raw_token).status ==
                     AccessStatus::Forbidden,
                 "Non-owner revoke_share_by_token must return 403");
    require_true(manager.access_share(s1.raw_token, anon).status == AccessStatus::Ok,
                 "Share must remain usable after unauthorized revoke attempt");

    // Owner revoke by token
    require_true(manager.revoke_share_by_token(alice, s2.raw_token).status ==
                     AccessStatus::NoContent,
                 "Owner revoke_share_by_token must return 204");
    require_true(manager.access_share(s2.raw_token, anon).status == AccessStatus::Gone,
                 "Revoked share by token must return 410");

    // Cascade delete when note is deleted
    require_true(store.delete_by_note_id("note-manage") == 2,
                 "delete_by_note_id must remove all associated shares");
    require_true(manager.access_share(s1.raw_token, anon).status == AccessStatus::NotFound,
                 "Share for deleted note must return 404");
}

void test_background_cleanup_scheduler() {
    OpenSslTokenProvider provider;
    InMemoryShareStore store;
    std::atomic<std::int64_t> now_utc{1700000000};
    AccessManager manager(store, provider, [&]() { return now_utc.load(); });

    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext anon{};

    CreateShareRequest short_req;
    short_req.note_id = "note-auto-delete";
    short_req.note_owner_id = "u-alice";
    short_req.expires_in_seconds = 10;
    short_req.auto_delete_note_on_expire = true;
    const CreateShareResult short_share = manager.create_share(alice, short_req);
    require_true(short_share.status == AccessStatus::Created, "Create short share failed");

    CreateShareRequest long_req;
    long_req.note_id = "note-keep";
    long_req.note_owner_id = "u-alice";
    long_req.expires_in_seconds = 3600;
    const CreateShareResult long_share = manager.create_share(alice, long_req);
    require_true(long_share.status == AccessStatus::Created, "Create long share failed");

    std::mutex cb_mtx;
    std::condition_variable cb_cv;
    bool note_deleted_observed = false;

    ShareCleanupScheduler scheduler(
        manager,
        std::chrono::milliseconds(15),
        [&](const CleanupStats& stats) {
            std::lock_guard<std::mutex> lock(cb_mtx);
            if (stats.removed_shares >= 1) {
                for (const auto& nid : stats.note_ids_to_delete) {
                    if (nid == "note-auto-delete") {
                        note_deleted_observed = true;
                    }
                }
                cb_cv.notify_all();
            }
        });

    scheduler.start();
    require_true(scheduler.is_running(), "Scheduler must report running after start()");

    // Advance clock past short_share expiry
    now_utc.store(1700000020);

    {
        std::unique_lock<std::mutex> lock(cb_mtx);
        const bool ok = cb_cv.wait_for(
            lock, std::chrono::seconds(2), [&]() { return note_deleted_observed; });
        require_true(ok, "Cleanup scheduler did not clean expired share within timeout");
    }

    scheduler.stop();
    require_true(!scheduler.is_running(), "Scheduler must report stopped after stop()");
    require_true(scheduler.run_count() >= 1, "Scheduler run_count must be >= 1");

    require_true(!store.find_by_id(short_share.share_id).has_value(),
                 "Expired share must be deleted from store");
    require_true(manager.access_share(long_share.raw_token, anon).status == AccessStatus::Ok,
                 "Active share must remain accessible after cleanup");
}

struct SqliteDbDeleter {
    void operator()(sqlite3* db) const noexcept {
        if (db != nullptr) {
            (void)sqlite3_close(db);
        }
    }
};

using UniqueSqliteDb = std::unique_ptr<sqlite3, SqliteDbDeleter>;

UniqueSqliteDb open_and_seed_sqlite_db() {
    sqlite3* raw_db = nullptr;
    const int rc = sqlite3_open(":memory:", &raw_db);
    UniqueSqliteDb db(raw_db);
    require_true(rc == SQLITE_OK && db != nullptr, "Failed to open in-memory SQLite DB");

    std::string err;
    require_true(crypto_lab02::db::init_database(db.get(), &err),
                 "SQLite schema initialization failed: " + err);

    const char* seed_users_sql =
        "INSERT INTO users(id, username, password_hash, password_salt, dh_public_key_b64, created_at, updated_at) VALUES "
        "('u-alice', 'alice', '$scrypt$ln=15,r=8,p=1$hashA', 'c2FsdF9hbGljZV8xMjM0NTY=', 'pubA_b64', 1700000000, 1700000000), "
        "('u-bob', 'bob', '$scrypt$ln=15,r=8,p=1$hashB', 'c2FsdF9ib2JfMTIzNDU2Nzg=', 'pubB_b64', 1700000000, 1700000000), "
        "('u-eve', 'eve', '$scrypt$ln=15,r=8,p=1$hashE', 'c2FsdF9ldmVfMTIzNDU2Nzg=', 'pubE_b64', 1700000000, 1700000000);";
    require_true(crypto_lab02::db::exec_sql(db.get(), seed_users_sql, &err),
                 "Seed users failed: " + err);

    const std::string sha(64, 'a');
    const std::string seed_notes_sql =
        "INSERT INTO notes(id, owner_id, original_filename, mime_type, file_size_bytes, storage_path, "
        "ciphertext_sha256, cipher_algorithm, iv_b64, auth_tag_b64, created_at, updated_at) VALUES "
        "('note-sql-1', 'u-alice', 'doc1.pdf', 'application/pdf', 1024, 'note-sql-1.enc', '" + sha +
        "', 'AES-256-GCM', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000000, 1700000000), "
        "('note-sql-race', 'u-alice', 'race.txt', 'text/plain', 256, 'note-sql-race.enc', '" + sha +
        "', 'AES-256-GCM', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000000, 1700000000), "
        "('note-sql-exp', 'u-alice', 'exp.txt', 'text/plain', 128, 'note-sql-exp.enc', '" + sha +
        "', 'AES-256-GCM', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000000, 1700000000), "
        "('note-sql-keep', 'u-alice', 'keep.txt', 'text/plain', 128, 'note-sql-keep.enc', '" + sha +
        "', 'AES-256-GCM', 'MTIzNDU2Nzg5MDEy', 'dGFnMTIzNDU2Nzg5MDEyMzQ1Ng==', 1700000000, 1700000000);";
    require_true(crypto_lab02::db::exec_sql(db.get(), seed_notes_sql.c_str(), &err),
                 "Seed notes failed: " + err);

    return db;
}

void test_sqlite_share_store_full_lifecycle() {
    UniqueSqliteDb db = open_and_seed_sqlite_db();
    OpenSslTokenProvider provider;
    SqliteShareStore store(db.get());
    std::int64_t now_utc = 1700000100;
    AccessManager manager(store, provider, [&]() { return now_utc; });

    const ActorContext anon{};
    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext bob = make_actor("u-bob", "bob");
    const ActorContext bob_upper = make_actor("u-bob", "BOB");
    const ActorContext eve = make_actor("u-eve", "eve");

    // 1. Public share
    CreateShareRequest pub_req;
    pub_req.note_id = "note-sql-1";
    pub_req.note_owner_id = "u-alice";
    pub_req.expires_in_seconds = 300;
    pub_req.max_views = 2;
    const CreateShareResult pub_created = manager.create_share(alice, pub_req);
    require_true(pub_created.status == AccessStatus::Created,
                 "SQLite public share creation failed");

    const auto stored_pub = store.find_by_id(pub_created.share_id);
    require_true(stored_pub.has_value() && stored_pub->token_hash != pub_created.raw_token,
                 "SQLite store must persist token_hash, not raw token");

    // 2. Auth share resolved by recipient_username only -> resolves u-bob & joins username
    CreateShareRequest auth_req;
    auth_req.note_id = "note-sql-1";
    auth_req.note_owner_id = "u-alice";
    auth_req.expires_in_seconds = 300;
    auth_req.max_views = 2;
    auth_req.require_auth = true;
    auth_req.recipient_username = "bob";
    const CreateShareResult auth_created = manager.create_share(alice, auth_req);
    require_true(auth_created.status == AccessStatus::Created,
                 "SQLite auth share creation by username failed");

    const auto stored_auth = store.find_by_id(auth_created.share_id);
    require_true(stored_auth.has_value() &&
                     stored_auth->recipient_user_id == std::optional<std::string>("u-bob") &&
                     stored_auth->recipient_username == std::optional<std::string>("bob"),
                 "SQLite share must resolve recipient_user_id and hydrate username");

    // Non-existent recipient username must fail safely
    CreateShareRequest ghost_req = auth_req;
    ghost_req.recipient_username = "ghost_user";
    require_true(manager.create_share(alice, ghost_req).status == AccessStatus::InternalError,
                 "Unknown recipient username must fail DB insert");

    // 3. E2EE direct share
    CreateShareRequest e2ee_req;
    e2ee_req.note_id = "note-sql-1";
    e2ee_req.note_owner_id = "u-alice";
    e2ee_req.expires_in_seconds = 600;
    e2ee_req.max_views = 1;
    e2ee_req.require_auth = true;
    e2ee_req.recipient_user_id = "u-bob";
    e2ee_req.e2ee = make_sample_e2ee();
    const CreateShareResult e2ee_created = manager.create_share(alice, e2ee_req);
    require_true(e2ee_created.status == AccessStatus::Created,
                 "SQLite E2EE direct share creation failed");

    // 4. Verify 5-step access order & view counting in SQLite
    require_true(manager.access_share(auth_created.raw_token, anon).status ==
                     AccessStatus::Unauthorized,
                 "SQLite auth share must reject unauthenticated caller with 401");
    require_true(manager.access_share(auth_created.raw_token, eve).status ==
                     AccessStatus::Forbidden,
                 "SQLite auth share must reject wrong recipient with 403");
    require_true(store.find_by_id(auth_created.share_id)->access_count == 0,
                 "SQLite failed auth checks must not increment access_count");

    const auto ok1 = manager.access_share(auth_created.raw_token, bob);
    require_true(ok1.status == AccessStatus::Ok && ok1.share.has_value() &&
                     ok1.share->access_count == 1,
                 "SQLite first valid access must succeed with access_count=1");
    const auto ok2 = manager.access_share(auth_created.raw_token, bob_upper);
    require_true(ok2.status == AccessStatus::Ok && ok2.share.has_value() &&
                     ok2.share->access_count == 2,
                 "SQLite second valid access must succeed with access_count=2");
    require_true(manager.access_share(auth_created.raw_token, bob).status == AccessStatus::Gone,
                 "SQLite access past max_views must return 410");

    // E2EE metadata roundtrip
    const auto e2ee_access = manager.access_share(e2ee_created.raw_token, bob);
    require_true(e2ee_access.status == AccessStatus::Ok && e2ee_access.share.has_value() &&
                     e2ee_access.share->share_type == ShareType::E2eeDirect &&
                     e2ee_access.share->e2ee.is_complete(),
                 "SQLite E2EE metadata roundtrip failed");

    // 5. Revoke by ID (with idempotency) & list shares
    require_true(manager.revoke_share_by_id(eve, pub_created.share_id).status ==
                     AccessStatus::Forbidden,
                 "SQLite non-owner revoke must return 403");
    require_true(manager.revoke_share_by_id(alice, pub_created.share_id).status ==
                     AccessStatus::NoContent,
                 "SQLite owner revoke must return 204");
    require_true(manager.revoke_share_by_id(alice, pub_created.share_id).status ==
                     AccessStatus::NoContent,
                 "SQLite repeated owner revoke must remain idempotent (204)");
    require_true(manager.access_share(pub_created.raw_token, anon).status == AccessStatus::Gone,
                 "SQLite revoked share must return 410");

    const auto listed = manager.list_note_shares(alice, "note-sql-1", "u-alice");
    require_true(listed.status == AccessStatus::Ok && listed.shares.size() == 3,
                 "SQLite list_note_shares must return 3 shares");

    // 6. SQL injection payloads via Prepared Statements must not leak or corrupt DB
    require_true(manager.access_share("' OR '1'='1' -- ", anon).status == AccessStatus::NotFound,
                 "SQLi token probe must return 404");
    require_true(manager.revoke_share_by_id(alice, "'; DROP TABLE share_links; --").status ==
                     AccessStatus::NotFound,
                 "SQLi share_id revoke probe must return 404");
    require_true(manager.list_note_shares(alice, "' OR '1'='1", "u-alice").shares.empty(),
                 "SQLi note_id list probe must return empty");
    require_true(store.find_by_id(e2ee_created.share_id).has_value(),
                 "SQLite share_links table must remain intact after SQLi probes");

    // 7. Expiry check (now == expires_at)
    CreateShareRequest exp_req;
    exp_req.note_id = "note-sql-1";
    exp_req.note_owner_id = "u-alice";
    exp_req.expires_in_seconds = 50;
    const CreateShareResult exp_created = manager.create_share(alice, exp_req);
    require_true(exp_created.status == AccessStatus::Created, "Create SQLite expiry share failed");
    now_utc += 50;
    require_true(manager.access_share(exp_created.raw_token, anon).status == AccessStatus::Gone,
                 "SQLite share at expires_at must return 410");

    // 8. ON DELETE CASCADE on notes table removes all shares for note-sql-1
    require_true(crypto_lab02::db::exec_sql(db.get(), "DELETE FROM notes WHERE id = 'note-sql-1';"),
                 "Deleting note-sql-1 failed");
    require_true(manager.list_note_shares(alice, "note-sql-1", "u-alice").shares.empty(),
                 "ON DELETE CASCADE must remove all shares for deleted note");
    require_true(manager.access_share(auth_created.raw_token, bob).status == AccessStatus::NotFound,
                 "Access to cascaded-deleted share must return 404");
}

void test_sqlite_concurrent_race_and_scheduler() {
    UniqueSqliteDb db = open_and_seed_sqlite_db();
    OpenSslTokenProvider provider;
    SqliteShareStore store(db.get());
    std::atomic<std::int64_t> now_utc{1700000100};
    AccessManager manager(store, provider, [&]() { return now_utc.load(); });

    const ActorContext alice = make_actor("u-alice", "alice");
    const ActorContext anon{};

    auto run_sqlite_race = [&](std::int64_t max_views, int total_threads) {
        CreateShareRequest req;
        req.note_id = "note-sql-race";
        req.note_owner_id = "u-alice";
        req.expires_in_seconds = 600;
        req.max_views = max_views;
        const CreateShareResult created = manager.create_share(alice, req);
        require_true(created.status == AccessStatus::Created, "Create SQLite race share failed");

        std::mutex start_mtx;
        std::condition_variable start_cv;
        bool go = false;
        std::atomic<int> ready_count{0};
        std::atomic<int> ok_count{0};
        std::atomic<int> gone_count{0};
        std::atomic<int> other_count{0};

        std::vector<std::thread> threads;
        threads.reserve(static_cast<std::size_t>(total_threads));
        for (int i = 0; i < total_threads; ++i) {
            threads.emplace_back([&]() {
                ready_count.fetch_add(1);
                {
                    std::unique_lock<std::mutex> lock(start_mtx);
                    start_cv.wait(lock, [&]() { return go; });
                }
                const AccessShareResult res = manager.access_share(created.raw_token, anon);
                if (res.status == AccessStatus::Ok) {
                    ok_count.fetch_add(1);
                } else if (res.status == AccessStatus::Gone) {
                    gone_count.fetch_add(1);
                } else {
                    other_count.fetch_add(1);
                }
            });
        }

        while (ready_count.load() < total_threads) {
            std::this_thread::yield();
        }
        {
            std::lock_guard<std::mutex> lock(start_mtx);
            go = true;
        }
        start_cv.notify_all();

        for (auto& t : threads) {
            t.join();
        }

        require_true(ok_count.load() == static_cast<int>(max_views),
                     "SQLite concurrent consume allowed wrong number of successes");
        require_true(gone_count.load() == total_threads - static_cast<int>(max_views),
                     "SQLite concurrent consume rejected wrong number of callers");
        require_true(other_count.load() == 0, "Unexpected status in SQLite concurrent consume");
        require_true(store.find_by_id(created.share_id)->access_count == max_views,
                     "SQLite final access_count mismatch after concurrent race");
    };

    run_sqlite_race(1, 16);
    run_sqlite_race(3, 16);

    // Background scheduler cleanup on SQLite
    CreateShareRequest exp_req;
    exp_req.note_id = "note-sql-exp";
    exp_req.note_owner_id = "u-alice";
    exp_req.expires_in_seconds = 10;
    exp_req.auto_delete_note_on_expire = true;
    const CreateShareResult exp_share = manager.create_share(alice, exp_req);
    require_true(exp_share.status == AccessStatus::Created, "Create SQLite exp share failed");

    CreateShareRequest keep_req;
    keep_req.note_id = "note-sql-keep";
    keep_req.note_owner_id = "u-alice";
    keep_req.expires_in_seconds = 3600;
    const CreateShareResult keep_share = manager.create_share(alice, keep_req);
    require_true(keep_share.status == AccessStatus::Created, "Create SQLite keep share failed");

    std::mutex cb_mtx;
    std::condition_variable cb_cv;
    bool exp_cleaned = false;

    ShareCleanupScheduler scheduler(
        manager,
        std::chrono::milliseconds(15),
        [&](const CleanupStats& stats) {
            std::lock_guard<std::mutex> lock(cb_mtx);
            for (const auto& nid : stats.note_ids_to_delete) {
                if (nid == "note-sql-exp") {
                    exp_cleaned = true;
                }
            }
            if (exp_cleaned) {
                cb_cv.notify_all();
            }
        });

    scheduler.start();
    now_utc.store(1700000120);

    {
        std::unique_lock<std::mutex> lock(cb_mtx);
        const bool ok = cb_cv.wait_for(
            lock, std::chrono::seconds(2), [&]() { return exp_cleaned; });
        require_true(ok, "SQLite cleanup scheduler timeout");
    }

    scheduler.stop();
    require_true(!store.find_by_id(exp_share.share_id).has_value(),
                 "Expired share must be deleted from SQLite");
    require_true(manager.access_share(keep_share.raw_token, anon).status == AccessStatus::Ok,
                 "Active SQLite share must remain accessible after cleanup");
}

}  // namespace

int main() {
    try {
        test_token_utilities_and_openssl_provider();
        test_rbac_and_create_validation();
        test_five_step_access_order_and_limits();
        test_concurrent_race_condition_protection();
        test_revoke_list_and_cascade_delete();
        test_background_cleanup_scheduler();
        test_sqlite_share_store_full_lifecycle();
        test_sqlite_concurrent_race_and_scheduler();
        std::cout << "[PASS] access_control_and_sharing tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[FAIL] Unknown unhandled exception.\n";
        return 1;
    }
}
