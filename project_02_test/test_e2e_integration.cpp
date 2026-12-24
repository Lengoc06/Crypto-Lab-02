#include "client/ApiClient.hpp"
#include "client/CliApp.hpp"
#include "client/ClientConfig.hpp"
#include "crypto/CryptoCore.h"
#include "server/application.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

namespace fs = std::filesystem;
using crypto_lab02::client::ApiClient;
using crypto_lab02::client::ApiResult;
using crypto_lab02::client::CliApp;
using crypto_lab02::client::ClientConfig;
using crypto_lab02::client::ShareCreateRequest;
using crypto_lab02::crypto::AES_GCM_NONCE_SIZE;
using crypto_lab02::crypto::AES_GCM_TAG_SIZE;
using crypto_lab02::crypto::AES_KEY_SIZE;
using crypto_lab02::crypto::Bytes;
using crypto_lab02::crypto::CryptoCore;
using crypto_lab02::crypto::FileEncryptionMetadata;
using crypto_lab02::crypto::HKDF_SALT_SIZE;
using crypto_lab02::crypto::SecureBytes;
using crypto_lab02::crypto::WrappedDekPackage;
using crypto_lab02::crypto::X25519_KEY_SIZE;

void require_true(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "[FAIL] " << message << "\n";
        std::exit(1);
    }
}

Bytes read_binary_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require_true(in.is_open(), "Failed to open file for reading: " + path.string());
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_binary_file(const fs::path& path, const Bytes& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require_true(out.is_open(), "Failed to open file for writing: " + path.string());
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    require_true(out.good(), "Failed to write file: " + path.string());
}

class LiveTestServer {
public:
    LiveTestServer()
        : base_dir_(fs::temp_directory_path() /
                    ("crypto_lab02_e2e_" + CryptoCore::sha256_hex(CryptoCore::random_bytes(8)).substr(0, 16))),
          server_dir_(base_dir_ / "server_data"),
          client_dir_(base_dir_ / "client_work") {
        std::error_code ec;
        fs::create_directories(server_dir_, ec);
        require_true(!ec, "Failed to create E2E server temp directory");
        fs::create_directories(client_dir_, ec);
        require_true(!ec, "Failed to create E2E client temp directory");

        // Ephemeral runtime secrets (never hardcoded)
        std::string runtime_pepper = CryptoCore::sha256_hex(CryptoCore::random_bytes(32));
        std::string runtime_jwt_key = CryptoCore::sha256_hex(CryptoCore::random_bytes(32));

        app_ = std::make_unique<crypto_lab02::server::Application>(
            server_dir_,
            runtime_pepper,
            runtime_jwt_key,
            [this]() -> std::int64_t { return now_.load(); });

        CryptoCore::secure_zero(runtime_pepper.data(), runtime_pepper.size());
        CryptoCore::secure_zero(runtime_jwt_key.data(), runtime_jwt_key.size());

        port_ = app_->http().bind_to_any_port("127.0.0.1");
        require_true(port_ > 0, "Failed to bind live E2E server on 127.0.0.1");
        worker_ = std::thread([this] { app_->http().listen_after_bind(); });
        app_->http().wait_until_ready();
    }

    ~LiveTestServer() noexcept {
        if (app_) {
            app_->http().stop();
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        app_.reset();
        std::error_code ec;
        fs::remove_all(base_dir_, ec);
    }

    LiveTestServer(const LiveTestServer&) = delete;
    LiveTestServer& operator=(const LiveTestServer&) = delete;

    int port() const noexcept { return port_; }
    const fs::path& server_dir() const noexcept { return server_dir_; }
    const fs::path& client_dir() const noexcept { return client_dir_; }

private:
    fs::path base_dir_;
    fs::path server_dir_;
    fs::path client_dir_;
    std::atomic<std::int64_t> now_{1800000000};
    std::unique_ptr<crypto_lab02::server::Application> app_;
    int port_ = 0;
    std::thread worker_;
};

void run_live_e2e_integration() {
    LiveTestServer server;

    ClientConfig cfg;
    cfg.server_host = "127.0.0.1";
    cfg.server_port = server.port();
    cfg.mock_mode = false;
    ApiClient api(cfg);

    // =========================================================================
    // 1. User Authentication (Register, Weak/Wrong Password, Login -> JWT)
    // =========================================================================
    auto alice_kp = CryptoCore::generate_x25519_keypair();
    auto bob_kp = CryptoCore::generate_x25519_keypair();
    auto eve_kp = CryptoCore::generate_x25519_keypair();
    require_true(alice_kp.has_value() && bob_kp.has_value() && eve_kp.has_value(),
                 "X25519 keypair generation failed");

    const std::string alice_pub =
        CryptoCore::base64_encode(alice_kp->public_key.data(), alice_kp->public_key.size());
    const std::string bob_pub =
        CryptoCore::base64_encode(bob_kp->public_key.data(), bob_kp->public_key.size());
    const std::string eve_pub =
        CryptoCore::base64_encode(eve_kp->public_key.data(), eve_kp->public_key.size());

    // Weak password (< 12 chars) rejected with 400
    const ApiResult weak_reg = api.register_user("weakuser", "short123", alice_pub);
    require_true(!weak_reg.ok && weak_reg.status_code == 400,
                 "Weak password must be rejected with HTTP 400");

    require_true(api.register_user("alice", "AliceStrongPass!2026", alice_pub).status_code == 201,
                 "Register alice failed");
    require_true(api.register_user("bob", "BobStrongPass!2026", bob_pub).status_code == 201,
                 "Register bob failed");
    require_true(api.register_user("eve", "EveStrongPass!2026", eve_pub).status_code == 201,
                 "Register eve failed");

    // Wrong password rejected with 401
    const ApiResult bad_login = api.login("alice", "WrongPassphrase!2026");
    require_true(!bad_login.ok && bad_login.status_code == 401,
                 "Wrong password login must return HTTP 401");

    const ApiResult alice_login = api.login("alice", "AliceStrongPass!2026");
    const ApiResult bob_login = api.login("bob", "BobStrongPass!2026");
    const ApiResult eve_login = api.login("eve", "EveStrongPass!2026");
    require_true(alice_login.ok && bob_login.ok && eve_login.ok, "Valid logins must succeed");

    std::string alice_jwt = alice_login.data.at("access_token").get<std::string>();
    std::string bob_jwt = bob_login.data.at("access_token").get<std::string>();
    std::string eve_jwt = eve_login.data.at("access_token").get<std::string>();

    // =========================================================================
    // 2. Client-Side AES-256-GCM File Encryption & Zero-Knowledge Verification
    // =========================================================================
    const std::string marker = "SUPER_SECRET_PLAINTEXT_MARKER_LAB02";
    Bytes original_pdf;
    const std::string pdf_hdr = "%PDF-1.7\n";
    original_pdf.insert(original_pdf.end(), pdf_hdr.begin(), pdf_hdr.end());
    original_pdf.push_back(0x00U);
    original_pdf.push_back(0xFFU);
    original_pdf.push_back(0x00U);
    original_pdf.insert(original_pdf.end(), marker.begin(), marker.end());
    const Bytes binary_tail = CryptoCore::random_bytes(8192);
    original_pdf.insert(original_pdf.end(), binary_tail.begin(), binary_tail.end());

    const fs::path plain_path = server.client_dir() / "confidential.pdf";
    const fs::path local_enc_path = server.client_dir() / "confidential.pdf.enc";
    write_binary_file(plain_path, original_pdf);

    const SecureBytes dek = CryptoCore::generate_dek();
    FileEncryptionMetadata meta{};
    require_true(CryptoCore::encrypt_file(plain_path, local_enc_path, dek, {}, &meta),
                 "Client encrypt_file failed");

    const std::string enc_b64 = CryptoCore::base64_encode(read_binary_file(local_enc_path));
    const ApiResult upload_res = api.upload_note(alice_jwt,
                                                 "confidential.pdf",
                                                 enc_b64,
                                                 meta.iv_b64,
                                                 meta.auth_tag_b64,
                                                 meta.ciphertext_sha256);
    require_true(upload_res.ok && upload_res.status_code == 201 &&
                     upload_res.data.contains("note_id"),
                 "Live upload_note failed");
    const std::string note_id = upload_res.data.at("note_id").get<std::string>();

    // Zero-Knowledge check directly on Server's disk storage
    const fs::path server_enc_path = server.server_dir() / "notes" / (note_id + ".enc");
    require_true(fs::exists(server_enc_path), "Server .enc file must exist on disk");
    const auto server_sha = CryptoCore::sha256_file_hex(server_enc_path);
    require_true(server_sha.has_value() && *server_sha == meta.ciphertext_sha256,
                 "Server stored .enc SHA-256 must match client FileEncryptionMetadata");
    const Bytes stored_bytes = read_binary_file(server_enc_path);
    const Bytes marker_bytes(marker.begin(), marker.end());
    require_true(std::search(stored_bytes.begin(),
                             stored_bytes.end(),
                             marker_bytes.begin(),
                             marker_bytes.end()) == stored_bytes.end(),
                 "Zero-Knowledge violation: plaintext marker found on server disk");

    // Verify GET /api/v1/notes returns Unix integer created_at for Alice and empty for Bob
    const ApiResult alice_list = api.list_notes(alice_jwt);
    require_true(alice_list.ok && alice_list.data.is_array() && alice_list.data.size() == 1 &&
                     alice_list.data[0].contains("created_at") &&
                     alice_list.data[0]["created_at"].is_number_integer(),
                 "Alice list_notes must contain 1 note with integer created_at");
    const ApiResult bob_list = api.list_notes(bob_jwt);
    require_true(bob_list.ok && bob_list.data.is_array() && bob_list.data.empty(),
                 "Bob list_notes must not leak Alice's notes");

    // =========================================================================
    // 3. Time-Sensitive Access Control (#key= fragment, max_views=1, Revoke)
    // =========================================================================
    ShareCreateRequest one_time_req;
    one_time_req.expires_in_seconds = 300;
    one_time_req.max_views = 1;
    one_time_req.require_auth = false;
    const ApiResult share1_res = api.create_share(alice_jwt, note_id, one_time_req);
    require_true(share1_res.ok && share1_res.status_code == 201, "Create one-time share failed");

    const std::string rel_url = share1_res.data.at("share_url").get<std::string>();
    const std::string dek_b64url = CryptoCore::base64url_encode(dek.data(), dek.size());
    const std::string full_share_url =
        "http://127.0.0.1:" + std::to_string(server.port()) + rel_url + "#key=" + dek_b64url;

    const auto parsed = CliApp::parse_share_url(full_share_url);
    require_true(parsed.has_value() && !parsed->token.empty() && parsed->key_b64url == dek_b64url,
                 "parse_share_url failed on live server share_url");

    // View #1 succeeds; #key= stays local and decoded directly into SecureBytes
    const ApiResult view1 = api.access_share(parsed->token);
    require_true(view1.ok && view1.status_code == 200, "First view of max_views=1 link failed");
    const auto decoded_dek = CryptoCore::base64url_decode_secure(parsed->key_b64url);
    require_true(decoded_dek.has_value() && CryptoCore::constant_time_equals(dek, *decoded_dek),
                 "base64url_decode_secure DEK mismatch");

    const auto ct1 = CryptoCore::base64_decode(view1.data.at("encrypted_payload_b64").get<std::string>());
    require_true(ct1.has_value(), "View #1 ciphertext Base64 decode failed");
    const fs::path dl1_enc = server.client_dir() / "share1.enc";
    const fs::path dl1_out = server.client_dir() / "share1_out.pdf";
    write_binary_file(dl1_enc, *ct1);
    require_true(CryptoCore::decrypt_file(dl1_enc, dl1_out, *decoded_dek),
                 "Decrypting shared note via #key= failed");
    require_true(read_binary_file(dl1_out) == original_pdf,
                 "Decrypted shared note content mismatch");

    // View #2 must return 410 Gone
    const ApiResult view2 = api.access_share(parsed->token);
    require_true(!view2.ok && view2.status_code == 410,
                 "Second view exceeding max_views=1 must return 410 Gone");

    // Revoke flow: create link #2, revoke, verify 410 Gone
    ShareCreateRequest rev_req;
    rev_req.expires_in_seconds = 300;
    rev_req.max_views = 5;
    const ApiResult share2_res = api.create_share(alice_jwt, note_id, rev_req);
    require_true(share2_res.ok && share2_res.status_code == 201, "Create revocable share failed");
    const std::string share2_token = share2_res.data.at("share_token").get<std::string>();
    require_true(api.revoke_share(alice_jwt, share2_token).status_code == 204,
                 "Owner revoke_share must return 204");
    require_true(api.access_share(share2_token).status_code == 410,
                 "Accessing revoked share must return 410 Gone");

    // =========================================================================
    // 4. E2EE Diffie-Hellman (X25519 + HKDF-SHA256) Live Client <-> Server
    // =========================================================================
    const ApiResult bob_pk_res = api.get_user_public_key("bob", alice_jwt);
    require_true(bob_pk_res.ok && bob_pk_res.status_code == 200,
                 "Fetching Bob's public key failed");
    const auto bob_pk_bytes =
        CryptoCore::base64_decode(bob_pk_res.data.at("public_key").get<std::string>());
    require_true(bob_pk_bytes.has_value() && bob_pk_bytes->size() == X25519_KEY_SIZE,
                 "Fetched Bob public key size mismatch");

    std::array<std::uint8_t, X25519_KEY_SIZE> bob_pub_arr{};
    std::memcpy(bob_pub_arr.data(), bob_pk_bytes->data(), X25519_KEY_SIZE);
    auto wrapped_pkg = CryptoCore::wrap_dek_e2ee(dek, bob_pub_arr);
    require_true(wrapped_pkg.has_value(), "wrap_dek_e2ee failed");

    ShareCreateRequest e2ee_req;
    e2ee_req.expires_in_seconds = 300;
    e2ee_req.max_views = 2;
    e2ee_req.require_auth = true;
    e2ee_req.recipient_username = "bob";
    e2ee_req.wrapped_dek_package = std::move(*wrapped_pkg);

    const ApiResult e2ee_create = api.create_share(alice_jwt, note_id, e2ee_req);
    require_true(e2ee_create.ok && e2ee_create.status_code == 201,
                 "Live E2EE create_share failed (HTTP " + std::to_string(e2ee_create.status_code) +
                     ": " + e2ee_create.error_message + ")");
    const std::string e2ee_token = e2ee_create.data.at("share_token").get<std::string>();

    // Unauthenticated -> 401; Eve (wrong recipient) -> 403
    require_true(api.access_share(e2ee_token).status_code == 401,
                 "Unauthenticated E2EE share must return 401");
    require_true(api.access_share(e2ee_token, eve_jwt).status_code == 403,
                 "Eve accessing Bob's E2EE share must return 403 Forbidden");

    // Bob accesses, unwraps DEK, and decrypts binary file
    const ApiResult bob_e2ee = api.access_share(e2ee_token, bob_jwt);
    require_true(bob_e2ee.ok && bob_e2ee.status_code == 200, "Bob E2EE access_share failed");
    require_true(bob_e2ee.data.contains("e2ee_kdf_salt_b64") &&
                     bob_e2ee.data.contains("dh_kdf_salt_b64"),
                 "Live E2EE response must expose both e2ee_kdf_salt_b64 and dh_kdf_salt_b64");

    const auto eph_pub = CryptoCore::base64_decode(
        bob_e2ee.data.at("dh_sender_ephemeral_pub_b64").get<std::string>());
    const auto salt =
        CryptoCore::base64_decode(bob_e2ee.data.at("dh_kdf_salt_b64").get<std::string>());
    const auto wct =
        CryptoCore::base64_decode(bob_e2ee.data.at("wrapped_key_ciphertext_b64").get<std::string>());
    const auto wiv =
        CryptoCore::base64_decode(bob_e2ee.data.at("wrapped_key_iv_b64").get<std::string>());
    const auto wtag =
        CryptoCore::base64_decode(bob_e2ee.data.at("wrapped_key_tag_b64").get<std::string>());
    require_true(eph_pub && eph_pub->size() == X25519_KEY_SIZE && salt &&
                     salt->size() == HKDF_SALT_SIZE && wct && wiv &&
                     wiv->size() == AES_GCM_NONCE_SIZE && wtag &&
                     wtag->size() == AES_GCM_TAG_SIZE,
                 "Live E2EE response missing valid wrapped key fields");

    WrappedDekPackage rx_pkg;
    std::memcpy(rx_pkg.sender_ephemeral_pub.data(), eph_pub->data(), X25519_KEY_SIZE);
    std::memcpy(rx_pkg.kdf_salt.data(), salt->data(), HKDF_SALT_SIZE);
    rx_pkg.wrapped_dek.ciphertext = *wct;
    std::memcpy(rx_pkg.wrapped_dek.nonce.data(), wiv->data(), AES_GCM_NONCE_SIZE);
    std::memcpy(rx_pkg.wrapped_dek.tag.data(), wtag->data(), AES_GCM_TAG_SIZE);

    const auto bob_dek = CryptoCore::unwrap_dek_e2ee(rx_pkg, bob_kp->private_key);
    require_true(bob_dek.has_value() && CryptoCore::constant_time_equals(dek, *bob_dek),
                 "Bob failed to unwrap live E2EE DEK");

    const auto ct_e2ee =
        CryptoCore::base64_decode(bob_e2ee.data.at("encrypted_payload_b64").get<std::string>());
    require_true(ct_e2ee.has_value(), "E2EE ciphertext Base64 decode failed");
    const fs::path e2ee_enc = server.client_dir() / "bob_e2ee.enc";
    const fs::path e2ee_out = server.client_dir() / "bob_e2ee_out.pdf";
    write_binary_file(e2ee_enc, *ct_e2ee);
    require_true(CryptoCore::decrypt_file(e2ee_enc, e2ee_out, *bob_dek),
                 "Bob failed decrypting E2EE file");
    require_true(read_binary_file(e2ee_out) == original_pdf,
                 "Bob E2EE decrypted content mismatch");

    // =========================================================================
    // 5. Cleanup (Delete Note -> Remove .enc + Cascade) & Session Revocation
    // =========================================================================
    require_true(api.delete_note(alice_jwt, note_id).status_code == 204,
                 "Alice delete_note must return 204");
    require_true(!fs::exists(server_enc_path),
                 "Server .enc file must be removed after note deletion");
    require_true(api.access_share(e2ee_token, bob_jwt).status_code == 404,
                 "Share links must cascade-delete when parent note is deleted");

    require_true(api.logout(alice_jwt).status_code == 204, "Alice logout must return 204");
    require_true(api.list_notes(alice_jwt).status_code == 401,
                 "Revoked JWT after logout must return 401 Unauthorized");

    CryptoCore::secure_zero(alice_jwt.data(), alice_jwt.size());
    CryptoCore::secure_zero(bob_jwt.data(), bob_jwt.size());
    CryptoCore::secure_zero(eve_jwt.data(), eve_jwt.size());
}

}  // namespace

int main() {
    try {
        run_live_e2e_integration();
        std::cout << "[PASS] e2e_integration_tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[FAIL] Unknown unhandled exception.\n";
        return 1;
    }
}
