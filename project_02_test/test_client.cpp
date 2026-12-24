#include "client/ApiClient.hpp"
#include "client/CliApp.hpp"
#include "client/ClientConfig.hpp"
#include "client/SessionManager.hpp"
#include "crypto/CryptoCore.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

using crypto_lab02::client::ApiClient;
using crypto_lab02::client::ApiResult;
using crypto_lab02::client::CliApp;
using crypto_lab02::client::ClientConfig;
using crypto_lab02::client::SessionManager;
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

Bytes read_binary_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    require_true(in.is_open(), "Failed to open file for reading: " + path.string());
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_binary_file(const std::filesystem::path& path, const Bytes& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require_true(out.is_open(), "Failed to open file for writing: " + path.string());
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    require_true(out.good(), "Failed to write file: " + path.string());
}

class TempDirGuard {
public:
    TempDirGuard() {
        const Bytes rand_id = CryptoCore::random_bytes(8);
        const std::string tag = CryptoCore::sha256_hex(rand_id).substr(0, 16);
        dir_ = std::filesystem::temp_directory_path() / ("crypto_lab02_client_test_" + tag);
        std::error_code ec;
        std::filesystem::create_directories(dir_, ec);
        require_true(!ec, "Failed to create temporary test directory");
    }

    ~TempDirGuard() noexcept {
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);
    }

    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;

    const std::filesystem::path& path() const noexcept { return dir_; }

private:
    std::filesystem::path dir_;
};

void test_session_manager() {
    SessionManager session;
    require_true(!session.is_authenticated(), "Fresh SessionManager must not be authenticated");
    require_true(session.jwt_token().empty(), "Fresh jwt_token must be empty");
    require_true(session.username().empty(), "Fresh username must be empty");
    require_true(session.private_key().empty(), "Fresh private_key must be empty");

    auto kp = CryptoCore::generate_x25519_keypair();
    require_true(kp.has_value(), "Failed to generate X25519 keypair");
    const std::string pub_b64 =
        CryptoCore::base64_encode(kp->public_key.data(), kp->public_key.size());

    session.set_session("alice", "mock.jwt.session_test_token", pub_b64,
                        std::move(kp->private_key));

    require_true(session.is_authenticated(), "SessionManager must be authenticated after set");
    require_true(session.username() == "alice", "SessionManager username mismatch");
    require_true(session.jwt_token() == "mock.jwt.session_test_token",
                 "SessionManager jwt_token mismatch");
    require_true(session.public_key_b64() == pub_b64, "SessionManager public_key_b64 mismatch");
    require_true(session.private_key().size() == X25519_KEY_SIZE,
                 "SessionManager private_key size mismatch");

    SecureBytes dek = CryptoCore::generate_dek();
    session.store_note_dek("note_01", std::move(dek));
    require_true(session.has_note_dek("note_01"), "SessionManager must store note DEK");
    const SecureBytes* found_dek = session.find_note_dek("note_01");
    require_true(found_dek != nullptr && found_dek->size() == AES_KEY_SIZE,
                 "Stored note DEK must be 32 bytes");

    session.clear();
    require_true(!session.is_authenticated(), "SessionManager must not be authenticated after clear");
    require_true(session.jwt_token().empty(), "jwt_token must be empty after clear");
    require_true(session.username().empty(), "username must be empty after clear");
    require_true(session.public_key_b64().empty(), "public_key_b64 must be empty after clear");
    require_true(session.private_key().empty() && session.private_key().size() == 0,
                 "private_key must be cleared after clear");
    require_true(!session.has_note_dek("note_01") && session.find_note_dek("note_01") == nullptr,
                 "note DEKs must be wiped after clear");
}

void test_parse_share_url() {
    const SecureBytes dek = CryptoCore::generate_dek();
    const std::string dek_b64url = CryptoCore::base64url_encode(dek.data(), dek.size());

    // 1. Standard share URL with #key=
    const std::string valid_url = "http://127.0.0.1:8080/share/tok_ABC-123#key=" + dek_b64url;
    const auto parsed = CliApp::parse_share_url(valid_url);
    require_true(parsed.has_value(), "Valid share URL must parse");
    require_true(parsed->token == "tok_ABC-123", "Parsed share token mismatch");
    require_true(parsed->key_b64url == dek_b64url, "Parsed #key= fragment mismatch");

    const auto decoded_dek = CryptoCore::base64url_decode_secure(parsed->key_b64url);
    require_true(decoded_dek.has_value() && CryptoCore::constant_time_equals(dek, *decoded_dek),
                 "Decoded DEK from #key= must match original DEK");

    // 2. URL with /api/v1/shares/<token> path (server-and-db-spec.md) and multiple fragment params
    const std::string api_share_url =
        "http://127.0.0.1:8080/api/v1/shares/tok_API_456#key=" + dek_b64url;
    const auto parsed_api_url = CliApp::parse_share_url(api_share_url);
    require_true(parsed_api_url.has_value() && parsed_api_url->token == "tok_API_456" &&
                     parsed_api_url->key_b64url == dek_b64url,
                 "/api/v1/shares/<token>#key= format must parse");

    const std::string complex_url =
        "https://notes.local/share/tok_XYZ?dl=1#foo=bar&key=" + dek_b64url + "&baz=9";
    const auto parsed_complex = CliApp::parse_share_url(complex_url);
    require_true(parsed_complex.has_value(), "Complex share URL must parse");
    require_true(parsed_complex->token == "tok_XYZ", "Complex URL token mismatch");
    require_true(parsed_complex->key_b64url == dek_b64url, "Complex URL key mismatch");

    // 3. Malformed URLs must be rejected
    require_true(!CliApp::parse_share_url("").has_value(), "Empty URL must be rejected");
    require_true(!CliApp::parse_share_url("   \t\n ").has_value(),
                 "Whitespace-only URL must be rejected");
    require_true(!CliApp::parse_share_url("http://127.0.0.1:8080/share/#key=" + dek_b64url)
                      .has_value(),
                 "URL with empty token must be rejected");
    require_true(!CliApp::parse_share_url("bad token with spaces#key=" + dek_b64url).has_value(),
                 "Token containing whitespace must be rejected");

    // 4. URLs missing #key= produce empty key_b64url
    const auto no_key = CliApp::parse_share_url("http://127.0.0.1:8080/share/tok_no_key");
    require_true(no_key.has_value() && no_key->token == "tok_no_key" &&
                     no_key->key_b64url.empty(),
                 "URL without #key= must have empty key_b64url");

    const auto empty_key = CliApp::parse_share_url("http://127.0.0.1:8080/share/tok_empty#key=");
    require_true(empty_key.has_value() && empty_key->key_b64url.empty(),
                 "URL with empty #key= must have empty key_b64url");
}

void test_api_client_mock_auth_and_note_roundtrip() {
    TempDirGuard temp_dir;
    ClientConfig cfg;
    cfg.mock_mode = true;
    ApiClient api(cfg);

    // 1. Register & duplicate user check
    auto alice_kp = CryptoCore::generate_x25519_keypair();
    auto bob_kp = CryptoCore::generate_x25519_keypair();
    require_true(alice_kp.has_value() && bob_kp.has_value(), "Keypair generation failed");

    const std::string alice_pub =
        CryptoCore::base64_encode(alice_kp->public_key.data(), alice_kp->public_key.size());
    const std::string bob_pub =
        CryptoCore::base64_encode(bob_kp->public_key.data(), bob_kp->public_key.size());

    const ApiResult short_user = api.register_user("ab", "Pass1234", alice_pub);
    require_true(!short_user.ok && short_user.status_code == 400,
                 "Username shorter than 3 chars must return 400");

    const ApiResult reg_alice = api.register_user("alice", "AlicePass!123", alice_pub);
    require_true(reg_alice.ok && reg_alice.status_code == 201, "Alice registration must return 201");

    const ApiResult reg_dup = api.register_user("alice", "OtherPass", alice_pub);
    require_true(!reg_dup.ok && reg_dup.status_code == 409,
                 "Duplicate registration must return 409");

    const ApiResult reg_bob = api.register_user("bob", "BobPass!456", bob_pub);
    require_true(reg_bob.ok && reg_bob.status_code == 201, "Bob registration must return 201");

    // 2. Login negative & positive cases
    const ApiResult bad_pw = api.login("alice", "WrongPassword");
    require_true(!bad_pw.ok && bad_pw.status_code == 401, "Wrong password must return 401");

    const ApiResult unknown_user = api.login("ghost", "AnyPass");
    require_true(!unknown_user.ok && unknown_user.status_code == 401,
                 "Unknown user must return 401");

    const ApiResult login_alice = api.login("alice", "AlicePass!123");
    require_true(login_alice.ok && login_alice.status_code == 200 &&
                     login_alice.data.contains("access_token"),
                 "Alice login must succeed with access_token");
    const std::string alice_jwt = login_alice.data["access_token"].get<std::string>();

    const ApiResult login_bob = api.login("bob", "BobPass!456");
    require_true(login_bob.ok && login_bob.status_code == 200, "Bob login must succeed");
    const std::string bob_jwt = login_bob.data["access_token"].get<std::string>();

    // Auth header helper check
    const auto auth_headers = ApiClient::make_auth_headers(alice_jwt);
    require_true(auth_headers.count("Authorization") == 1 &&
                     auth_headers.find("Authorization")->second == ("Bearer " + alice_jwt),
                 "make_auth_headers must format Bearer token");
    require_true(ApiClient::make_auth_headers("").empty(),
                 "make_auth_headers('') must return empty headers");

    // 3. Encrypt binary file (.pdf) with AES-256-GCM, upload, list, download, decrypt
    Bytes original_binary;
    const std::string header = "%PDF-1.7\n";
    original_binary.insert(original_binary.end(), header.begin(), header.end());
    for (int i = 0; i < 256; ++i) {
        original_binary.push_back(static_cast<std::uint8_t>(i));
    }
    const Bytes random_tail = CryptoCore::random_bytes(2048);
    original_binary.insert(original_binary.end(), random_tail.begin(), random_tail.end());

    const std::filesystem::path src_path = temp_dir.path() / "secret.pdf";
    const std::filesystem::path enc_path = temp_dir.path() / "secret.pdf.enc";
    const std::filesystem::path dl_enc_path = temp_dir.path() / "downloaded.enc";
    const std::filesystem::path dec_path = temp_dir.path() / "decrypted.pdf";
    write_binary_file(src_path, original_binary);

    const SecureBytes dek = CryptoCore::generate_dek();
    FileEncryptionMetadata meta{};
    require_true(CryptoCore::encrypt_file(src_path, enc_path, dek, {}, &meta),
                 "encrypt_file failed");

    const Bytes enc_bytes = read_binary_file(enc_path);
    const std::string enc_b64 = CryptoCore::base64_encode(enc_bytes);

    const ApiResult up_res = api.upload_note(alice_jwt, "secret.pdf", enc_b64, meta.iv_b64,
                                             meta.auth_tag_b64, meta.ciphertext_sha256);
    require_true(up_res.ok && up_res.status_code == 201 && up_res.data.contains("note_id"),
                 "upload_note must return 201 with note_id");
    const std::string note_id = up_res.data["note_id"].get<std::string>();

    const ApiResult list_res = api.list_notes(alice_jwt);
    require_true(list_res.ok && list_res.status_code == 200 && list_res.data.is_array() &&
                     list_res.data.size() == 1,
                 "list_notes must return 1 note for Alice");

    // IDOR check: Bob cannot download or delete Alice's note
    const ApiResult bob_dl = api.download_note(bob_jwt, note_id);
    require_true(!bob_dl.ok && bob_dl.status_code == 403,
                 "Bob downloading Alice's note must return 403");
    const ApiResult bob_del = api.delete_note(bob_jwt, note_id);
    require_true(!bob_del.ok && bob_del.status_code == 403,
                 "Bob deleting Alice's note must return 403");

    // Alice downloads and decrypts
    const ApiResult dl_res = api.download_note(alice_jwt, note_id);
    require_true(dl_res.ok && dl_res.status_code == 200 &&
                     dl_res.data.contains("encrypted_payload_b64"),
                 "download_note must return 200 with encrypted_payload_b64");

    const auto dl_bytes =
        CryptoCore::base64_decode(dl_res.data["encrypted_payload_b64"].get<std::string>());
    require_true(dl_bytes.has_value(), "Downloaded ciphertext Base64 decode failed");
    write_binary_file(dl_enc_path, *dl_bytes);

    require_true(CryptoCore::decrypt_file(dl_enc_path, dec_path, dek, {}),
                 "decrypt_file failed on valid downloaded ciphertext");
    const Bytes decrypted_binary = read_binary_file(dec_path);
    require_true(decrypted_binary == original_binary,
                 "Decrypted binary file must match original byte-for-byte");

    // Tampered ciphertext must fail authentication and not leave corrupted file
    Bytes tampered = *dl_bytes;
    tampered[tampered.size() / 2] ^= 0x01U;
    const std::filesystem::path tampered_enc = temp_dir.path() / "tampered.enc";
    const std::filesystem::path tampered_out = temp_dir.path() / "tampered_out.pdf";
    write_binary_file(tampered_enc, tampered);
    require_true(!CryptoCore::decrypt_file(tampered_enc, tampered_out, dek, {}),
                 "Tampered ciphertext must fail decryption");
    require_true(!std::filesystem::exists(tampered_out),
                 "Failed decryption must not create output file");

    // Delete note
    const ApiResult del_res = api.delete_note(alice_jwt, note_id);
    require_true(del_res.ok && del_res.status_code == 204, "delete_note must return 204");
    const ApiResult dl_after_del = api.download_note(alice_jwt, note_id);
    require_true(!dl_after_del.ok && dl_after_del.status_code == 404,
                 "Downloading deleted note must return 404");

    // Logout revokes JWT session (server-and-db-spec.md POST /api/v1/auth/logout)
    const ApiResult logout_res = api.logout(alice_jwt);
    require_true(logout_res.ok && logout_res.status_code == 204, "logout must return 204");
    const ApiResult list_after_logout = api.list_notes(alice_jwt);
    require_true(!list_after_logout.ok && list_after_logout.status_code == 401,
                 "Revoked JWT after logout must return 401");
}

void test_api_client_mock_sharing_e2ee_and_errors() {
    TempDirGuard temp_dir;
    ClientConfig cfg;
    cfg.mock_mode = true;
    ApiClient api(cfg);

    auto alice_kp = CryptoCore::generate_x25519_keypair();
    auto bob_kp = CryptoCore::generate_x25519_keypair();
    require_true(alice_kp.has_value() && bob_kp.has_value(), "Keypair generation failed");

    const std::string alice_pub =
        CryptoCore::base64_encode(alice_kp->public_key.data(), alice_kp->public_key.size());
    const std::string bob_pub =
        CryptoCore::base64_encode(bob_kp->public_key.data(), bob_kp->public_key.size());

    require_true(api.register_user("alice", "passA", alice_pub).ok, "Register alice failed");
    require_true(api.register_user("bob", "passB", bob_pub).ok, "Register bob failed");

    const std::string alice_jwt =
        api.login("alice", "passA").data["access_token"].get<std::string>();
    const std::string bob_jwt = api.login("bob", "passB").data["access_token"].get<std::string>();

    // Upload a binary note
    const Bytes original = CryptoCore::random_bytes(512);
    const std::filesystem::path src_path = temp_dir.path() / "shared.bin";
    const std::filesystem::path enc_path = temp_dir.path() / "shared.bin.enc";
    write_binary_file(src_path, original);

    const SecureBytes dek = CryptoCore::generate_dek();
    FileEncryptionMetadata meta{};
    require_true(CryptoCore::encrypt_file(src_path, enc_path, dek, {}, &meta),
                 "encrypt_file failed");
    const std::string enc_b64 = CryptoCore::base64_encode(read_binary_file(enc_path));

    const ApiResult up = api.upload_note(alice_jwt, "shared.bin", enc_b64, meta.iv_b64,
                                         meta.auth_tag_b64, meta.ciphertext_sha256);
    require_true(up.ok, "Upload failed");
    const std::string note_id = up.data["note_id"].get<std::string>();

    // 1. Public Link with max_views = 1
    ShareCreateRequest pub_req;
    pub_req.expires_in_seconds = 300;
    pub_req.max_views = 1;
    pub_req.require_auth = false;
    const ApiResult pub_create = api.create_share(alice_jwt, note_id, pub_req);
    require_true(pub_create.ok && pub_create.status_code == 201, "Create public share failed");
    const std::string pub_token = pub_create.data["share_token"].get<std::string>();

    const ApiResult pub_first = api.access_share(pub_token);
    require_true(pub_first.ok && pub_first.status_code == 200, "First view must succeed");

    const ApiResult pub_second = api.access_share(pub_token);
    require_true(!pub_second.ok && pub_second.status_code == 410,
                 "Second view exceeding max_views=1 must return 410 Gone");

    // 2. Unknown token -> 404
    const ApiResult not_found = api.access_share("nonexistent_token_xyz");
    require_true(!not_found.ok && not_found.status_code == 404,
                 "Unknown share token must return 404");

    // 3. Revoke share (403 for non-owner, 204 for owner, then 410 Gone on access)
    ShareCreateRequest rev_req;
    rev_req.expires_in_seconds = 300;
    rev_req.max_views = 5;
    const ApiResult rev_create = api.create_share(alice_jwt, note_id, rev_req);
    require_true(rev_create.ok, "Create revocable share failed");
    const std::string rev_token = rev_create.data["share_token"].get<std::string>();

    const ApiResult bob_revoke = api.revoke_share(bob_jwt, rev_token);
    require_true(!bob_revoke.ok && bob_revoke.status_code == 403,
                 "Non-owner revoke must return 403 Forbidden");

    const ApiResult alice_revoke = api.revoke_share(alice_jwt, rev_token);
    require_true(alice_revoke.ok && alice_revoke.status_code == 204,
                 "Owner revoke must return 204");

    const ApiResult access_revoked = api.access_share(rev_token);
    require_true(!access_revoked.ok && access_revoked.status_code == 410,
                 "Accessing revoked share must return 410 Gone");

    // 4. Expired link (TTL = 1s) -> 410 Gone
    ShareCreateRequest exp_req;
    exp_req.expires_in_seconds = 1;
    exp_req.max_views = 5;
    const ApiResult exp_create = api.create_share(alice_jwt, note_id, exp_req);
    require_true(exp_create.ok, "Create short-TTL share failed");
    const std::string exp_token = exp_create.data["share_token"].get<std::string>();
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const ApiResult access_expired = api.access_share(exp_token);
    require_true(!access_expired.ok && access_expired.status_code == 410,
                 "Accessing expired share must return 410 Gone");

    // 5. E2EE Share for Bob (wrap_dek_e2ee / unwrap_dek_e2ee + 401/403 checks)
    const ApiResult bob_pub_res = api.get_user_public_key("bob", alice_jwt);
    require_true(bob_pub_res.ok && bob_pub_res.status_code == 200, "Fetch Bob pubkey failed");
    const auto bob_pub_bytes =
        CryptoCore::base64_decode(bob_pub_res.data["public_key"].get<std::string>());
    require_true(bob_pub_bytes.has_value() && bob_pub_bytes->size() == X25519_KEY_SIZE,
                 "Bob public key must be 32 bytes");

    std::array<std::uint8_t, X25519_KEY_SIZE> bob_pub_arr{};
    std::memcpy(bob_pub_arr.data(), bob_pub_bytes->data(), X25519_KEY_SIZE);

    auto wrapped_opt = CryptoCore::wrap_dek_e2ee(dek, bob_pub_arr);
    require_true(wrapped_opt.has_value(), "wrap_dek_e2ee failed");

    ShareCreateRequest e2ee_req;
    e2ee_req.expires_in_seconds = 300;
    e2ee_req.max_views = 3;
    e2ee_req.require_auth = true;
    e2ee_req.recipient_username = "bob";
    e2ee_req.wrapped_dek_package = std::move(*wrapped_opt);

    const ApiResult e2ee_create = api.create_share(alice_jwt, note_id, e2ee_req);
    require_true(e2ee_create.ok && e2ee_create.status_code == 201, "Create E2EE share failed");
    const std::string e2ee_token = e2ee_create.data["share_token"].get<std::string>();

    // Unauthenticated -> 401
    const ApiResult e2ee_no_auth = api.access_share(e2ee_token);
    require_true(!e2ee_no_auth.ok && e2ee_no_auth.status_code == 401,
                 "Unauthenticated E2EE share access must return 401");

    // Wrong recipient (Alice) -> 403
    const ApiResult e2ee_wrong_user = api.access_share(e2ee_token, alice_jwt);
    require_true(!e2ee_wrong_user.ok && e2ee_wrong_user.status_code == 403,
                 "Wrong recipient E2EE share access must return 403");

    // Correct recipient (Bob) -> 200 + unwrap_dek_e2ee + decrypt_file
    const ApiResult e2ee_bob = api.access_share(e2ee_token, bob_jwt);
    require_true(e2ee_bob.ok && e2ee_bob.status_code == 200, "Bob E2EE share access must succeed");

    const auto eph_pub = CryptoCore::base64_decode(
        e2ee_bob.data["dh_sender_ephemeral_pub_b64"].get<std::string>());
    const auto salt =
        CryptoCore::base64_decode(e2ee_bob.data["dh_kdf_salt_b64"].get<std::string>());
    const auto wct =
        CryptoCore::base64_decode(e2ee_bob.data["wrapped_key_ciphertext_b64"].get<std::string>());
    const auto wiv =
        CryptoCore::base64_decode(e2ee_bob.data["wrapped_key_iv_b64"].get<std::string>());
    const auto wtag =
        CryptoCore::base64_decode(e2ee_bob.data["wrapped_key_tag_b64"].get<std::string>());
    require_true(eph_pub && eph_pub->size() == X25519_KEY_SIZE && salt &&
                     salt->size() == HKDF_SALT_SIZE && wct && wiv &&
                     wiv->size() == AES_GCM_NONCE_SIZE && wtag &&
                     wtag->size() == AES_GCM_TAG_SIZE,
                 "E2EE share response missing valid WrappedDekPackage fields");

    WrappedDekPackage pkg;
    std::memcpy(pkg.sender_ephemeral_pub.data(), eph_pub->data(), X25519_KEY_SIZE);
    std::memcpy(pkg.kdf_salt.data(), salt->data(), HKDF_SALT_SIZE);
    pkg.wrapped_dek.ciphertext = *wct;
    std::memcpy(pkg.wrapped_dek.nonce.data(), wiv->data(), AES_GCM_NONCE_SIZE);
    std::memcpy(pkg.wrapped_dek.tag.data(), wtag->data(), AES_GCM_TAG_SIZE);

    const auto unwrapped_dek = CryptoCore::unwrap_dek_e2ee(pkg, bob_kp->private_key);
    require_true(unwrapped_dek.has_value() && CryptoCore::constant_time_equals(dek, *unwrapped_dek),
                 "Unwrapped E2EE DEK must match original DEK");

    const auto ct_bytes =
        CryptoCore::base64_decode(e2ee_bob.data["encrypted_payload_b64"].get<std::string>());
    require_true(ct_bytes.has_value(), "E2EE ciphertext decode failed");
    const std::filesystem::path e2ee_enc = temp_dir.path() / "e2ee_dl.enc";
    const std::filesystem::path e2ee_dec = temp_dir.path() / "e2ee_dec.bin";
    write_binary_file(e2ee_enc, *ct_bytes);
    require_true(CryptoCore::decrypt_file(e2ee_enc, e2ee_dec, *unwrapped_dek, {}),
                 "Decrypting E2EE shared note failed");
    require_true(read_binary_file(e2ee_dec) == original,
                 "E2EE decrypted file must match original byte-for-byte");
}

}  // namespace

int main() {
    try {
        test_session_manager();
        test_parse_share_url();
        test_api_client_mock_auth_and_note_roundtrip();
        test_api_client_mock_sharing_e2ee_and_errors();
        std::cout << "[PASS] client_module_tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[FAIL] Unknown unhandled exception.\n";
        return 1;
    }
}

