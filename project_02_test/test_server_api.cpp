#include "server/application.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>

namespace {

namespace fs = std::filesystem;
using namespace crypto_lab02;
using Json = nlohmann::json;
using crypto::CryptoCore;

void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TestServer {
public:
    TestServer()
        : path(fs::temp_directory_path() /
               ("crypto02-test-" + access::OpenSslTokenProvider{}.generate_uuid_v4().value())),
          app(std::make_unique<server::Application>(
              path, std::string(32, 'p'), std::string(32, 's'), [this] { return now.load(); })) {
        port = app->http().bind_to_any_port("127.0.0.1");
        check(port > 0, "Could not bind test server");
        worker = std::thread([this] { app->http().listen_after_bind(); });
        app->http().wait_until_ready();
    }

    ~TestServer() {
        app->http().stop();
        worker.join();
        app.reset();
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }

    httplib::Result request(const std::string& method, const std::string& endpoint,
                            const Json& data = {}, const std::string& token = {}) const {
        httplib::Client client("127.0.0.1", port);
        client.set_connection_timeout(3);
        client.set_read_timeout(15);
        httplib::Headers headers;
        if (!token.empty()) {
            headers.emplace("Authorization", "Bearer " + token);
        }
        if (method == "POST") {
            return client.Post(endpoint, headers, data.dump(), "application/json");
        }
        if (method == "DELETE") {
            return client.Delete(endpoint, headers);
        }
        return client.Get(endpoint, headers);
    }

    std::atomic<std::int64_t> now{1800000000};
    const fs::path path;

private:
    std::unique_ptr<server::Application> app;
    int port;
    std::thread worker;
};

Json expect(httplib::Result result, int status) {
    check(static_cast<bool>(result), "HTTP request failed");
    if (result->status != status) {
        throw std::runtime_error("Expected HTTP " + std::to_string(status) + ", got " +
                                 std::to_string(result->status));
    }
    return result->body.empty() ? Json{} : Json::parse(result->body);
}

Json registration(std::string_view username, const crypto::X25519KeyPair& keys) {
    return {{"username", username}, {"password", "example passphrase 0123"},
            {"public_key", CryptoCore::base64_encode(keys.public_key.data(), keys.public_key.size())}};
}

std::string login(const TestServer& server, std::string_view name) {
    return expect(server.request("POST", "/api/v1/auth/login",
        {{"username", name}, {"password", "example passphrase 0123"}}), 200)["access_token"];
}

void run() {
    TestServer server;
    auto alice_keys = CryptoCore::generate_x25519_keypair().value();
    auto bob_keys = CryptoCore::generate_x25519_keypair().value();
    expect(server.request("POST", "/api/v1/auth/register", registration("alice", alice_keys)), 201);
    expect(server.request("POST", "/api/v1/auth/register", registration("ALICE", alice_keys)), 409);
    expect(server.request("POST", "/api/v1/auth/register", registration("bob", bob_keys)), 201);
    auto bad_key = registration("charlie", alice_keys);
    bad_key["public_key"] = CryptoCore::base64_encode(crypto::Bytes(32));
    expect(server.request("POST", "/api/v1/auth/register", bad_key), 400);
    expect(server.request("POST", "/api/v1/auth/register", registration("", alice_keys)), 400);
    expect(server.request("POST", "/api/v1/auth/register", registration("ab", alice_keys)), 400);
    expect(server.request("POST", "/api/v1/auth/register",
                          registration(std::string(65, 'a'), alice_keys)), 400);
    expect(server.request("POST", "/api/v1/auth/register",
                          registration("user name!", alice_keys)), 400);
    expect(server.request("POST", "/api/v1/auth/login",
                          {{"username", "alice"}, {"password", "wrong passphrase"}}), 401);

    const auto alice = login(server, "ALICE");
    const auto bob = login(server, "bob");
    expect(server.request("GET", "/api/v1/notes"), 401);
    auto bad_token = alice;
    const auto sig_begin = bad_token.rfind('.') + 1;
    bad_token[sig_begin] = bad_token[sig_begin] == 'A' ? 'B' : 'A';
    expect(server.request("GET", "/api/v1/notes", {}, bad_token), 401);
    const auto bob_public = expect(server.request("GET", "/api/v1/users/bob/public-key", {}, alice), 200);
    check(bob_public.at("public_key") == registration("bob", bob_keys).at("public_key"),
          "Public key round-trip failed");

    const auto dek = CryptoCore::generate_dek();
    const crypto::Bytes original{0, 1, 3, 0, 255, 9};
    const auto encrypted = CryptoCore::encrypt_aes_gcm(original, dek).value();
    const auto payload = CryptoCore::base64_encode(CryptoCore::pack_payload(encrypted));
    expect(server.request("POST", "/api/v1/notes",
                          {{"filename", "../outside"}, {"encrypted_payload_b64", payload}}, alice), 400);
    const std::string id = expect(server.request("POST", "/api/v1/notes",
        {{"filename", "report.bin"}, {"encrypted_payload_b64", payload}}, alice), 201)["note_id"];
    const auto note = "/api/v1/notes/" + id;
    const auto share = note + "/share";
    check(expect(server.request("GET", "/api/v1/notes", {}, alice), 200).size() == 1,
          "Owner could not list note");
    check(expect(server.request("GET", "/api/v1/notes", {}, bob), 200).empty(),
          "Other user's list revealed note");
    check(expect(server.request("GET", note, {}, alice), 200)["encrypted_payload_b64"] == payload,
          "Stored payload changed");
    expect(server.request("GET", note, {}, bob), 403);
    expect(server.request("DELETE", note, {}, bob), 403);
    expect(server.request("POST", share, {{"expires_in_seconds", 30}}, bob), 403);
    expect(server.request("POST", share, {{"expires_in_seconds", 1.9}}, alice), 400);

    const std::string public_link = expect(server.request("POST", share,
        {{"expires_in_seconds", 60}, {"max_views", 1}}, alice), 201)["share_url"];
    auto first = std::async(std::launch::async, [&] { return server.request("GET", public_link); });
    auto second = std::async(std::launch::async, [&] { return server.request("GET", public_link); });
    const auto r1 = first.get();
    const auto r2 = second.get();
    check(r1 && r2 && ((r1->status == 200 && r2->status == 410) ||
                       (r1->status == 410 && r2->status == 200)), "Last view was not atomic");

    const std::string timed_link = expect(server.request("POST", share,
        {{"expires_in_seconds", 3}, {"require_auth", true}}, alice), 201)["share_url"];
    expect(server.request("GET", timed_link), 401);
    server.now += 3;
    expect(server.request("GET", timed_link, {}, bob), 410);

    const auto wrapped = CryptoCore::wrap_dek_e2ee(dek, bob_keys.public_key).value();
    const Json e2ee{{"expires_in_seconds", 30}, {"require_auth", true}, {"recipient_username", "BOB"},
                    {"e2ee_ephemeral_pub_b64", CryptoCore::base64_encode(
                         wrapped.sender_ephemeral_pub.data(), wrapped.sender_ephemeral_pub.size())},
                    {"e2ee_kdf_salt_b64", CryptoCore::base64_encode(wrapped.kdf_salt.data(), wrapped.kdf_salt.size())},
                    {"wrapped_dek_b64", CryptoCore::base64_encode(CryptoCore::pack_payload(wrapped.wrapped_dek))}};
    auto incomplete = e2ee;
    incomplete.erase("e2ee_kdf_salt_b64");
    expect(server.request("POST", share, incomplete, alice), 400);
    const std::string direct = expect(server.request("POST", share, e2ee, alice), 201)["share_url"];
    expect(server.request("GET", direct), 401);
    expect(server.request("GET", direct, {}, alice), 403);
    const auto downloaded = expect(server.request("GET", direct, {}, bob), 200);
    for (auto field : {"e2ee_ephemeral_pub_b64", "e2ee_kdf_salt_b64", "wrapped_dek_b64"}) {
        check(downloaded.at(field) == e2ee.at(field), "Wrapped data changed on server");
    }
    const auto unwrapped = CryptoCore::unwrap_dek_e2ee(wrapped, bob_keys.private_key);
    check(unwrapped && CryptoCore::decrypt_aes_gcm(encrypted, *unwrapped) == original,
          "Recipient could not decrypt note");
    check(!CryptoCore::unwrap_dek_e2ee(wrapped, alice_keys.private_key), "Wrong recipient key accepted");

    expect(server.request("DELETE", direct, {}, bob), 403);
    expect(server.request("DELETE", direct, {}, alice), 204);
    expect(server.request("GET", direct, {}, bob), 410);
    const std::string remaining = expect(server.request("POST", share,
        {{"expires_in_seconds", 30}}, alice), 201)["share_url"];
    expect(server.request("DELETE", note, {}, alice), 204);
    expect(server.request("GET", note, {}, alice), 404);
    expect(server.request("GET", remaining), 404);
    check(!fs::exists(server.path / "notes" / (id + ".enc")), "Ciphertext remained after note delete");

    expect(server.request("POST", "/api/v1/auth/logout", {}, bob), 204);
    expect(server.request("GET", "/api/v1/notes", {}, bob), 401);
    server.now = 1800000000 + auth::SESSION_TTL_SECONDS;
    expect(server.request("GET", "/api/v1/notes", {}, alice), 401);
}

}  // namespace

int main() {
    try {
        run();
        std::cout << "[PASS] Server auth, encrypted notes, and sharing\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[FAIL] " << e.what() << '\n';
        return 1;
    }
}
