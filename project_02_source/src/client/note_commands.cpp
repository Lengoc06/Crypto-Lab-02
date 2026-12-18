#include "cli.hpp"

#include "access/token_utils.hpp"
#include "client/files.hpp"
#include "protocol.hpp"

#include <algorithm>
#include <iostream>
#include <limits>

namespace crypto_lab02::client {

namespace fs = std::filesystem;
using crypto::CryptoCore;

namespace {
constexpr std::string_view SHARES = "/api/v1/shares/";

template <std::size_t Size>
std::array<std::uint8_t, Size> public_bytes(std::string_view encoded) {
    const auto bytes = CryptoCore::base64_decode(encoded);
    if (!bytes || bytes->size() != Size) {
        throw std::runtime_error("Invalid public key or salt");
    }
    std::array<std::uint8_t, Size> result{};
    std::copy(bytes->begin(), bytes->end(), result.begin());
    return result;
}

}  // namespace

std::string Cli::note_path(std::istringstream& command, std::string& id) {
    id = argument(command);
    if (id.size() != 36 || id.find_first_not_of("0123456789abcdef-") != std::string::npos) {
        throw std::invalid_argument("Invalid note ID");
    }
    return std::string(API) + "/notes/" + id;
}

Vault& Cli::unlocked() {
    if (!vault_) {
        throw std::runtime_error("Log in to unlock your vault");
    }
    return *vault_;
}

void Cli::upload(const fs::path& file) {
    auto& vault = unlocked();
    auto key = CryptoCore::generate_dek();
    const crypto::SecureBytes bytes(client::read_binary(file, MAX_NOTE_BYTES));
    const auto encrypted = CryptoCore::encrypt_aes_gcm(bytes.data(), bytes.size(), key);
    if (!encrypted) {
        throw std::runtime_error("Could not encrypt input");
    }
    const auto response = request(std::string(API) + "/notes", "POST",
        {{"filename", file.filename().string()},
         {"encrypted_payload_b64", CryptoCore::base64_encode(CryptoCore::pack_payload(*encrypted))}});
    const auto id = response.at("note_id").get<std::string>();
    try {
        vault.add_note(id, std::move(key));
    } catch (...) {
        try {
            request(std::string(API) + "/notes/" + id, "DELETE");
        } catch (...) {
            std::cerr << "Remove incomplete upload " << id << " after reconnecting\n";
        }
        throw;
    }
    std::cout << id << '\n';
}

void Cli::save_plaintext(const fs::path& output, const Json& response,
                           const crypto::SecureBytes& key) {
    const auto raw = CryptoCore::base64_decode(
        response.at("encrypted_payload_b64").get_ref<const std::string&>());
    const auto payload = raw ? CryptoCore::unpack_payload(*raw) : std::nullopt;
    const auto bytes = payload ? CryptoCore::decrypt_aes_gcm_secure(*payload, key) : std::nullopt;
    if (!bytes) {
        throw std::runtime_error("Ciphertext authentication failed");
    }
    client::write_private(output, bytes->data(), bytes->size(), false);
}

void Cli::share(std::istringstream& command, bool e2ee) {
    std::string id;
    const auto path = note_path(command, id) + "/share";
    const auto& key = unlocked().note_key(id);
    Json body = Json::object();
    Secret fragment;
    if (e2ee) {
        const auto recipient = account_name(argument(command));
        const auto fingerprint = argument(command);
        const auto response = request(std::string(API) + "/users/" + recipient + "/public-key");
        const auto public_key = public_bytes<crypto::X25519_KEY_SIZE>(
            response.at("public_key").get_ref<const std::string&>());
        if (CryptoCore::sha256_hex(public_key.data(), public_key.size()) != fingerprint) {
            throw std::runtime_error("Recipient fingerprint mismatch");
        }
        const auto wrapped = CryptoCore::wrap_dek_e2ee(key, public_key);
        if (!wrapped) {
            throw std::runtime_error("Could not wrap note key");
        }
        body = {{"require_auth", true}, {"recipient_username", recipient},
                {"e2ee_ephemeral_pub_b64", CryptoCore::base64_encode(wrapped->sender_ephemeral_pub.data(),
                                                                   wrapped->sender_ephemeral_pub.size())},
                {"e2ee_kdf_salt_b64", CryptoCore::base64_encode(wrapped->kdf_salt.data(), wrapped->kdf_salt.size())},
                {"wrapped_dek_b64", CryptoCore::base64_encode(CryptoCore::pack_payload(wrapped->wrapped_dek))}};
        fragment.value = "#e2ee=" + CryptoCore::sha256_hex(
            wrapped->sender_ephemeral_pub.data(), wrapped->sender_ephemeral_pub.size());
    } else {
        fragment.value = "#key=" + CryptoCore::base64url_encode(key.data(), key.size());
    }
    body["expires_in_seconds"] = number(argument(command), 1, 30 * 24 * 3600);
    body["max_views"] = number(argument(command), 0, std::numeric_limits<int>::max());
    std::string auth_option;
    if (!e2ee && command >> auth_option) {
        if (auth_option != "auth") {
            throw std::invalid_argument("Use auth to require login for this link");
        }
        body["require_auth"] = true;
    }
    const auto response = request(path, "POST", body);
    std::cout << origin_ << response.at("share_url").get<std::string>() << fragment.value << '\n';
}

std::string Cli::share_path(std::string_view link) const {
    if (link.substr(0, origin_.size()) == origin_) {
        link.remove_prefix(origin_.size());
    }
    const auto path = link.substr(0, link.find('#'));
    if (path.substr(0, SHARES.size()) != SHARES ||
        !access::is_valid_token_format(std::string(path.substr(SHARES.size())))) {
        throw std::invalid_argument("Invalid share URL for this server");
    }
    return std::string(path);
}

void Cli::open_share(const fs::path& output) {
    Secret link;
    prompt_secret("Share URL: ", link);
    const auto path = share_path(link.value);
    const auto hash = link.value.find('#');
    if (hash == std::string::npos) {
        throw std::invalid_argument("The link is missing its key or E2EE fingerprint");
    }
    const auto fragment = std::string_view(link.value).substr(hash + 1);
    if (fragment.substr(0, 4) == "key=") {
        const auto key = CryptoCore::base64url_decode_secure(fragment.substr(4));
        if (!key || key->size() != crypto::AES_KEY_SIZE) {
            throw std::invalid_argument("Invalid key in share URL");
        }
        save_plaintext(output, request(path), *key);
        return;
    }
    if (fragment.substr(0, 5) != "e2ee=" || fragment.size() != 69) {
        throw std::invalid_argument("Invalid E2EE fingerprint in share URL");
    }

    const auto& private_key = unlocked().private_key();
    const auto response = request(path);
    const auto pub = public_bytes<crypto::X25519_KEY_SIZE>(
        response.at("e2ee_ephemeral_pub_b64").get_ref<const std::string&>());
    if (CryptoCore::sha256_hex(pub.data(), pub.size()) != fragment.substr(5)) {
        throw std::runtime_error("Sender's ephemeral fingerprint does not match the link");
    }
    const auto salt = public_bytes<crypto::HKDF_SALT_SIZE>(
        response.at("e2ee_kdf_salt_b64").get_ref<const std::string&>());
    const auto packed = CryptoCore::base64_decode(response.at("wrapped_dek_b64").get_ref<const std::string&>());
    const auto wrapped = packed ? CryptoCore::unpack_payload(*packed) : std::nullopt;
    if (!wrapped) {
        throw std::runtime_error("Invalid wrapped key");
    }
    const auto key = CryptoCore::unwrap_dek_e2ee({pub, salt, *wrapped}, private_key);
    if (!key) {
        throw std::runtime_error("Could not authenticate the wrapped key");
    }
    save_plaintext(output, response, *key);
}


}  // namespace crypto_lab02::client
