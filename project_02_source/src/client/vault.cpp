#include "client/vault.hpp"

#include "client/files.hpp"
#include "crypto/password_kdf.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace crypto_lab02::client {
namespace {

using crypto::Bytes;
using crypto::CryptoCore;
using crypto::SecureBytes;

const Bytes VAULT_HEADER{'C', 'L', '0', '2', 'V', 'A', 'U', '1'};
constexpr std::size_t NOTE_ID_SIZE = 36;
constexpr std::size_t KEYPAIR_SIZE = 2 * crypto::X25519_KEY_SIZE;
constexpr std::size_t NOTE_RECORD_SIZE = NOTE_ID_SIZE + crypto::AES_KEY_SIZE;
constexpr std::size_t VAULT_LIMIT = 1024 * 1024;

}  // namespace

Vault::Vault(std::filesystem::path path, Bytes salt, SecureBytes master_key,
             crypto::X25519KeyPair keys, std::string username)
    : path_(std::move(path)), salt_(std::move(salt)), master_key_(std::move(master_key)),
      keys_(std::move(keys)), username_(std::move(username)) {}

Vault Vault::create(const std::filesystem::path& path, const std::string& username,
                    std::string_view passphrase) {
    if (username.empty() || username.size() > 64 || passphrase.size() < 12 ||
        passphrase.size() > 1024) {
        throw std::invalid_argument("Use a valid username and a separate vault passphrase of 12–1024 bytes");
    }
    auto keys = CryptoCore::generate_x25519_keypair();
    if (!keys) {
        throw std::runtime_error("Could not generate client keys");
    }
    auto salt = CryptoCore::random_bytes(crypto::PASSWORD_SALT_SIZE);
    auto master = crypto::derive_password_key(passphrase, salt);
    Vault vault(path, std::move(salt), std::move(master), std::move(*keys), username);
    vault.save(false);
    return vault;
}

Vault Vault::open(const std::filesystem::path& path, const std::string& username,
                  std::string_view passphrase) {
    const auto data = read_binary(path, VAULT_LIMIT);
    const std::size_t header_size = VAULT_HEADER.size() + crypto::PASSWORD_SALT_SIZE;
    if (data.size() <= header_size || !std::equal(VAULT_HEADER.begin(), VAULT_HEADER.end(), data.begin())) {
        throw std::runtime_error("Invalid vault format");
    }
    Bytes salt(data.begin() + VAULT_HEADER.size(), data.begin() + header_size);
    const Bytes aad(data.begin(), data.begin() + header_size);
    const auto payload = CryptoCore::unpack_payload(Bytes(data.begin() + header_size, data.end()));
    auto master = crypto::derive_password_key(passphrase, salt);
    const auto plaintext = payload ? CryptoCore::decrypt_aes_gcm_secure(*payload, master, aad) : std::nullopt;
    if (!plaintext || plaintext->size() <= KEYPAIR_SIZE) {
        throw std::runtime_error("Could not unlock vault");
    }

    const std::size_t name_size = (*plaintext)[KEYPAIR_SIZE];
    const std::size_t header_end = KEYPAIR_SIZE + 1 + name_size;
    if (plaintext->size() < header_end || (plaintext->size() - header_end) % NOTE_RECORD_SIZE != 0) {
        throw std::runtime_error("Invalid vault contents");
    }
    const std::string_view owner(
        reinterpret_cast<const char*>(plaintext->data() + KEYPAIR_SIZE + 1), name_size);
    if (owner != username) {
        throw std::runtime_error("This vault belongs to another account");
    }

    crypto::X25519KeyPair keys;
    keys.private_key = SecureBytes(plaintext->data(), crypto::X25519_KEY_SIZE);
    std::copy_n(plaintext->data() + crypto::X25519_KEY_SIZE, keys.public_key.size(), keys.public_key.begin());
    Vault vault(path, std::move(salt), std::move(master), std::move(keys), username);
    for (std::size_t pos = header_end; pos < plaintext->size(); pos += NOTE_RECORD_SIZE) {
        const auto* record = plaintext->data() + pos;
        std::string id(reinterpret_cast<const char*>(record), NOTE_ID_SIZE);
        vault.note_keys_.emplace(std::move(id), SecureBytes(record + NOTE_ID_SIZE, crypto::AES_KEY_SIZE));
    }
    return vault;
}

void Vault::save(bool replace) const {
    const std::size_t header_end = KEYPAIR_SIZE + 1 + username_.size();
    SecureBytes plaintext(header_end + note_keys_.size() * NOTE_RECORD_SIZE);
    std::copy(keys_.private_key.begin(), keys_.private_key.end(), plaintext.begin());
    std::copy(keys_.public_key.begin(), keys_.public_key.end(), plaintext.begin() + crypto::X25519_KEY_SIZE);
    plaintext[KEYPAIR_SIZE] = static_cast<std::uint8_t>(username_.size());
    std::copy(username_.begin(), username_.end(), plaintext.begin() + KEYPAIR_SIZE + 1);

    auto* record = plaintext.begin() + header_end;
    for (const auto& [id, key] : note_keys_) {
        std::copy(id.begin(), id.end(), record);
        std::copy(key.begin(), key.end(), record + NOTE_ID_SIZE);
        record += NOTE_RECORD_SIZE;
    }

    Bytes bytes = VAULT_HEADER;
    bytes.insert(bytes.end(), salt_.begin(), salt_.end());
    const auto payload = CryptoCore::encrypt_aes_gcm(
        plaintext.data(), plaintext.size(), master_key_, bytes);
    if (!payload) {
        throw std::runtime_error("Could not encrypt the vault");
    }
    const auto packed = CryptoCore::pack_payload(*payload);
    if (bytes.size() + packed.size() > VAULT_LIMIT) {
        throw std::runtime_error("The local vault is full");
    }
    bytes.insert(bytes.end(), packed.begin(), packed.end());
    write_private(path_, bytes.data(), bytes.size(), replace);
}

const SecureBytes& Vault::note_key(const std::string& id) const {
    const auto found = note_keys_.find(id);
    if (found == note_keys_.end()) {
        throw std::runtime_error("This vault has no key for the note");
    }
    return found->second;
}

void Vault::add_note(const std::string& id, SecureBytes key) {
    if (id.size() != NOTE_ID_SIZE || key.size() != crypto::AES_KEY_SIZE ||
        !note_keys_.emplace(id, std::move(key)).second) {
        throw std::runtime_error("Could not add a key for this note ID");
    }
    try {
        save(true);
    } catch (...) {
        note_keys_.erase(id);
        throw;
    }
}

void Vault::delete_note(const std::string& id) {
    auto entry = note_keys_.extract(id);
    if (!entry.empty()) {
        try {
            save(true);
        } catch (...) {
            note_keys_.insert(std::move(entry));
            throw;
        }
    }
}

}  // namespace crypto_lab02::client
