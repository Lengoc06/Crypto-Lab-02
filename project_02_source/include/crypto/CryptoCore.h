#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace crypto_lab02::crypto {

using Bytes = std::vector<std::uint8_t>;

inline constexpr std::size_t AES_KEY_SIZE = 32;
inline constexpr std::size_t AES_GCM_NONCE_SIZE = 12;
inline constexpr std::size_t AES_GCM_TAG_SIZE = 16;
inline constexpr std::size_t X25519_KEY_SIZE = 32;
inline constexpr std::size_t HKDF_SALT_SIZE = 32;
inline constexpr std::size_t SESSION_KEY_SIZE = 32;
inline constexpr std::size_t SHA256_DIGEST_SIZE = 32;
inline constexpr std::string_view DEFAULT_E2EE_HKDF_INFO = "crypto-lab-02-e2ee";

/**
 * RAII container for sensitive cryptographic material (keys, shared secrets,
 * plaintext buffers). Non-copyable; automatically zeroes memory with
 * OPENSSL_cleanse() on clear(), shrink/reallocation, move-assignment, and
 * destruction.
 */
class SecureBytes {
public:
    SecureBytes() = default;
    explicit SecureBytes(std::size_t size);
    SecureBytes(const std::uint8_t* ptr, std::size_t len);
    explicit SecureBytes(const Bytes& bytes);
    explicit SecureBytes(Bytes&& bytes) noexcept;

    SecureBytes(const SecureBytes&) = delete;
    SecureBytes& operator=(const SecureBytes&) = delete;

    SecureBytes(SecureBytes&& other) noexcept;
    SecureBytes& operator=(SecureBytes&& other) noexcept;

    ~SecureBytes() noexcept;

    void zeroize() noexcept;
    void clear() noexcept;
    void resize(std::size_t new_size);

    std::uint8_t* data() noexcept;
    const std::uint8_t* data() const noexcept;
    std::size_t size() const noexcept;
    bool empty() const noexcept;

    std::uint8_t& operator[](std::size_t index) noexcept;
    const std::uint8_t& operator[](std::size_t index) const noexcept;

    std::uint8_t* begin() noexcept;
    std::uint8_t* end() noexcept;
    const std::uint8_t* begin() const noexcept;
    const std::uint8_t* end() const noexcept;

private:
    Bytes data_;
};

/**
 * Separated AES-256-GCM payload for memory and DB metadata mapping
 * (notes.iv_b64, notes.auth_tag_b64, ciphertext file).
 */
struct EncryptedPayload {
    std::array<std::uint8_t, AES_GCM_NONCE_SIZE> nonce{};
    Bytes ciphertext;
    std::array<std::uint8_t, AES_GCM_TAG_SIZE> tag{};
};

/**
 * Metadata extracted in a single streaming pass during encrypt_file(),
 * mapping directly to the notes table columns in project_02_source/sql/schema.sql.
 */
struct FileEncryptionMetadata {
    std::array<std::uint8_t, AES_GCM_NONCE_SIZE> nonce{};
    std::array<std::uint8_t, AES_GCM_TAG_SIZE> tag{};
    std::string iv_b64;                    // Base64 of 12B nonce (16 chars, notes.iv_b64)
    std::string auth_tag_b64;              // Base64 of 16B tag (24 chars, notes.auth_tag_b64)
    std::string ciphertext_sha256;         // 64-char hex SHA-256 of complete .enc file
    std::uint64_t encrypted_file_size = 0; // Total size of .enc file in bytes
};

/**
 * Raw 32-byte X25519 keypair. Private key is held in SecureBytes for
 * automatic cleansing on destruction.
 */
struct X25519KeyPair {
    SecureBytes private_key;
    std::array<std::uint8_t, X25519_KEY_SIZE> public_key{};
};

/**
 * E2EE wrapped DEK bundle mapping directly to share_links columns:
 *   - sender_ephemeral_pub   -> dh_sender_ephemeral_pub_b64
 *   - kdf_salt               -> dh_kdf_salt_b64
 *   - wrapped_dek.ciphertext -> wrapped_key_ciphertext_b64
 *   - wrapped_dek.nonce      -> wrapped_key_iv_b64
 *   - wrapped_dek.tag        -> wrapped_key_tag_b64
 */
struct WrappedDekPackage {
    std::array<std::uint8_t, X25519_KEY_SIZE> sender_ephemeral_pub{};
    std::array<std::uint8_t, HKDF_SALT_SIZE> kdf_salt{};
    EncryptedPayload wrapped_dek;
};

class CryptoCore {
public:
    // --- CSPRNG & Memory Safety ---
    static Bytes random_bytes(std::size_t length);
    static SecureBytes random_secure_bytes(std::size_t length);
    static SecureBytes generate_dek();
    static void secure_zero(void* data, std::size_t length) noexcept;

    static bool constant_time_equals(const std::uint8_t* lhs,
                                     std::size_t lhs_len,
                                     const std::uint8_t* rhs,
                                     std::size_t rhs_len) noexcept;
    static bool constant_time_equals(const Bytes& lhs, const Bytes& rhs) noexcept;
    static bool constant_time_equals(const SecureBytes& lhs, const SecureBytes& rhs) noexcept;
    static bool constant_time_equals(std::string_view lhs, std::string_view rhs) noexcept;

    // --- Binary Payload Packing: [12B Nonce] || [Ciphertext] || [16B Auth Tag] ---
    static Bytes pack_payload(const EncryptedPayload& payload);
    static std::optional<EncryptedPayload> unpack_payload(const Bytes& packed);

    // --- AES-256-GCM (In-Memory) ---
    static std::optional<EncryptedPayload> encrypt_aes_gcm(const std::uint8_t* plaintext,
                                                           std::size_t plaintext_len,
                                                           const SecureBytes& key,
                                                           const Bytes& aad = {});
    static std::optional<EncryptedPayload> encrypt_aes_gcm(const Bytes& plaintext,
                                                           const SecureBytes& key,
                                                           const Bytes& aad = {});
    static std::optional<Bytes> decrypt_aes_gcm(const EncryptedPayload& payload,
                                                const SecureBytes& key,
                                                const Bytes& aad = {});
    static std::optional<SecureBytes> decrypt_aes_gcm_secure(const EncryptedPayload& payload,
                                                             const SecureBytes& key,
                                                             const Bytes& aad = {});

    // --- AES-256-GCM (Binary File Streaming) ---
    static bool encrypt_file(const std::filesystem::path& input_path,
                             const std::filesystem::path& output_path,
                             const SecureBytes& dek,
                             const Bytes& aad = {},
                             FileEncryptionMetadata* metadata_out = nullptr);
    static bool decrypt_file(const std::filesystem::path& input_path,
                             const std::filesystem::path& output_path,
                             const SecureBytes& dek,
                             const Bytes& aad = {});

    // --- E2EE: X25519 + HKDF-SHA256 + DEK Wrapping ---
    static std::optional<X25519KeyPair> generate_x25519_keypair();
    static std::optional<SecureBytes> compute_x25519_shared_secret(
        const SecureBytes& my_private_key,
        const std::array<std::uint8_t, X25519_KEY_SIZE>& peer_public_key);
    static std::optional<SecureBytes> derive_session_key_hkdf(
        const SecureBytes& shared_secret,
        const std::array<std::uint8_t, HKDF_SALT_SIZE>& salt,
        std::string_view info = DEFAULT_E2EE_HKDF_INFO,
        std::size_t output_len = SESSION_KEY_SIZE);
    static std::optional<SecureBytes> derive_session_key_hkdf(
        const SecureBytes& shared_secret,
        const Bytes& salt,
        std::string_view info = DEFAULT_E2EE_HKDF_INFO,
        std::size_t output_len = SESSION_KEY_SIZE);
    static std::optional<WrappedDekPackage> wrap_dek_e2ee(
        const SecureBytes& dek,
        const std::array<std::uint8_t, X25519_KEY_SIZE>& recipient_public_key,
        std::string_view info = DEFAULT_E2EE_HKDF_INFO);
    static std::optional<SecureBytes> unwrap_dek_e2ee(
        const WrappedDekPackage& package,
        const SecureBytes& recipient_private_key,
        std::string_view info = DEFAULT_E2EE_HKDF_INFO);

    // --- SHA-256 & Base64 / Base64URL ---
    static std::string sha256_hex(const std::uint8_t* data, std::size_t length);
    static std::string sha256_hex(const Bytes& data);
    static std::string sha256_hex(std::string_view data);
    static std::optional<std::string> sha256_file_hex(const std::filesystem::path& file_path);

    static std::string base64_encode(const std::uint8_t* data, std::size_t length);
    static std::string base64_encode(const Bytes& data);
    static std::optional<Bytes> base64_decode(std::string_view encoded);
    static std::optional<SecureBytes> base64_decode_secure(std::string_view encoded);

    static std::string base64url_encode(const std::uint8_t* data, std::size_t length);
    static std::string base64url_encode(const Bytes& data);
    static std::optional<Bytes> base64url_decode(std::string_view encoded);
    static std::optional<SecureBytes> base64url_decode_secure(std::string_view encoded);
};

}  // namespace crypto_lab02::crypto
