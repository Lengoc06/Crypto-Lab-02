#include "crypto/CryptoCore.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <system_error>
#include <vector>

namespace {

using crypto_lab02::crypto::AES_GCM_NONCE_SIZE;
using crypto_lab02::crypto::AES_GCM_TAG_SIZE;
using crypto_lab02::crypto::AES_KEY_SIZE;
using crypto_lab02::crypto::Bytes;
using crypto_lab02::crypto::CryptoCore;
using crypto_lab02::crypto::EncryptedPayload;
using crypto_lab02::crypto::FileEncryptionMetadata;
using crypto_lab02::crypto::HKDF_SALT_SIZE;
using crypto_lab02::crypto::SESSION_KEY_SIZE;
using crypto_lab02::crypto::SecureBytes;
using crypto_lab02::crypto::X25519_KEY_SIZE;

void require_true(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "[FAIL] " << message << "\n";
        std::exit(1);
    }
}

Bytes to_bytes(std::string_view text) {
    return Bytes(text.begin(), text.end());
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
        dir_ = std::filesystem::temp_directory_path() / ("crypto_lab02_test_" + tag);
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

void test_aes_gcm_roundtrip_and_nonce_uniqueness() {
    const SecureBytes dek = CryptoCore::generate_dek();
    require_true(dek.size() == AES_KEY_SIZE, "DEK must be 32 bytes");

    // 1. Normal plaintext roundtrip
    const Bytes plaintext = to_bytes("Crypto-Lab-02 confidential note content!");
    const auto encrypted = CryptoCore::encrypt_aes_gcm(plaintext, dek);
    require_true(encrypted.has_value(), "AES-256-GCM encryption failed");
    require_true(encrypted->ciphertext.size() == plaintext.size(),
                 "AES-GCM ciphertext size must match plaintext size");

    const auto decrypted = CryptoCore::decrypt_aes_gcm(*encrypted, dek);
    require_true(decrypted.has_value(), "AES-256-GCM decryption failed");
    require_true(*decrypted == plaintext, "Decrypted plaintext mismatch");

    // 2. Empty (0-byte) plaintext roundtrip
    const Bytes empty_plain;
    const auto empty_enc = CryptoCore::encrypt_aes_gcm(empty_plain, dek);
    require_true(empty_enc.has_value(), "AES-256-GCM empty encryption failed");
    require_true(empty_enc->ciphertext.empty(), "Empty plaintext must produce empty ciphertext");
    const auto empty_dec = CryptoCore::decrypt_aes_gcm(*empty_enc, dek);
    require_true(empty_dec.has_value() && empty_dec->empty(),
                 "AES-256-GCM empty decryption failed");

    // 3. Roundtrip with optional AAD
    const Bytes aad = to_bytes("note-id:550e8400-e29b-41d4-a716-446655440000");
    const auto enc_with_aad = CryptoCore::encrypt_aes_gcm(plaintext, dek, aad);
    require_true(enc_with_aad.has_value(), "AES-256-GCM with AAD failed");
    const auto dec_with_aad = CryptoCore::decrypt_aes_gcm(*enc_with_aad, dek, aad);
    require_true(dec_with_aad.has_value() && *dec_with_aad == plaintext,
                 "AES-256-GCM decrypt with matching AAD failed");

    // 4. Same plaintext + same key must produce distinct random nonces
    const auto encrypted_second = CryptoCore::encrypt_aes_gcm(plaintext, dek);
    require_true(encrypted_second.has_value(), "Second encryption failed");
    require_true(encrypted->nonce != encrypted_second->nonce,
                 "Repeated encryptions must generate fresh nonces");
    require_true(encrypted->ciphertext != encrypted_second->ciphertext,
                 "Repeated encryptions with distinct nonces must differ");
}

void test_aes_gcm_negative_cases() {
    const SecureBytes dek = CryptoCore::generate_dek();
    const SecureBytes wrong_dek = CryptoCore::generate_dek();
    const SecureBytes short_key = CryptoCore::random_secure_bytes(16);
    const Bytes plaintext = to_bytes("Integrity-protected secret payload");
    const Bytes aad = to_bytes("context-metadata");

    // Invalid key size rejected
    require_true(!CryptoCore::encrypt_aes_gcm(plaintext, short_key).has_value(),
                 "Encryption must reject non-32-byte key");

    const auto enc = CryptoCore::encrypt_aes_gcm(plaintext, dek, aad);
    require_true(enc.has_value(), "Baseline encryption failed");

    // 1. Tamper 1 byte in ciphertext
    {
        EncryptedPayload tampered = *enc;
        tampered.ciphertext[0] ^= 0x01U;
        require_true(!CryptoCore::decrypt_aes_gcm(tampered, dek, aad).has_value(),
                     "Tampered ciphertext must fail authentication");
    }

    // 2. Tamper 1 byte in auth tag
    {
        EncryptedPayload tampered = *enc;
        tampered.tag[AES_GCM_TAG_SIZE - 1] ^= 0x80U;
        require_true(!CryptoCore::decrypt_aes_gcm(tampered, dek, aad).has_value(),
                     "Tampered auth tag must fail authentication");
    }

    // 3. Tamper 1 byte in nonce
    {
        EncryptedPayload tampered = *enc;
        tampered.nonce[0] ^= 0x40U;
        require_true(!CryptoCore::decrypt_aes_gcm(tampered, dek, aad).has_value(),
                     "Tampered nonce must fail authentication");
    }

    // 4. Wrong key & invalid key length
    require_true(!CryptoCore::decrypt_aes_gcm(*enc, wrong_dek, aad).has_value(),
                 "Wrong DEK must fail decryption");
    require_true(!CryptoCore::decrypt_aes_gcm(*enc, short_key, aad).has_value(),
                 "Short key must fail decryption");

    // 5. Wrong / missing AAD
    require_true(!CryptoCore::decrypt_aes_gcm(*enc, dek).has_value(),
                 "Missing AAD must fail decryption");
    require_true(!CryptoCore::decrypt_aes_gcm(*enc, dek, to_bytes("wrong-metadata")).has_value(),
                 "Mismatched AAD must fail decryption");
}

void test_payload_pack_and_unpack() {
    const SecureBytes dek = CryptoCore::generate_dek();
    const Bytes plaintext = to_bytes("Pack/unpack format check");
    const auto enc = CryptoCore::encrypt_aes_gcm(plaintext, dek);
    require_true(enc.has_value(), "Encryption for packing failed");

    const Bytes packed = CryptoCore::pack_payload(*enc);
    const std::size_t expected_len = AES_GCM_NONCE_SIZE + enc->ciphertext.size() + AES_GCM_TAG_SIZE;
    require_true(packed.size() == expected_len, "Packed payload length mismatch");

    // Verify exact layout: [12B Nonce] || [Ciphertext] || [16B Tag]
    require_true(std::equal(enc->nonce.begin(), enc->nonce.end(), packed.begin()),
                 "Packed payload must start with 12-byte nonce");
    require_true(std::equal(enc->ciphertext.begin(),
                            enc->ciphertext.end(),
                            packed.begin() + static_cast<std::ptrdiff_t>(AES_GCM_NONCE_SIZE)),
                 "Packed payload middle must match ciphertext");
    require_true(
        std::equal(enc->tag.begin(),
                   enc->tag.end(),
                   packed.begin() +
                       static_cast<std::ptrdiff_t>(AES_GCM_NONCE_SIZE + enc->ciphertext.size())),
        "Packed payload must end with 16-byte tag");

    const auto unpacked = CryptoCore::unpack_payload(packed);
    require_true(unpacked.has_value(), "Unpack valid payload failed");
    require_true(unpacked->nonce == enc->nonce, "Unpacked nonce mismatch");
    require_true(unpacked->ciphertext == enc->ciphertext, "Unpacked ciphertext mismatch");
    require_true(unpacked->tag == enc->tag, "Unpacked tag mismatch");

    const auto decrypted = CryptoCore::decrypt_aes_gcm(*unpacked, dek);
    require_true(decrypted.has_value() && *decrypted == plaintext,
                 "Decrypt after pack/unpack failed");

    // Empty ciphertext (28-byte minimum) must unpack cleanly
    const Bytes min_valid(AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE, 0x5AU);
    const auto unpacked_empty = CryptoCore::unpack_payload(min_valid);
    require_true(unpacked_empty.has_value() && unpacked_empty->ciphertext.empty(),
                 "28-byte packed payload should unpack with empty ciphertext");

    // Shorter than 28 bytes must be rejected
    for (std::size_t bad_len : {std::size_t{0}, std::size_t{11}, std::size_t{12}, std::size_t{27}}) {
        const Bytes too_short(bad_len, 0xABU);
        require_true(!CryptoCore::unpack_payload(too_short).has_value(),
                     "Packed buffer shorter than 28 bytes must be rejected");
    }
}

void test_file_encryption_and_decryption() {
    TempDirGuard tmp;
    const SecureBytes dek = CryptoCore::generate_dek();

    // 1. Multi-chunk binary file containing NUL bytes (simulates .pdf / .docx > 64 KiB)
    Bytes binary_data;
    binary_data.reserve(140 * 1024);
    const Bytes pdf_magic = {0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x37, 0x00, 0xFF, 0x00};
    binary_data.insert(binary_data.end(), pdf_magic.begin(), pdf_magic.end());
    for (std::size_t i = 0; i < 140 * 1024 - pdf_magic.size(); ++i) {
        binary_data.push_back(static_cast<std::uint8_t>((i * 37U + (i >> 8)) & 0xFFU));
    }

    const auto plain_path = tmp.path() / "sample.pdf";
    const auto enc_path = tmp.path() / "sample.pdf.enc";
    const auto dec_path = tmp.path() / "sample_out.pdf";

    write_binary_file(plain_path, binary_data);
    FileEncryptionMetadata meta;
    require_true(CryptoCore::encrypt_file(plain_path, enc_path, dek, {}, &meta),
                 "encrypt_file with metadata_out failed");

    const Bytes enc_bytes = read_binary_file(enc_path);
    require_true(enc_bytes.size() == AES_GCM_NONCE_SIZE + binary_data.size() + AES_GCM_TAG_SIZE,
                 "Encrypted file must follow [12B Nonce]||[Ciphertext]||[16B Tag]");

    // Cross-check file format compatibility with unpack_payload()
    const auto unpacked = CryptoCore::unpack_payload(enc_bytes);
    require_true(unpacked.has_value(), "File output must unpack cleanly");
    const auto mem_dec = CryptoCore::decrypt_aes_gcm(*unpacked, dek);
    require_true(mem_dec.has_value() && *mem_dec == binary_data,
                 "In-memory decrypt of encrypt_file output failed");

    // Verify single-pass FileEncryptionMetadata matches unpacked payload, disk size, and SHA-256
    const auto file_sha = CryptoCore::sha256_file_hex(enc_path);
    require_true(file_sha.has_value() && *file_sha == CryptoCore::sha256_hex(enc_bytes),
                 "sha256_file_hex mismatch");
    require_true(meta.nonce == unpacked->nonce, "metadata.nonce mismatch");
    require_true(meta.tag == unpacked->tag, "metadata.tag mismatch");
    require_true(meta.iv_b64 == CryptoCore::base64_encode(meta.nonce.data(), meta.nonce.size()) &&
                     meta.iv_b64.size() >= 16,
                 "metadata.iv_b64 mismatch");
    require_true(
        meta.auth_tag_b64 == CryptoCore::base64_encode(meta.tag.data(), meta.tag.size()) &&
            meta.auth_tag_b64.size() >= 16,
        "metadata.auth_tag_b64 mismatch");
    require_true(meta.ciphertext_sha256 == *file_sha && meta.ciphertext_sha256.size() == 64,
                 "metadata.ciphertext_sha256 mismatch");
    require_true(meta.encrypted_file_size == std::filesystem::file_size(enc_path),
                 "metadata.encrypted_file_size mismatch");

    // Failed encrypt_file must not overwrite metadata_out
    FileEncryptionMetadata untouched_meta = meta;
    require_true(!CryptoCore::encrypt_file(tmp.path() / "does_not_exist.bin",
                                           enc_path,
                                           dek,
                                           {},
                                           &untouched_meta),
                 "encrypt_file on missing input must fail");
    require_true(untouched_meta.ciphertext_sha256 == meta.ciphertext_sha256 &&
                     untouched_meta.encrypted_file_size == meta.encrypted_file_size,
                 "Failed encrypt_file must leave metadata_out untouched");

    // Decrypt file and verify exact binary match
    require_true(CryptoCore::decrypt_file(enc_path, dec_path, dek), "decrypt_file failed");
    require_true(read_binary_file(dec_path) == binary_data, "Decrypted binary file mismatch");

    // 2. Empty (0-byte) file roundtrip (backward-compatible 3-arg call)
    const auto empty_in = tmp.path() / "empty.txt";
    const auto empty_enc = tmp.path() / "empty.txt.enc";
    const auto empty_out = tmp.path() / "empty_out.txt";
    write_binary_file(empty_in, Bytes{});
    require_true(CryptoCore::encrypt_file(empty_in, empty_enc, dek),
                 "encrypt_file on 0-byte file failed");
    require_true(std::filesystem::file_size(empty_enc) == AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE,
                 "0-byte encrypted file must be 28 bytes");
    require_true(CryptoCore::decrypt_file(empty_enc, empty_out, dek),
                 "decrypt_file on 0-byte file failed");
    require_true(read_binary_file(empty_out).empty(), "Decrypted 0-byte file must be empty");

    // 3. In-place overwrite (input_path == output_path) for both encrypt_file & decrypt_file
    const auto inplace_path = tmp.path() / "inplace.docx";
    write_binary_file(inplace_path, binary_data);
    FileEncryptionMetadata inplace_meta;
    require_true(CryptoCore::encrypt_file(inplace_path, inplace_path, dek, {}, &inplace_meta),
                 "In-place encrypt_file failed");
    require_true(inplace_meta.encrypted_file_size ==
                     AES_GCM_NONCE_SIZE + binary_data.size() + AES_GCM_TAG_SIZE,
                 "In-place encrypted size mismatch");
    require_true(read_binary_file(inplace_path) != binary_data,
                 "In-place encrypted file should differ from plaintext");
    require_true(CryptoCore::decrypt_file(inplace_path, inplace_path, dek),
                 "In-place decrypt_file failed");
    require_true(read_binary_file(inplace_path) == binary_data,
                 "In-place decrypted file must match original binary bytes");

    // 4. Verify-before-write negative test in isolated empty subdirectory
    const auto isolated_dir = tmp.path() / "verify_before_write";
    std::error_code mkdir_ec;
    std::filesystem::create_directories(isolated_dir, mkdir_ec);
    require_true(!mkdir_ec, "Failed to create isolated verification directory");

    Bytes tampered_enc = enc_bytes;
    tampered_enc[AES_GCM_NONCE_SIZE + 42] ^= 0x01U;
    const auto tampered_path = isolated_dir / "tampered.enc";
    const auto bad_out_path = isolated_dir / "should_not_exist.pdf";
    write_binary_file(tampered_path, tampered_enc);

    require_true(!CryptoCore::decrypt_file(tampered_path, bad_out_path, dek),
                 "decrypt_file must reject tampered .enc file");
    require_true(!std::filesystem::exists(bad_out_path),
                 "Failed decrypt_file must not create output file");

    std::vector<std::filesystem::path> entries;
    for (const auto& entry : std::filesystem::directory_iterator(isolated_dir)) {
        entries.push_back(entry.path());
    }
    require_true(entries.size() == 1 && entries[0] == tampered_path,
                 "Verify-before-write must leave zero .tmp or extra files in directory");

    // 5. Negative test: truncated file (< 28 bytes)
    const auto short_path = tmp.path() / "truncated.enc";
    write_binary_file(short_path, Bytes(20, 0x11U));
    require_true(!CryptoCore::decrypt_file(short_path, bad_out_path, dek),
                 "decrypt_file must reject truncated file");
}

void test_e2ee_x25519_hkdf_and_dek_wrapping() {
    const auto alice = CryptoCore::generate_x25519_keypair();
    const auto bob = CryptoCore::generate_x25519_keypair();
    const auto eve = CryptoCore::generate_x25519_keypair();
    require_true(alice.has_value() && bob.has_value() && eve.has_value(),
                 "X25519 keypair generation failed");
    require_true(alice->private_key.size() == X25519_KEY_SIZE, "X25519 private key must be 32B");

    // 1. Alice and Bob derive identical shared secret
    const auto secret_ab = CryptoCore::compute_x25519_shared_secret(alice->private_key, bob->public_key);
    const auto secret_ba = CryptoCore::compute_x25519_shared_secret(bob->private_key, alice->public_key);
    require_true(secret_ab.has_value() && secret_ba.has_value(), "X25519 shared secret failed");
    require_true(CryptoCore::constant_time_equals(*secret_ab, *secret_ba),
                 "Alice and Bob must derive the exact same shared secret");

    // Reject all-zero low-order peer public key
    const std::array<std::uint8_t, X25519_KEY_SIZE> zero_pub{};
    require_true(!CryptoCore::compute_x25519_shared_secret(alice->private_key, zero_pub).has_value(),
                 "All-zero X25519 peer public key must be rejected");

    // 2. HKDF-SHA256 session key derivation
    std::array<std::uint8_t, HKDF_SALT_SIZE> salt{};
    const Bytes rand_salt = CryptoCore::random_bytes(HKDF_SALT_SIZE);
    std::copy(rand_salt.begin(), rand_salt.end(), salt.begin());

    const auto sk_a = CryptoCore::derive_session_key_hkdf(*secret_ab, salt);
    const auto sk_b = CryptoCore::derive_session_key_hkdf(*secret_ba, salt);
    require_true(sk_a.has_value() && sk_b.has_value(), "HKDF session key derivation failed");
    require_true(sk_a->size() == SESSION_KEY_SIZE, "Session key must be 32 bytes");
    require_true(CryptoCore::constant_time_equals(*sk_a, *sk_b),
                 "Alice and Bob must derive the exact same session key");

    // Different info must yield a different session key
    const auto sk_other_info = CryptoCore::derive_session_key_hkdf(*secret_ab, salt, "other-info");
    require_true(sk_other_info.has_value(), "HKDF with custom info failed");
    require_true(!CryptoCore::constant_time_equals(*sk_a, *sk_other_info),
                 "Different HKDF info must produce different session keys");

    // 3. E2EE wrap_dek_e2ee / unwrap_dek_e2ee
    const SecureBytes original_dek = CryptoCore::generate_dek();
    const auto pkg = CryptoCore::wrap_dek_e2ee(original_dek, bob->public_key);
    require_true(pkg.has_value(), "wrap_dek_e2ee failed");

    const auto recovered_dek = CryptoCore::unwrap_dek_e2ee(*pkg, bob->private_key);
    require_true(recovered_dek.has_value(), "unwrap_dek_e2ee failed for legitimate recipient");
    require_true(CryptoCore::constant_time_equals(original_dek, *recovered_dek),
                 "Unwrapped DEK must match original DEK");

    // Second wrap must use fresh ephemeral key, salt, and nonce
    const auto pkg2 = CryptoCore::wrap_dek_e2ee(original_dek, bob->public_key);
    require_true(pkg2.has_value(), "Second wrap_dek_e2ee failed");
    require_true(pkg->sender_ephemeral_pub != pkg2->sender_ephemeral_pub,
                 "Each E2EE wrap must use a fresh ephemeral keypair");
    require_true(pkg->kdf_salt != pkg2->kdf_salt, "Each E2EE wrap must use a fresh HKDF salt");

    // 4. Negative tests for E2EE unwrap
    require_true(!CryptoCore::unwrap_dek_e2ee(*pkg, eve->private_key).has_value(),
                 "Unwrap with wrong private key must fail");
    require_true(!CryptoCore::unwrap_dek_e2ee(*pkg, bob->private_key, "wrong-info").has_value(),
                 "Unwrap with mismatched HKDF info must fail");

    {
        auto bad = *pkg;
        bad.wrapped_dek.ciphertext[0] ^= 0x01U;
        require_true(!CryptoCore::unwrap_dek_e2ee(bad, bob->private_key).has_value(),
                     "Tampered wrapped_dek ciphertext must fail unwrap");
    }
    {
        auto bad = *pkg;
        bad.wrapped_dek.tag[0] ^= 0x01U;
        require_true(!CryptoCore::unwrap_dek_e2ee(bad, bob->private_key).has_value(),
                     "Tampered wrapped_dek tag must fail unwrap");
    }
    {
        auto bad = *pkg;
        bad.kdf_salt[0] ^= 0x01U;
        require_true(!CryptoCore::unwrap_dek_e2ee(bad, bob->private_key).has_value(),
                     "Tampered kdf_salt must fail unwrap");
    }
    {
        auto bad = *pkg;
        bad.sender_ephemeral_pub[0] ^= 0x01U;
        require_true(!CryptoCore::unwrap_dek_e2ee(bad, bob->private_key).has_value(),
                     "Tampered sender_ephemeral_pub must fail unwrap");
    }
}

void test_memory_zeroization_constant_time_hash_and_base64() {
    // 1. SecureBytes::zeroize() & SecureBytes::clear()
    SecureBytes sensitive(32);
    for (std::size_t i = 0; i < sensitive.size(); ++i) {
        sensitive[i] = static_cast<std::uint8_t>(i + 1U);
    }
    sensitive.zeroize();
    for (std::size_t i = 0; i < sensitive.size(); ++i) {
        require_true(sensitive[i] == 0x00U, "SecureBytes::zeroize() must zero every byte");
    }

    for (std::size_t i = 0; i < sensitive.size(); ++i) {
        sensitive[i] = 0xAAU;
    }
    sensitive.clear();
    require_true(sensitive.empty() && sensitive.size() == 0,
                 "SecureBytes::clear() must release and empty buffer");

    // 2. CryptoCore::secure_zero() on raw buffer
    std::array<std::uint8_t, 64> raw_buf{};
    raw_buf.fill(0x5CU);
    CryptoCore::secure_zero(raw_buf.data(), raw_buf.size());
    for (std::uint8_t b : raw_buf) {
        require_true(b == 0x00U, "CryptoCore::secure_zero() must zero every byte");
    }

    // 3. constant_time_equals
    require_true(CryptoCore::constant_time_equals("abcdef", "abcdef"),
                 "constant_time_equals failed on equal strings");
    require_true(!CryptoCore::constant_time_equals("abcdef", "abcdeg"),
                 "constant_time_equals must detect single-byte difference");
    require_true(!CryptoCore::constant_time_equals("abc", "abcd"),
                 "constant_time_equals must detect length mismatch");
    require_true(CryptoCore::constant_time_equals("", ""),
                 "constant_time_equals should return true for two empty inputs");

    // 4. SHA-256 standard vectors (NIST FIPS 180-4)
    require_true(
        CryptoCore::sha256_hex("") ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  // gitleaks:allow
        "SHA-256 empty string mismatch");
    require_true(
        CryptoCore::sha256_hex("abc") ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",  // gitleaks:allow
        "SHA-256('abc') mismatch");

    // 5. Base64 (RFC 4648)
    require_true(CryptoCore::base64_encode(Bytes{}).empty(), "Base64 empty encode mismatch");
    require_true(CryptoCore::base64_encode(to_bytes("f")) == "Zg==", "Base64('f') mismatch");
    require_true(CryptoCore::base64_encode(to_bytes("fo")) == "Zm8=", "Base64('fo') mismatch");
    require_true(CryptoCore::base64_encode(to_bytes("foo")) == "Zm9v", "Base64('foo') mismatch");
    require_true(CryptoCore::base64_encode(to_bytes("foobar")) == "Zm9vYmFy",
                 "Base64('foobar') mismatch");

    const Bytes special = {0xFB, 0xFF, 0xBF, 0x00, 0x10};
    const std::string b64 = CryptoCore::base64_encode(special);
    require_true(b64.find('+') != std::string::npos || b64.find('/') != std::string::npos,
                 "Standard Base64 should emit '+' or '/' for special bytes");
    const auto b64_dec = CryptoCore::base64_decode(b64);
    require_true(b64_dec.has_value() && *b64_dec == special, "Base64 roundtrip mismatch");
    require_true(!CryptoCore::base64_decode("invalid!").has_value(),
                 "Invalid Base64 characters must be rejected");
    require_true(!CryptoCore::base64_decode("Zm8").has_value(),
                 "Unpadded standard Base64 must be rejected");

    // 6. Base64URL (no '=' padding, safe for #key=<base64url>)
    const std::string b64url = CryptoCore::base64url_encode(special);
    require_true(b64url.find('=') == std::string::npos,
                 "Base64URL must not include '=' padding");
    require_true(b64url.find('+') == std::string::npos && b64url.find('/') == std::string::npos,
                 "Base64URL must not contain '+' or '/'");
    const auto b64url_dec = CryptoCore::base64url_decode(b64url);
    require_true(b64url_dec.has_value() && *b64url_dec == special,
                 "Base64URL roundtrip mismatch");

    const SecureBytes dek = CryptoCore::generate_dek();
    const std::string dek_url = CryptoCore::base64url_encode(dek.data(), dek.size());
    require_true(dek_url.size() == 43 && dek_url.find('=') == std::string::npos,
                 "32-byte DEK in unpadded Base64URL must be 43 chars");
    const auto dek_dec = CryptoCore::base64url_decode(dek_url);
    require_true(dek_dec.has_value() &&
                     CryptoCore::constant_time_equals(dek.data(),
                                                      dek.size(),
                                                      dek_dec->data(),
                                                      dek_dec->size()),
                 "Base64URL DEK roundtrip mismatch");
    require_true(!CryptoCore::base64url_decode("abc+def").has_value(),
                 "Base64URL must reject '+'");
    require_true(!CryptoCore::base64url_decode("A").has_value(),
                 "Base64URL must reject invalid length mod 4 == 1");

    // 7. Secure Base64 / Base64URL decoding directly into SecureBytes
    const auto b64_sec_empty = CryptoCore::base64_decode_secure("");
    require_true(b64_sec_empty.has_value() && b64_sec_empty->empty(),
                 "base64_decode_secure('') must return empty SecureBytes");

    const std::string dek_b64 = CryptoCore::base64_encode(dek.data(), dek.size());
    auto dek_b64_sec = CryptoCore::base64_decode_secure(dek_b64);
    require_true(dek_b64_sec.has_value() && dek_b64_sec->size() == AES_KEY_SIZE &&
                     CryptoCore::constant_time_equals(dek, *dek_b64_sec),
                 "base64_decode_secure DEK roundtrip mismatch");
    dek_b64_sec->clear();
    require_true(dek_b64_sec->empty(), "base64_decode_secure buffer clear failed");

    require_true(!CryptoCore::base64_decode_secure("AAAA!AAA").has_value(),
                 "base64_decode_secure must reject invalid characters");
    require_true(!CryptoCore::base64_decode_secure("Zm8").has_value(),
                 "base64_decode_secure must reject missing '=' padding");

    const auto b64url_sec_empty = CryptoCore::base64url_decode_secure("");
    require_true(b64url_sec_empty.has_value() && b64url_sec_empty->empty(),
                 "base64url_decode_secure('') must return empty SecureBytes");

    auto dek_url_sec = CryptoCore::base64url_decode_secure(dek_url);
    require_true(dek_url_sec.has_value() && dek_url_sec->size() == AES_KEY_SIZE &&
                     CryptoCore::constant_time_equals(dek, *dek_url_sec),
                 "base64url_decode_secure DEK roundtrip mismatch");
    dek_url_sec->zeroize();
    for (std::size_t i = 0; i < dek_url_sec->size(); ++i) {
        require_true((*dek_url_sec)[i] == 0x00U,
                     "base64url_decode_secure buffer zeroize failed");
    }
    dek_url_sec->clear();
    require_true(dek_url_sec->empty() && dek_url_sec->size() == 0,
                 "base64url_decode_secure buffer clear failed");

    require_true(!CryptoCore::base64url_decode_secure("abc+def").has_value(),
                 "base64url_decode_secure must reject '+'");
    require_true(!CryptoCore::base64url_decode_secure("abc/def").has_value(),
                 "base64url_decode_secure must reject '/'");
    require_true(!CryptoCore::base64url_decode_secure("A").has_value(),
                 "base64url_decode_secure must reject length mod 4 == 1");
}

}  // namespace

int main() {
    try {
        test_aes_gcm_roundtrip_and_nonce_uniqueness();
        test_aes_gcm_negative_cases();
        test_payload_pack_and_unpack();
        test_file_encryption_and_decryption();
        test_e2ee_x25519_hkdf_and_dek_wrapping();
        test_memory_zeroization_constant_time_hash_and_base64();
        std::cout << "[PASS] crypto_core_tests passed.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] Unhandled exception: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "[FAIL] Unknown unhandled exception.\n";
        return 1;
    }
}
