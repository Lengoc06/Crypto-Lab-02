#include "crypto/CryptoCore.h"
#include "crypto/password_kdf.hpp"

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

Bytes hex_to_bytes(std::string_view hex) {
    require_true((hex.size() % 2) == 0, "Hex string length must be even");
    auto nibble = [](char ch) -> std::uint8_t {
        if (ch >= '0' && ch <= '9') {
            return static_cast<std::uint8_t>(ch - '0');
        }
        if (ch >= 'a' && ch <= 'f') {
            return static_cast<std::uint8_t>(ch - 'a' + 10);
        }
        if (ch >= 'A' && ch <= 'F') {
            return static_cast<std::uint8_t>(ch - 'A' + 10);
        }
        require_true(false, "Invalid hex digit");
        return 0;
    };
    Bytes out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

void assert_single_file_in_dir(const std::filesystem::path& dir,
                               const std::filesystem::path& expected_only_file,
                               const std::string& reason) {
    std::vector<std::filesystem::path> entries;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        entries.push_back(entry.path());
    }
    require_true(entries.size() == 1 && entries[0] == expected_only_file, reason);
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

    // 6. File roundtrip with AAD + negative AAD tests (missing / wrong AAD)
    const Bytes file_aad = to_bytes("note-context:v1:sample.pdf");
    const auto aad_dir = tmp.path() / "file_aad_verify";
    std::filesystem::create_directories(aad_dir, mkdir_ec);
    require_true(!mkdir_ec, "Failed to create AAD test directory");
    const auto aad_enc_path = aad_dir / "with_aad.enc";
    const auto aad_out_ok = tmp.path() / "with_aad_out.pdf";
    const auto aad_out_bad = aad_dir / "with_aad_should_not_exist.pdf";

    require_true(CryptoCore::encrypt_file(plain_path, aad_enc_path, dek, file_aad),
                 "encrypt_file with AAD failed");
    require_true(CryptoCore::decrypt_file(aad_enc_path, aad_out_ok, dek, file_aad),
                 "decrypt_file with matching AAD failed");
    require_true(read_binary_file(aad_out_ok) == binary_data,
                 "decrypt_file with AAD content mismatch");

    require_true(!CryptoCore::decrypt_file(aad_enc_path, aad_out_bad, dek, {}),
                 "decrypt_file must fail when required AAD is missing");
    require_true(!std::filesystem::exists(aad_out_bad),
                 "Missing AAD failure must not create output file");
    assert_single_file_in_dir(aad_dir, aad_enc_path,
                              "Missing AAD failure must leave zero .tmp files");

    require_true(!CryptoCore::decrypt_file(aad_enc_path, aad_out_bad, dek, to_bytes("wrong-aad")),
                 "decrypt_file must fail when AAD mismatches");
    assert_single_file_in_dir(aad_dir, aad_enc_path,
                              "Wrong AAD failure must leave zero .tmp files");

    // 7. Tamper 1 byte in Nonce (first 12B), Auth Tag (last 16B), and appended trailing byte
    auto verify_tampered_enc_rejected = [&](const std::string& subdir_name,
                                            const Bytes& mutated_bytes,
                                            const std::string& label) {
        const auto sub = tmp.path() / subdir_name;
        std::error_code sub_ec;
        std::filesystem::create_directories(sub, sub_ec);
        require_true(!sub_ec, "Failed to create tamper subdir: " + label);
        const auto bad_enc = sub / "bad.enc";
        const auto bad_out = sub / "out.bin";
        write_binary_file(bad_enc, mutated_bytes);
        require_true(!CryptoCore::decrypt_file(bad_enc, bad_out, dek),
                     "decrypt_file must reject " + label);
        require_true(!std::filesystem::exists(bad_out),
                     "Verify-before-write must not create output for " + label);
        assert_single_file_in_dir(sub, bad_enc,
                                  "Verify-before-write must leave zero .tmp files for " + label);
    };

    {
        Bytes bad_nonce = enc_bytes;
        bad_nonce[0] ^= 0x01U;
        verify_tampered_enc_rejected("tamper_nonce", bad_nonce, "tampered 12B nonce");
    }
    {
        Bytes bad_tag = enc_bytes;
        bad_tag[bad_tag.size() - 1] ^= 0x01U;
        verify_tampered_enc_rejected("tamper_tag", bad_tag, "tampered 16B auth tag");
    }
    {
        Bytes extra_tail = enc_bytes;
        extra_tail.push_back(0x42U);
        verify_tampered_enc_rejected("tamper_append", extra_tail, "appended garbage byte");
    }

    // 8. Cross-note substitution: decrypting note B (.enc) with note A's DEK must fail
    const SecureBytes dek_b = CryptoCore::generate_dek();
    const auto note_b_plain = tmp.path() / "note_b.bin";
    const auto note_b_enc = tmp.path() / "note_b.enc";
    const auto cross_out = tmp.path() / "cross_should_not_exist.bin";
    write_binary_file(note_b_plain, to_bytes("Note B separate confidential data"));
    require_true(CryptoCore::encrypt_file(note_b_plain, note_b_enc, dek_b),
                 "encrypt_file for note B failed");
    require_true(!CryptoCore::decrypt_file(note_b_enc, cross_out, dek),
                 "Decrypting note B with note A's DEK must fail");
    require_true(!std::filesystem::exists(cross_out),
                 "Cross-note decryption failure must not create output file");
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
        bad.wrapped_dek.nonce[0] ^= 0x01U;
        require_true(!CryptoCore::unwrap_dek_e2ee(bad, bob->private_key).has_value(),
                     "Tampered wrapped_dek nonce must fail unwrap");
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

void test_password_kdf_scrypt() {
    const Bytes salt = CryptoCore::random_bytes(crypto_lab02::crypto::PASSWORD_SALT_SIZE);
    const SecureBytes key1 =
        crypto_lab02::crypto::derive_password_key("StrongPassphrase!2026", salt);
    const SecureBytes key2 =
        crypto_lab02::crypto::derive_password_key("StrongPassphrase!2026", salt);
    require_true(key1.size() == AES_KEY_SIZE && key2.size() == AES_KEY_SIZE,
                 "scrypt derived key must be 32 bytes");
    require_true(CryptoCore::constant_time_equals(key1, key2),
                 "scrypt with identical password and salt must be deterministic");

    const SecureBytes diff_pw =
        crypto_lab02::crypto::derive_password_key("StrongPassphrase!2027", salt);
    require_true(!CryptoCore::constant_time_equals(key1, diff_pw),
                 "Changing 1 byte in password must produce different scrypt key");

    Bytes diff_salt = salt;
    diff_salt[0] ^= 0x01U;
    const SecureBytes diff_salt_key =
        crypto_lab02::crypto::derive_password_key("StrongPassphrase!2026", diff_salt);
    require_true(!CryptoCore::constant_time_equals(key1, diff_salt_key),
                 "Changing 1 byte in salt must produce different scrypt key");

    bool threw_short_salt = false;
    try {
        (void)crypto_lab02::crypto::derive_password_key("StrongPassphrase!2026", Bytes(15, 0x11U));
    } catch (const std::runtime_error&) {
        threw_short_salt = true;
    }
    require_true(threw_short_salt, "scrypt must reject salt with invalid length");
}

void test_rfc_kat_vectors() {
    // 1. RFC 7748 Section 6.1 — Official X25519 Test Vector
    const Bytes alice_priv_bytes = hex_to_bytes(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");  // gitleaks:allow
    const Bytes alice_pub_bytes = hex_to_bytes(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");  // gitleaks:allow
    const Bytes bob_priv_bytes = hex_to_bytes(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");  // gitleaks:allow
    const Bytes bob_pub_bytes = hex_to_bytes(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");  // gitleaks:allow
    const Bytes expected_shared = hex_to_bytes(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");  // gitleaks:allow

    const SecureBytes alice_priv(alice_priv_bytes);
    const SecureBytes bob_priv(bob_priv_bytes);
    std::array<std::uint8_t, X25519_KEY_SIZE> alice_pub{};
    std::array<std::uint8_t, X25519_KEY_SIZE> bob_pub{};
    std::copy(alice_pub_bytes.begin(), alice_pub_bytes.end(), alice_pub.begin());
    std::copy(bob_pub_bytes.begin(), bob_pub_bytes.end(), bob_pub.begin());

    const auto shared_ab = CryptoCore::compute_x25519_shared_secret(alice_priv, bob_pub);
    const auto shared_ba = CryptoCore::compute_x25519_shared_secret(bob_priv, alice_pub);
    require_true(shared_ab.has_value() && shared_ba.has_value(),
                 "RFC 7748 X25519 derivation failed");
    require_true(CryptoCore::constant_time_equals(shared_ab->data(),
                                                  shared_ab->size(),
                                                  expected_shared.data(),
                                                  expected_shared.size()),
                 "RFC 7748 X25519 Alice->Bob shared secret mismatch");
    require_true(CryptoCore::constant_time_equals(*shared_ab, *shared_ba),
                 "RFC 7748 X25519 shared secret symmetry mismatch");

    // 2. RFC 5869 Appendix A.1 — Official HKDF-SHA256 Test Case 1
    const SecureBytes ikm1(
        hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"));  // gitleaks:allow
    const Bytes salt1 = hex_to_bytes("000102030405060708090a0b0c");     // gitleaks:allow
    const Bytes info1_bytes = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9");     // gitleaks:allow
    const std::string info1(reinterpret_cast<const char*>(info1_bytes.data()), info1_bytes.size());
    const Bytes expected_okm1 = hex_to_bytes(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865");  // gitleaks:allow

    const auto okm1 = CryptoCore::derive_session_key_hkdf(ikm1, salt1, info1, 42);
    require_true(okm1.has_value() && okm1->size() == expected_okm1.size(),
                 "RFC 5869 A.1 HKDF-SHA256 derivation failed");
    require_true(CryptoCore::constant_time_equals(okm1->data(),
                                                  okm1->size(),
                                                  expected_okm1.data(),
                                                  expected_okm1.size()),
                 "RFC 5869 A.1 HKDF-SHA256 OKM mismatch");

    // 3. RFC 5869 Appendix A.3 — Zero-salt (32 zero bytes == HashLen zeros) Test Case 3
    const std::array<std::uint8_t, HKDF_SALT_SIZE> zero_salt{};
    const Bytes expected_okm3 = hex_to_bytes(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8");  // gitleaks:allow
    const auto okm3 = CryptoCore::derive_session_key_hkdf(ikm1, zero_salt, "", 42);
    require_true(okm3.has_value() && okm3->size() == expected_okm3.size(),
                 "RFC 5869 A.3 HKDF-SHA256 derivation failed");
    require_true(CryptoCore::constant_time_equals(okm3->data(),
                                                  okm3->size(),
                                                  expected_okm3.data(),
                                                  expected_okm3.size()),
                 "RFC 5869 A.3 HKDF-SHA256 OKM mismatch");
}

void test_e2ee_ephemeral_ephemeral_direct_file_encryption() {
    TempDirGuard tmp;

    auto alice_eph = CryptoCore::generate_x25519_keypair();
    auto bob_eph = CryptoCore::generate_x25519_keypair();
    auto eve_eph = CryptoCore::generate_x25519_keypair();
    require_true(alice_eph.has_value() && bob_eph.has_value() && eve_eph.has_value(),
                 "Ephemeral X25519 keypair generation failed");

    auto secret_a =
        CryptoCore::compute_x25519_shared_secret(alice_eph->private_key, bob_eph->public_key);
    auto secret_b =
        CryptoCore::compute_x25519_shared_secret(bob_eph->private_key, alice_eph->public_key);
    auto secret_eve =
        CryptoCore::compute_x25519_shared_secret(eve_eph->private_key, alice_eph->public_key);
    require_true(secret_a.has_value() && secret_b.has_value() && secret_eve.has_value(),
                 "Ephemeral-ephemeral X25519 shared secret failed");

    std::array<std::uint8_t, HKDF_SALT_SIZE> salt{};
    const Bytes rand_salt = CryptoCore::random_bytes(HKDF_SALT_SIZE);
    std::copy(rand_salt.begin(), rand_salt.end(), salt.begin());

    auto session_a = CryptoCore::derive_session_key_hkdf(*secret_a, salt);
    auto session_b = CryptoCore::derive_session_key_hkdf(*secret_b, salt);
    auto session_eve = CryptoCore::derive_session_key_hkdf(*secret_eve, salt);
    require_true(session_a.has_value() && session_b.has_value() && session_eve.has_value(),
                 "Ephemeral-ephemeral HKDF derivation failed");
    require_true(CryptoCore::constant_time_equals(*session_a, *session_b),
                 "Alice and Bob ephemeral session keys must match");

    Bytes payload_data = to_bytes("%PDF-1.7");
    payload_data.push_back(0x00U);
    payload_data.push_back(0xFFU);
    payload_data.push_back(0x00U);
    const Bytes note_txt = to_bytes("Ephemeral-Ephemeral E2EE direct note");
    payload_data.insert(payload_data.end(), note_txt.begin(), note_txt.end());
    const Bytes tail = CryptoCore::random_bytes(4096);
    payload_data.insert(payload_data.end(), tail.begin(), tail.end());

    const auto in_file = tmp.path() / "direct_e2ee.pdf";
    const auto enc_file = tmp.path() / "direct_e2ee.enc";
    const auto bob_out = tmp.path() / "bob_out.pdf";
    const auto eve_out = tmp.path() / "eve_out.pdf";
    write_binary_file(in_file, payload_data);

    require_true(CryptoCore::encrypt_file(in_file, enc_file, *session_a),
                 "Alice direct E2EE encrypt_file failed");
    require_true(CryptoCore::decrypt_file(enc_file, bob_out, *session_b),
                 "Bob direct E2EE decrypt_file failed");
    require_true(read_binary_file(bob_out) == payload_data,
                 "Bob decrypted direct E2EE file mismatch");

    require_true(!CryptoCore::decrypt_file(enc_file, eve_out, *session_eve),
                 "Eve must fail decrypting direct E2EE file with wrong session key");
    require_true(!std::filesystem::exists(eve_out),
                 "Failed Eve decryption must not create output file");

    // Verify immediate session key zeroization and cleanup
    session_a->zeroize();
    session_b->zeroize();
    for (std::size_t i = 0; i < session_a->size(); ++i) {
        require_true((*session_a)[i] == 0x00U && (*session_b)[i] == 0x00U,
                     "Session keys must be zeroized to 0x00 after use");
    }
    session_a->clear();
    session_b->clear();
    secret_a->clear();
    secret_b->clear();
    require_true(session_a->empty() && session_b->empty(),
                 "Session keys must be empty after clear()");
}

void test_large_binary_file_streaming_5mb() {
    constexpr std::size_t kFiveMegabytes = 5U * 1024U * 1024U;
    std::filesystem::path temp_dir_path;

    {
        TempDirGuard tmp;
        temp_dir_path = tmp.path();

        const SecureBytes dek = CryptoCore::generate_dek();
        Bytes large_data(kFiveMegabytes);
        for (std::size_t i = 0; i < kFiveMegabytes; ++i) {
            large_data[i] = static_cast<std::uint8_t>((i * 131U + (i >> 8) + (i >> 16)) & 0xFFU);
        }
        // Inject explicit NUL and 0xFF binary markers at boundaries
        large_data[0] = 0x00U;
        large_data[1] = 0xFFU;
        large_data[65536] = 0x00U;
        large_data[kFiveMegabytes - 1] = 0x00U;

        const auto plain_path = tmp.path() / "large_5mb.bin";
        const auto enc_path = tmp.path() / "large_5mb.bin.enc";
        const auto dec_path = tmp.path() / "large_5mb_dec.bin";

        write_binary_file(plain_path, large_data);
        const auto orig_sha = CryptoCore::sha256_file_hex(plain_path);
        require_true(orig_sha.has_value() && orig_sha->size() == 64,
                     "Failed to compute SHA-256 of 5 MB original file");

        FileEncryptionMetadata meta{};
        require_true(CryptoCore::encrypt_file(plain_path, enc_path, dek, {}, &meta),
                     "Streaming encrypt_file failed for 5 MB binary file");

        const std::uintmax_t expected_enc_size =
            AES_GCM_NONCE_SIZE + kFiveMegabytes + AES_GCM_TAG_SIZE;
        require_true(std::filesystem::file_size(enc_path) == expected_enc_size &&
                         meta.encrypted_file_size == expected_enc_size,
                     "5 MB encrypted file size mismatch");

        const auto enc_sha = CryptoCore::sha256_file_hex(enc_path);
        require_true(enc_sha.has_value() && *enc_sha == meta.ciphertext_sha256,
                     "5 MB encrypted file SHA-256 metadata mismatch");

        require_true(CryptoCore::decrypt_file(enc_path, dec_path, dek),
                     "Streaming decrypt_file failed for 5 MB binary file");
        require_true(std::filesystem::file_size(dec_path) == kFiveMegabytes,
                     "5 MB decrypted file size mismatch");

        const auto dec_sha = CryptoCore::sha256_file_hex(dec_path);
        require_true(dec_sha.has_value() && *dec_sha == *orig_sha,
                     "5 MB decrypted file SHA-256 mismatch");
        require_true(read_binary_file(dec_path) == large_data,
                     "5 MB decrypted file content mismatch");

        // Bit-flip 1 byte inside the 5 MiB encrypted file and verify decryption fails cleanly
        {
            std::fstream tamper_stream(enc_path, std::ios::binary | std::ios::in | std::ios::out);
            require_true(tamper_stream.is_open(), "Failed to open 5 MB .enc file for tampering");
            const std::streamoff flip_offset =
                static_cast<std::streamoff>(AES_GCM_NONCE_SIZE + (kFiveMegabytes / 2));
            tamper_stream.seekg(flip_offset);
            char byte_val = 0;
            tamper_stream.read(&byte_val, 1);
            require_true(tamper_stream.good(), "Failed to read byte for 5 MB tamper test");
            byte_val = static_cast<char>(static_cast<unsigned char>(byte_val) ^ 0x01U);
            tamper_stream.seekp(flip_offset);
            tamper_stream.write(&byte_val, 1);
            tamper_stream.flush();
            require_true(tamper_stream.good(), "Failed to write flipped byte for 5 MB tamper test");
        }

        const auto tampered_out_path = tmp.path() / "large_5mb_tampered_out.bin";
        require_true(!CryptoCore::decrypt_file(enc_path, tampered_out_path, dek),
                     "decrypt_file must reject 1-bit tampered 5 MB .enc file");
        require_true(!std::filesystem::exists(tampered_out_path),
                     "Failed 5 MB decrypt_file must not leave corrupted output file");
    }

    require_true(!std::filesystem::exists(temp_dir_path),
                 "Temporary 5 MB test files were not cleaned up");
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
        test_password_kdf_scrypt();
        test_rfc_kat_vectors();
        test_e2ee_ephemeral_ephemeral_direct_file_encryption();
        test_large_binary_file_streaming_5mb();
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
