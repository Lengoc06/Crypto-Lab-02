#include "crypto/CryptoCore.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using crypto_lab02::crypto::CryptoCore;
using crypto_lab02::crypto::FileEncryptionMetadata;
using crypto_lab02::crypto::SecureBytes;

namespace {

struct TempDirGuard {
    fs::path path;
    explicit TempDirGuard(fs::path p) : path(std::move(p)) {
        fs::create_directories(path);
    }
    ~TempDirGuard() noexcept {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;
};

void write_random_binary_file(const fs::path& file_path, std::size_t total_bytes) {
    std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Cannot open output file: " + file_path.string());
    }
    constexpr std::size_t kChunk = 64 * 1024;
    std::size_t remaining = total_bytes;
    while (remaining > 0) {
        const std::size_t n = remaining < kChunk ? remaining : kChunk;
        const auto chunk = CryptoCore::random_bytes(n);
        out.write(reinterpret_cast<const char*>(chunk.data()),
                  static_cast<std::streamsize>(chunk.size()));
        if (!out) {
            throw std::runtime_error("Write failed: " + file_path.string());
        }
        remaining -= n;
    }
}

double ms_since(Clock::time_point start, Clock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

}  // namespace

int main() {
    constexpr int kRuns = 5;
    const std::vector<std::size_t> sizes_mib = {1, 5, 10};

    const auto tag = CryptoCore::sha256_hex(CryptoCore::random_bytes(16)).substr(0, 12);
    TempDirGuard tmp(fs::temp_directory_path() / ("crypto_lab02_bench_" + tag));

    const SecureBytes dek = CryptoCore::generate_dek();

    std::cout << "Crypto-Lab-02 File I/O Benchmark (average of " << kRuns << " runs, -O2)\n";
    std::cout << "-------------------------------------------------------------------------------------------\n";
    std::cout << std::left
              << std::setw(10) << "Size"
              << std::setw(26) << "1-Pass Single-Pass"
              << std::setw(26) << "2-Pass (Enc + SHA256)"
              << std::setw(26) << "Decrypt (2-Pass VBW)"
              << "Time Saved\n";
    std::cout << "-------------------------------------------------------------------------------------------\n";

    for (std::size_t mib : sizes_mib) {
        const std::size_t bytes = mib * 1024ULL * 1024ULL;
        const fs::path plain_path = tmp.path / ("input_" + std::to_string(mib) + "m.bin");
        const fs::path enc1_path = tmp.path / ("enc_1pass_" + std::to_string(mib) + "m.enc");
        const fs::path enc2_path = tmp.path / ("enc_2pass_" + std::to_string(mib) + "m.enc");
        const fs::path dec_path = tmp.path / ("dec_" + std::to_string(mib) + "m.bin");

        write_random_binary_file(plain_path, bytes);

        // Warm-up 1 run (not counted)
        FileEncryptionMetadata warm_meta;
        if (!CryptoCore::encrypt_file(plain_path, enc1_path, dek, {}, &warm_meta) ||
            !CryptoCore::decrypt_file(enc1_path, dec_path, dek)) {
            std::cerr << "Warm-up failed for " << mib << " MiB\n";
            return 1;
        }

        double sum_1pass_ms = 0.0;
        double sum_2pass_ms = 0.0;
        double sum_dec_ms = 0.0;

        for (int i = 0; i < kRuns; ++i) {
            // 1) Single-Pass encrypt_file + SHA-256 metadata
            FileEncryptionMetadata meta;
            auto t0 = Clock::now();
            const bool ok1 = CryptoCore::encrypt_file(plain_path, enc1_path, dek, {}, &meta);
            auto t1 = Clock::now();
            if (!ok1 || meta.ciphertext_sha256.size() != 64) {
                std::cerr << "1-pass encrypt_file failed\n";
                return 1;
            }
            sum_1pass_ms += ms_since(t0, t1);

            // 2) 2-Pass baseline: encrypt_file (no metadata) + separate sha256_file_hex
            auto t2 = Clock::now();
            const bool ok2 = CryptoCore::encrypt_file(plain_path, enc2_path, dek, {}, nullptr);
            const auto hash2 = CryptoCore::sha256_file_hex(enc2_path);
            auto t3 = Clock::now();
            if (!ok2 || !hash2 || hash2->size() != 64) {
                std::cerr << "2-pass encrypt + sha256 failed\n";
                return 1;
            }
            sum_2pass_ms += ms_since(t2, t3);

            // 3) 2-Pass Verify-Before-Write decrypt_file
            auto t4 = Clock::now();
            const bool ok3 = CryptoCore::decrypt_file(enc1_path, dec_path, dek);
            auto t5 = Clock::now();
            if (!ok3 || fs::file_size(dec_path) != bytes) {
                std::cerr << "decrypt_file failed\n";
                return 1;
            }
            sum_dec_ms += ms_since(t4, t5);
        }

        const double avg_1pass = sum_1pass_ms / kRuns;
        const double avg_2pass = sum_2pass_ms / kRuns;
        const double avg_dec = sum_dec_ms / kRuns;

        const double tp_1pass = static_cast<double>(mib) / (avg_1pass / 1000.0);
        const double tp_2pass = static_cast<double>(mib) / (avg_2pass / 1000.0);
        const double tp_dec = static_cast<double>(mib) / (avg_dec / 1000.0);
        const double saved_pct = ((avg_1pass - avg_2pass) / avg_2pass) * 100.0;

        std::ostringstream c1, c2, c3, c4;
        c1 << std::fixed << std::setprecision(2) << avg_1pass << " ms (" << tp_1pass << " MiB/s)";
        c2 << std::fixed << std::setprecision(2) << avg_2pass << " ms (" << tp_2pass << " MiB/s)";
        c3 << std::fixed << std::setprecision(2) << avg_dec << " ms (" << tp_dec << " MiB/s)";
        c4 << std::fixed << std::setprecision(1) << saved_pct << "%";

        std::cout << std::left
                  << std::setw(10) << (std::to_string(mib) + " MiB")
                  << std::setw(26) << c1.str()
                  << std::setw(26) << c2.str()
                  << std::setw(26) << c3.str()
                  << c4.str() << "\n";
    }

    // Envelope Encryption storage overhead calculation (N = 10 recipients, 10 MiB file)
    constexpr std::uint64_t kMaxNoteBytes = 10ULL * 1024ULL * 1024ULL;
    constexpr std::uint64_t kEncBytes = kMaxNoteBytes + 12 + 16;  // 10,485,788 B
    constexpr std::uint64_t kWrappedBin = 32 + 32 + 12 + 32 + 16; // 124 B
    constexpr std::uint64_t kWrappedB64 = 44 + 44 + 16 + 44 + 24; // 172 B
    constexpr std::uint64_t kRecipients = 10;
    const std::uint64_t naive_total = kRecipients * kEncBytes;
    const std::uint64_t envelope_total = kEncBytes + kRecipients * kWrappedB64;
    const double storage_saved_pct =
        (1.0 - static_cast<double>(envelope_total) / static_cast<double>(naive_total)) * 100.0;

    std::cout << "-------------------------------------------------------------------------------------------\n";
    std::cout << "Envelope Encryption (10 MiB file, N=" << kRecipients << " recipients):\n"
              << "  .enc size = " << kEncBytes << " B | WrappedDekPackage = "
              << kWrappedBin << " B binary / " << kWrappedB64 << " B Base64\n"
              << "  Naive re-encrypt = " << naive_total << " B | Envelope = " << envelope_total
              << " B | Saved = " << std::fixed << std::setprecision(2) << storage_saved_pct << "%\n";
    return 0;
}