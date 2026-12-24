#include "client/files.hpp"

#include <unistd.h>

#include <cerrno>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace crypto_lab02::client {
namespace fs = std::filesystem;

crypto::Bytes read_binary(const fs::path& path, std::size_t limit) {
    if (!fs::is_regular_file(path)) {
        throw std::runtime_error("Expected an existing regular file");
    }
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    if (size < 0 || static_cast<std::uintmax_t>(size) > limit) {
        throw std::runtime_error("Could not read the file, or it exceeds the size limit");
    }
    input.seekg(0);
    crypto::Bytes bytes(static_cast<std::size_t>(size));
    if (!bytes.empty() && !input.read(reinterpret_cast<char*>(bytes.data()), size)) {
        crypto::CryptoCore::secure_zero(bytes.data(), bytes.size());
        throw std::runtime_error("Could not read the file");
    }
    return bytes;
}

void write_private(const fs::path& path, const std::uint8_t* data, std::size_t size, bool replace) {
    std::string pattern = path.string() + ".tmp.XXXXXX";
    int fd = ::mkstemp(pattern.data());
    if (fd < 0) {
        throw std::runtime_error("Could not create temporary output");
    }
    try {
        while (size != 0) {
            const auto written = ::write(fd, data, size);
            if (written < 0 && errno == EINTR) {
                continue;
            }
            if (written <= 0) {
                throw std::runtime_error("Could not write output");
            }
            data += written;
            size -= static_cast<std::size_t>(written);
        }
        if (::fsync(fd) != 0) {
            throw std::runtime_error("Could not sync output");
        }
        const int result = ::close(fd);
        fd = -1;
        if (result != 0) {
            throw std::runtime_error("Could not close output");
        }

        if (replace) {
            fs::rename(pattern, path);
        } else {
            // Link the completed file into place without overwriting an existing destination.
            fs::create_hard_link(pattern, path);
            std::error_code ignored;
            fs::remove(pattern, ignored);
        }
    } catch (...) {
        if (fd >= 0) {
            ::close(fd);
        }
        std::error_code ignored;
        fs::remove(pattern, ignored);
        throw;
    }
}

}  // namespace crypto_lab02::client
