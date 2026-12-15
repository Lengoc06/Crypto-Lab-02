#pragma once

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <filesystem>
#include <stdexcept>

namespace crypto_lab02 {

class LocalFileLock {
public:
    explicit LocalFileLock(const std::filesystem::path& path) {
        fd_ = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd_ < 0) {
            throw std::runtime_error("Could not open local data lock");
        }
        if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
            ::close(fd_);
            throw std::runtime_error("Local data is already in use");
        }
    }
    ~LocalFileLock() { ::close(fd_); }
    LocalFileLock(const LocalFileLock&) = delete;
    LocalFileLock& operator=(const LocalFileLock&) = delete;

private:
    int fd_;
};

}  // namespace crypto_lab02
