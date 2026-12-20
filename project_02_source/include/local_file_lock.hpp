#pragma once

#include <filesystem>
#include <stdexcept>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace crypto_lab02 {

class LocalFileLock {
public:
    explicit LocalFileLock(const std::filesystem::path& path) {
#if defined(_WIN32)
        handle_ = ::CreateFileW(path.c_str(),
                                GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr,
                                OPEN_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL,
                                nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            throw std::runtime_error("Could not open local data lock");
        }
        OVERLAPPED overlapped{};
        if (::LockFileEx(handle_,
                         LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                         0,
                         1,
                         0,
                         &overlapped) == 0) {
            ::CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            throw std::runtime_error("Local data is already in use");
        }
#else
        fd_ = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd_ < 0) {
            throw std::runtime_error("Could not open local data lock");
        }
        if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
            ::close(fd_);
            throw std::runtime_error("Local data is already in use");
        }
#endif
    }

    ~LocalFileLock() noexcept {
#if defined(_WIN32)
        if (handle_ != INVALID_HANDLE_VALUE) {
            OVERLAPPED overlapped{};
            (void)::UnlockFileEx(handle_, 0, 1, 0, &overlapped);
            (void)::CloseHandle(handle_);
        }
#else
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
#endif
    }

    LocalFileLock(const LocalFileLock&) = delete;
    LocalFileLock& operator=(const LocalFileLock&) = delete;

private:
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

}  // namespace crypto_lab02
