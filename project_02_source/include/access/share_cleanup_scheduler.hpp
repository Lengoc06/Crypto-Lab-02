#pragma once

#include "access/access_manager.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <thread>

namespace crypto_lab02::access {

class ShareCleanupScheduler {
public:
    using CleanupCallback = std::function<void(const CleanupStats&)>;

    explicit ShareCleanupScheduler(
        AccessManager& manager,
        std::chrono::milliseconds interval = std::chrono::seconds(DEFAULT_CLEANUP_INTERVAL_SECONDS),
        CleanupCallback on_cleanup = nullptr);

    ShareCleanupScheduler(const ShareCleanupScheduler&) = delete;
    ShareCleanupScheduler& operator=(const ShareCleanupScheduler&) = delete;
    ShareCleanupScheduler(ShareCleanupScheduler&&) = delete;
    ShareCleanupScheduler& operator=(ShareCleanupScheduler&&) = delete;

    ~ShareCleanupScheduler() noexcept;

    void start();
    void stop() noexcept;

    bool is_running() const;
    std::size_t run_count() const;

private:
    void run_loop();

    AccessManager& manager_;
    std::chrono::milliseconds interval_;
    CleanupCallback on_cleanup_;

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::thread worker_;
    bool running_ = false;
    bool stop_requested_ = false;
    std::size_t run_count_ = 0;
};

}  // namespace crypto_lab02::access
