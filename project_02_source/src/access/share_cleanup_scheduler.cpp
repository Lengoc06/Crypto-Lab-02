#include "access/share_cleanup_scheduler.hpp"

#include <utility>

namespace crypto_lab02::access {

ShareCleanupScheduler::ShareCleanupScheduler(AccessManager& manager,
                                             std::chrono::milliseconds interval,
                                             CleanupCallback on_cleanup)
    : manager_(manager),
      interval_(interval < std::chrono::milliseconds(1)
                    ? std::chrono::milliseconds(1)
                    : interval),
      on_cleanup_(std::move(on_cleanup)) {}

ShareCleanupScheduler::~ShareCleanupScheduler() noexcept {
    stop();
}

void ShareCleanupScheduler::start() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_) {
        return;
    }
    stop_requested_ = false;
    running_ = true;
    worker_ = std::thread(&ShareCleanupScheduler::run_loop, this);
}

void ShareCleanupScheduler::stop() noexcept {
    std::thread to_join;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_ && !worker_.joinable()) {
            return;
        }
        stop_requested_ = true;
        cv_.notify_all();
        to_join = std::move(worker_);
        running_ = false;
    }

    if (to_join.joinable()) {
        to_join.join();
    }
}

bool ShareCleanupScheduler::is_running() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return running_;
}

std::size_t ShareCleanupScheduler::run_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return run_count_;
}

void ShareCleanupScheduler::run_loop() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (!stop_requested_) {
        cv_.wait_for(lock, interval_, [this] { return stop_requested_; });
        if (stop_requested_) {
            break;
        }

        lock.unlock();
        const CleanupStats stats = manager_.cleanup_expired();
        lock.lock();
        ++run_count_;
        CleanupCallback callback = on_cleanup_;
        if (stop_requested_) {
            break;
        }
        lock.unlock();

        if (callback) {
            callback(stats);
        }

        lock.lock();
    }
}

}  // namespace crypto_lab02::access
