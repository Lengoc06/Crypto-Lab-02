#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace crypto_lab02::db {

class Database {
public:
    explicit Database(const std::filesystem::path& path);

    sqlite3* handle() const { return handle_.get(); }
    std::mutex& mutex() { return mutex_; }

private:
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> handle_{nullptr, &sqlite3_close};
    std::mutex mutex_;
};

class Statement {
public:
    Statement(sqlite3* db, const char* sql);

    void bind(int index, std::string_view value);
    void bind(int index, std::int64_t value);
    void bind(int index, std::nullopt_t);
    bool next();
    void run();
    std::string text(int column) const;
    std::optional<std::string> optional_text(int column) const;
    std::int64_t integer(int column) const;
    std::optional<std::int64_t> optional_integer(int column) const;

private:
    void check(int result) const;
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> statement_{nullptr, &sqlite3_finalize};
    sqlite3* db_;
};

}  // namespace crypto_lab02::db
