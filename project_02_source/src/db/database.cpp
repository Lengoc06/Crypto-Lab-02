#include "db/database.hpp"
#include "db/schema.hpp"

#include <limits>
#include <stdexcept>

namespace crypto_lab02::db {

Database::Database(const std::filesystem::path& path) {
    sqlite3* raw = nullptr;
    const int result = sqlite3_open_v2(path.string().c_str(), &raw,
                                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    handle_.reset(raw);
    if (result != SQLITE_OK) {
        throw std::runtime_error("Could not open SQLite database");
    }

    std::string error;
    if (!init_database(raw, &error)) {
        throw std::runtime_error("Could not initialize SQLite database: " + error);
    }
}

Statement::Statement(sqlite3* db, const char* sql) : db_(db) {
    sqlite3_stmt* raw = nullptr;
    const int result = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    statement_.reset(raw);
    check(result);
}

void Statement::check(int result) const {
    if (result != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
}

void Statement::bind(int index, std::string_view value) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("SQLite parameter is too large");
    }
    check(sqlite3_bind_text(statement_.get(), index, value.empty() ? "" : value.data(),
                            static_cast<int>(value.size()), SQLITE_TRANSIENT));
}

void Statement::bind(int index, std::int64_t value) {
    check(sqlite3_bind_int64(statement_.get(), index, value));
}

void Statement::bind(int index, std::nullopt_t) {
    check(sqlite3_bind_null(statement_.get(), index));
}

bool Statement::next() {
    const int result = sqlite3_step(statement_.get());
    if (result == SQLITE_ROW) {
        return true;
    }
    if (result != SQLITE_DONE) {
        check(result);
    }
    return false;
}

void Statement::run() {
    if (next()) {
        throw std::logic_error("Expected a statement without result rows");
    }
}

std::string Statement::text(int column) const {
    const auto* value = sqlite3_column_text(statement_.get(), column);
    if (value == nullptr) {
        return {};
    }
    return {reinterpret_cast<const char*>(value),
            static_cast<std::size_t>(sqlite3_column_bytes(statement_.get(), column))};
}

std::optional<std::string> Statement::optional_text(int column) const {
    if (sqlite3_column_type(statement_.get(), column) == SQLITE_NULL) {
        return std::nullopt;
    }
    return text(column);
}

std::int64_t Statement::integer(int column) const {
    return sqlite3_column_int64(statement_.get(), column);
}

std::optional<std::int64_t> Statement::optional_integer(int column) const {
    if (sqlite3_column_type(statement_.get(), column) == SQLITE_NULL) {
        return std::nullopt;
    }
    return integer(column);
}

}  // namespace crypto_lab02::db
