#pragma once

#include "protocol.hpp"
#include "db/database.hpp"

#include <optional>
#include <vector>

namespace crypto_lab02::server {

struct Note {
    std::string id;
    std::string owner_id;
    std::string filename;
    std::int64_t created_at;
    std::int64_t size;
    std::string digest;
};

class NoteStore {
public:
    NoteStore(db::Database& db, std::filesystem::path directory);

    std::string create(std::string_view owner_id, std::string_view filename,
                       const crypto::Bytes& encrypted, std::int64_t now);
    std::optional<Note> find(std::string_view id);
    std::vector<Note> list(std::string_view owner_id);
    std::optional<crypto::Bytes> read(std::string_view id);
    bool erase(std::string_view id, std::string_view owner_id);

private:
    std::optional<Note> find_locked(std::string_view id);
    void recover_files();
    db::Database& db_;
    std::filesystem::path directory_;
};

}  // namespace crypto_lab02::server
