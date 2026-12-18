#include "server/note_store.hpp"

#include "access/token_utils.hpp"

#include <fstream>
#include <stdexcept>
#include <utility>

namespace crypto_lab02::server {
namespace {

using crypto::CryptoCore;
namespace fs = std::filesystem;

Note read_note(const db::Statement& row) {
    return {row.text(0), row.text(1), row.text(2), row.integer(3), row.integer(4), row.text(5)};
}

bool is_note_id(const std::string& id) {
    if (id.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < id.size(); ++i) {
        const char ch = id[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (ch != '-') return false;
        } else if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
            return false;
        }
    }
    return true;
}

}  // namespace

NoteStore::NoteStore(db::Database& db, fs::path directory)
    : db_(db), directory_(std::move(directory)) {
    fs::create_directories(directory_);
    recover_files();
}

std::string NoteStore::create(std::string_view owner_id, std::string_view filename,
                              const crypto::Bytes& encrypted, std::int64_t now) {
    const auto id = access::OpenSslTokenProvider{}.generate_uuid_v4();
    const auto payload = CryptoCore::unpack_payload(encrypted);
    if (!id || !payload || encrypted.size() > MAX_PAYLOAD_BYTES) {
        throw std::invalid_argument("Invalid encrypted note");
    }

    const auto final_path = directory_ / (*id + ".enc");
    const auto part_path = directory_ / (*id + ".part");
    const auto digest = CryptoCore::sha256_hex(encrypted);
    const std::lock_guard lock(db_.mutex());
    bool inserted = false;
    try {
        if (fs::exists(final_path)) {
            throw std::runtime_error("Generated note ID already exists");
        }
        std::ofstream file(part_path, std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char*>(encrypted.data()),
                   static_cast<std::streamsize>(encrypted.size()));
        file.close();
        if (!file) {
            throw std::runtime_error("Could not write encrypted note");
        }
        db::Statement insert(db_.handle(),
            "INSERT INTO notes(id,owner_id,original_filename,file_size_bytes,storage_path,"
            "ciphertext_sha256,iv_b64,auth_tag_b64,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)");
        insert.bind(1, *id);
        insert.bind(2, owner_id);
        insert.bind(3, filename);
        insert.bind(4, static_cast<std::int64_t>(encrypted.size()));
        insert.bind(5, final_path.filename().string());
        insert.bind(6, digest);
        insert.bind(7, CryptoCore::base64_encode(payload->nonce.data(), payload->nonce.size()));
        insert.bind(8, CryptoCore::base64_encode(payload->tag.data(), payload->tag.size()));
        insert.bind(9, now);
        insert.bind(10, now);
        insert.run();
        inserted = true;
        fs::rename(part_path, final_path);
    } catch (...) {
        if (inserted) {
            // If rollback itself fails, keep the staged ciphertext for startup recovery.
            db::Statement rollback(db_.handle(), "DELETE FROM notes WHERE id=?");
            rollback.bind(1, *id);
            rollback.run();
        }
        std::error_code ignored;
        fs::remove(part_path, ignored);
        throw;
    }
    return *id;
}

std::optional<Note> NoteStore::find_locked(std::string_view id) {
    db::Statement query(db_.handle(),
        "SELECT id,owner_id,original_filename,created_at,file_size_bytes,ciphertext_sha256 "
        "FROM notes WHERE id=?");
    query.bind(1, id);
    if (query.next()) {
        return read_note(query);
    }
    return std::nullopt;
}

std::optional<Note> NoteStore::find(std::string_view id) {
    const std::lock_guard lock(db_.mutex());
    return find_locked(id);
}

std::vector<Note> NoteStore::list(std::string_view owner_id) {
    const std::lock_guard lock(db_.mutex());
    db::Statement query(db_.handle(),
        "SELECT id,owner_id,original_filename,created_at,file_size_bytes,ciphertext_sha256 "
        "FROM notes WHERE owner_id=? ORDER BY created_at,id");
    query.bind(1, owner_id);
    std::vector<Note> notes;
    while (query.next()) {
        notes.push_back(read_note(query));
    }
    return notes;
}

std::optional<crypto::Bytes> NoteStore::read(std::string_view id) {
    const std::lock_guard lock(db_.mutex());
    const auto note = find_locked(id);
    if (!note) {
        return std::nullopt;
    }
    if (!is_note_id(note->id) || note->size < 0 ||
        note->size > static_cast<std::int64_t>(MAX_PAYLOAD_BYTES)) {
        throw std::runtime_error("Invalid stored note metadata");
    }

    std::ifstream file(directory_ / (note->id + ".enc"), std::ios::binary);
    crypto::Bytes encrypted(static_cast<std::size_t>(note->size));
    if (!file.read(reinterpret_cast<char*>(encrypted.data()), note->size) ||
        file.peek() != std::char_traits<char>::eof() ||
        CryptoCore::sha256_hex(encrypted) != note->digest) {
        throw std::runtime_error("Stored ciphertext could not be verified");
    }
    return encrypted;
}

bool NoteStore::erase(std::string_view id, std::string_view owner_id) {
    const std::lock_guard lock(db_.mutex());
    const auto note = find_locked(id);
    if (!note || note->owner_id != owner_id || !is_note_id(note->id)) {
        return false;
    }
    const auto final_path = directory_ / (note->id + ".enc");
    const auto trash_path = directory_ / (note->id + ".deleting");
    const bool has_file = fs::exists(final_path);
    if (has_file) {
        fs::rename(final_path, trash_path);
    }
    try {
        db::Statement remove(db_.handle(), "DELETE FROM notes WHERE id=? AND owner_id=?");
        remove.bind(1, note->id);
        remove.bind(2, owner_id);
        remove.run();
    } catch (...) {
        if (has_file) {
            fs::rename(trash_path, final_path);
        }
        throw;
    }
    // An interrupted delete is completed by recover_files on restart.
    std::error_code ignored;
    fs::remove(trash_path, ignored);
    return true;
}

void NoteStore::recover_files() {
    const std::lock_guard lock(db_.mutex());
    for (const auto& file : fs::directory_iterator(directory_)) {
        const auto id = file.path().stem().string();
        if (!is_note_id(id)) {
            continue;
        }
        const auto extension = file.path().extension();
        if (extension == ".part" || extension == ".deleting") {
            const auto ciphertext = directory_ / (id + ".enc");
            if (find_locked(id) && !fs::exists(ciphertext)) {
                fs::rename(file.path(), ciphertext);
            } else {
                fs::remove(file.path());
            }
        }
    }
}

}  // namespace crypto_lab02::server
