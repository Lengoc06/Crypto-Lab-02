#include "server/application.hpp"
#include "http.hpp"

#include <algorithm>

namespace crypto_lab02::server {
namespace {

bool valid_filename(std::string_view name) {
    return !name.empty() && name.size() <= 255 && name != "." && name != ".." &&
           std::none_of(name.begin(), name.end(), [](unsigned char ch) {
               return ch < 32 || ch == 127 || ch == '/' || ch == '\\';
           });
}

}  // namespace

void Application::register_note_routes() {
    http_.Post("/api/v1/notes", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        const auto input = read_json(req);
        const auto& filename = input.at("filename").template get_ref<const std::string&>();
        const auto& payload = input.at("encrypted_payload_b64").template get_ref<const std::string&>();
        if (!valid_filename(filename)) {
            throw HttpError(400, "Invalid filename");
        }
        if (payload.size() > 4 * ((MAX_PAYLOAD_BYTES + 2) / 3)) {
            throw HttpError(413, "Encrypted note is too large");
        }
        const auto encrypted = crypto::CryptoCore::base64_decode(payload);
        if (!encrypted || encrypted->size() < crypto::AES_GCM_NONCE_SIZE + crypto::AES_GCM_TAG_SIZE) {
            throw HttpError(400, "Invalid encrypted payload");
        }
        if (encrypted->size() > MAX_PAYLOAD_BYTES) {
            throw HttpError(413, "Encrypted note is too large");
        }
        const auto note_id = notes_.create(actor.user_id, filename, *encrypted, clock_());
        reply(res, 201, {{"note_id", note_id}});
    });

    http_.Get("/api/v1/notes", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        Json result = Json::array();
        for (const auto& note : notes_.list(actor.user_id)) {
            result.push_back({{"note_id", note.id}, {"filename", note.filename},
                              {"created_at", note.created_at}});
        }
        reply(res, 200, result);
    });

    http_.Get(R"(/api/v1/notes/([^/]+))", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        const auto note = notes_.find(req.matches[1].str());
        if (!note) {
            throw HttpError(404, "Note not found");
        }
        if (shares_.authorize_note_owner(actor, note->owner_id) != access::AccessStatus::Ok) {
            throw HttpError(403, "Only the owner can access this note");
        }
        const auto encrypted = notes_.read(note->id);
        if (!encrypted) {
            throw HttpError(404, "Note not found");
        }
        reply(res, 200, {{"filename", note->filename},
                         {"encrypted_payload_b64", crypto::CryptoCore::base64_encode(*encrypted)}});
    });

    http_.Delete(R"(/api/v1/notes/([^/]+))", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        const auto note = notes_.find(req.matches[1].str());
        if (!note) {
            throw HttpError(404, "Note not found");
        }
        if (shares_.authorize_note_owner(actor, note->owner_id) != access::AccessStatus::Ok) {
            throw HttpError(403, "Only the owner can delete this note");
        }
        if (!notes_.erase(note->id, actor.user_id)) {
            throw HttpError(404, "Note not found");
        }
        res.status = 204;
    });
}

}  // namespace crypto_lab02::server
