#include "server/application.hpp"
#include "http.hpp"

namespace crypto_lab02::server {
namespace {

using crypto::CryptoCore;

std::string optional_string(const Json& object, const char* field) {
    if (object.contains(field) && !object.at(field).is_null()) {
        return object.at(field).get<std::string>();
    }
    return {};
}

std::string first_optional_string(const Json& object, const char* primary, const char* alias) {
    auto value = optional_string(object, primary);
    if (value.empty()) {
        value = optional_string(object, alias);
    }
    return value;
}

access::E2eeMetadata read_e2ee(const Json& json) {
    const auto public_key =
        first_optional_string(json, "e2ee_ephemeral_pub_b64", "dh_sender_ephemeral_pub_b64");
    const auto salt = first_optional_string(json, "e2ee_kdf_salt_b64", "dh_kdf_salt_b64");
    const auto wrapped = optional_string(json, "wrapped_dek_b64");
    const auto wrapped_ct = optional_string(json, "wrapped_key_ciphertext_b64");
    const auto wrapped_iv = optional_string(json, "wrapped_key_iv_b64");
    const auto wrapped_tag = optional_string(json, "wrapped_key_tag_b64");

    const bool has_split_wrapped =
        !wrapped_ct.empty() || !wrapped_iv.empty() || !wrapped_tag.empty();
    if (public_key.empty() && salt.empty() && wrapped.empty() && !has_split_wrapped) {
        for (const auto* field : {"e2ee_ephemeral_pub_b64",
                                  "dh_sender_ephemeral_pub_b64",
                                  "e2ee_kdf_salt_b64",
                                  "dh_kdf_salt_b64",
                                  "wrapped_dek_b64",
                                  "wrapped_key_ciphertext_b64",
                                  "wrapped_key_iv_b64",
                                  "wrapped_key_tag_b64"}) {
            if (json.contains(field) && !json.at(field).is_null()) {
                throw HttpError(400, "Invalid or incomplete E2EE package");
            }
        }
        return {};
    }

    if (salt.size() != 44 || !auth::AuthService::valid_public_key(public_key)) {
        throw HttpError(400, "Invalid or incomplete E2EE package");
    }
    const auto salt_bytes = CryptoCore::base64_decode(salt);
    if (!salt_bytes || salt_bytes->size() != crypto::HKDF_SALT_SIZE) {
        throw HttpError(400, "Invalid or incomplete E2EE package");
    }

    if (!wrapped.empty()) {
        if (wrapped.size() != 80) {
            throw HttpError(400, "Invalid or incomplete E2EE package");
        }
        const auto wrapped_bytes = CryptoCore::base64_decode(wrapped);
        const auto payload = wrapped_bytes ? CryptoCore::unpack_payload(*wrapped_bytes) : std::nullopt;
        if (!payload || payload->ciphertext.size() != crypto::AES_KEY_SIZE) {
            throw HttpError(400, "Invalid or incomplete E2EE package");
        }
        return {public_key, salt, CryptoCore::base64_encode(payload->ciphertext),
                CryptoCore::base64_encode(payload->nonce.data(), payload->nonce.size()),
                CryptoCore::base64_encode(payload->tag.data(), payload->tag.size())};
    }

    if (wrapped_ct.empty() || wrapped_iv.empty() || wrapped_tag.empty()) {
        throw HttpError(400, "Invalid or incomplete E2EE package");
    }
    const auto ct_bytes = CryptoCore::base64_decode(wrapped_ct);
    const auto iv_bytes = CryptoCore::base64_decode(wrapped_iv);
    const auto tag_bytes = CryptoCore::base64_decode(wrapped_tag);
    if (!ct_bytes || ct_bytes->size() != crypto::AES_KEY_SIZE || !iv_bytes ||
        iv_bytes->size() != crypto::AES_GCM_NONCE_SIZE || !tag_bytes ||
        tag_bytes->size() != crypto::AES_GCM_TAG_SIZE) {
        throw HttpError(400, "Invalid or incomplete E2EE package");
    }
    return {public_key, salt, wrapped_ct, wrapped_iv, wrapped_tag};
}

void add_e2ee(Json& response, const access::E2eeMetadata& e2ee) {
    if (!e2ee.is_complete()) {
        return;
    }
    const auto iv = CryptoCore::base64_decode(*e2ee.wrapped_key_iv_b64);
    const auto ciphertext = CryptoCore::base64_decode(*e2ee.wrapped_key_ciphertext_b64);
    const auto tag = CryptoCore::base64_decode(*e2ee.wrapped_key_tag_b64);
    if (!iv || iv->size() != crypto::AES_GCM_NONCE_SIZE || !ciphertext ||
        ciphertext->size() != crypto::AES_KEY_SIZE || !tag || tag->size() != crypto::AES_GCM_TAG_SIZE) {
        throw std::runtime_error("Invalid stored E2EE package");
    }
    crypto::Bytes packed = *iv;
    packed.insert(packed.end(), ciphertext->begin(), ciphertext->end());
    packed.insert(packed.end(), tag->begin(), tag->end());
    response["e2ee_ephemeral_pub_b64"] = *e2ee.dh_sender_ephemeral_pub_b64;
    response["e2ee_kdf_salt_b64"] = *e2ee.dh_kdf_salt_b64;
    response["wrapped_dek_b64"] = CryptoCore::base64_encode(packed);
    response["dh_sender_ephemeral_pub_b64"] = *e2ee.dh_sender_ephemeral_pub_b64;
    response["dh_kdf_salt_b64"] = *e2ee.dh_kdf_salt_b64;
    response["wrapped_key_ciphertext_b64"] = *e2ee.wrapped_key_ciphertext_b64;
    response["wrapped_key_iv_b64"] = *e2ee.wrapped_key_iv_b64;
    response["wrapped_key_tag_b64"] = *e2ee.wrapped_key_tag_b64;
}

}  // namespace

void Application::register_share_routes() {
    http_.Post(R"(/api/v1/notes/([^/]+)/share)", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        const auto note = notes_.find(req.matches[1].str());
        if (!note) {
            throw HttpError(404, "Note not found");
        }
        if (shares_.authorize_note_owner(actor, note->owner_id) != access::AccessStatus::Ok) {
            throw HttpError(403, "Only the owner can share this note");
        }
        const auto input = read_json(req);
        access::CreateShareRequest share;
        share.note_id = note->id;
        share.note_owner_id = note->owner_id;
        share.expires_in_seconds = integer_field(input, "expires_in_seconds");
        share.max_views = input.contains("max_views") ? integer_field(input, "max_views") : 0;
        share.require_auth = input.value("require_auth", false);
        share.e2ee = read_e2ee(input);
        const auto recipient = optional_string(input, "recipient_username");
        if (!recipient.empty()) {
            const auto user = auth_.find_user(recipient);
            if (!user || (!share.e2ee.is_empty() && user->public_key.empty())) {
                throw HttpError(404, "Recipient not found");
            }
            share.recipient_user_id = user->id;
        }
        const auto created = shares_.create_share(actor, share);
        if (created.status != access::AccessStatus::Created) {
            if (created.status == access::AccessStatus::InternalError && !notes_.find(note->id)) {
                throw HttpError(404, "Note not found");
            }
            throw HttpError(static_cast<int>(created.status), created.error_message);
        }
        reply(res, 201, {{"share_id", created.share_id}, {"share_token", created.raw_token},
                         {"share_url", created.share_url}, {"expires_at", created.expires_at}});
    });

    http_.Get(R"(/api/v1/shares/([^/]+))", [this](const auto& req, auto& res) {
        const auto login = session(auth_, req);
        const auto actor = login ? login->actor : access::ActorContext{};
        const auto result = shares_.access_share(req.matches[1].str(), actor);
        if (!result.share) {
            throw HttpError(static_cast<int>(result.status), result.error_message);
        }
        const auto note = notes_.find(result.share->note_id);
        const auto encrypted = note ? notes_.read(note->id) : std::nullopt;
        if (!encrypted) {
            throw HttpError(404, "Note not found");
        }
        Json response{{"filename", note->filename},
                      {"encrypted_payload_b64", CryptoCore::base64_encode(*encrypted)}};
        add_e2ee(response, result.share->e2ee);
        reply(res, 200, response);
    });

    http_.Delete(R"(/api/v1/shares/([^/]+))", [this](const auto& req, auto& res) {
        const auto actor = require_session(auth_, req).actor;
        const auto result = shares_.revoke_share_by_token(actor, req.matches[1].str());
        if (result.status != access::AccessStatus::NoContent) {
            throw HttpError(static_cast<int>(result.status), result.error_message);
        }
        res.status = 204;
    });
}

}  // namespace crypto_lab02::server
