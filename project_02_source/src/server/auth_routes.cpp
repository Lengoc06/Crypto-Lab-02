#include "server/application.hpp"
#include "http.hpp"

namespace crypto_lab02::server {
namespace {

class WipePassword {
public:
    explicit WipePassword(std::string& password) : password_(password) {}
    ~WipePassword() { access::secure_wipe(password_); }

private:
    std::string& password_;
};

}  // namespace

void Application::register_auth_routes() {
    http_.Post("/api/v1/auth/register", [this](const auto& req, auto& res) {
        auto input = read_json(req);
        auto& password = input.at("password").template get_ref<std::string&>();
        const WipePassword wipe(password);
        const auto username = input.at("username").template get<std::string>();
        const auto public_key = input.at("public_key").template get<std::string>();
        if (!auth::AuthService::valid_username(username) || !auth::AuthService::valid_password(password) ||
            !auth::AuthService::valid_public_key(public_key)) {
            throw HttpError(400, "Invalid username, password, or X25519 public key");
        }
        if (!auth_.register_user(username, password, public_key)) {
            throw HttpError(409, "Username already registered");
        }
        reply(res, 201, {{"username", username}});
    });

    http_.Post("/api/v1/auth/login", [this](const auto& req, auto& res) {
        auto input = read_json(req);
        auto& password = input.at("password").template get_ref<std::string&>();
        const WipePassword wipe(password);
        const auto username = input.at("username").template get<std::string>();
        if (!auth::AuthService::valid_username(username) || !auth::AuthService::valid_password(password)) {
            throw HttpError(401, "Invalid username or password");
        }

        const auto token = auth_.login(username, password);
        if (!token) {
            throw HttpError(401, "Invalid username or password");
        }
        reply(res, 200, {{"access_token", *token}, {"expires_in", auth::SESSION_TTL_SECONDS}});
    });

    http_.Post("/api/v1/auth/logout", [this](const auto& req, auto& res) {
        auth_.logout(require_session(auth_, req));
        res.status = 204;
    });

    http_.Get(R"(/api/v1/users/([^/]+)/public-key)", [this](const auto& req, auto& res) {
        require_session(auth_, req);
        const auto user = auth_.find_user(req.matches[1].str());
        if (!user || user->public_key.empty()) {
            throw HttpError(404, "Public key not found");
        }
        reply(res, 200, {{"username", user->username}, {"public_key", user->public_key}});
    });
}

}  // namespace crypto_lab02::server
