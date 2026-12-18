#pragma once

#include "auth/auth_service.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <stdexcept>
#include <string>

namespace crypto_lab02::server {

using Json = nlohmann::json;

class HttpError : public std::runtime_error {
public:
    HttpError(int status, const char* message) : std::runtime_error(message), status(status) {}
    HttpError(int status, const std::string& message) : std::runtime_error(message), status(status) {}
    int status;
};

void reply(httplib::Response& res, int status, const Json& json);
Json read_json(const httplib::Request& req);
std::int64_t integer_field(const Json& object, const char* field);
std::optional<auth::Session> session(auth::AuthService& auth, const httplib::Request& req);
auth::Session require_session(auth::AuthService& auth, const httplib::Request& req);

}  // namespace crypto_lab02::server
