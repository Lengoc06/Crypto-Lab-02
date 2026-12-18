#include "server/application.hpp"
#include "http.hpp"

#include <algorithm>
#include <iostream>
#include <limits>
#include <utility>

namespace crypto_lab02::server {
namespace {

std::filesystem::path database_path(const std::filesystem::path& data_directory) {
    std::filesystem::create_directories(data_directory);
    return data_directory / "lab02.sqlite3";
}

bool is_local_host(std::string_view host, std::string_view local_name) {
    if (host == local_name) {
        return true;
    }
    if (host.size() <= local_name.size() + 1 || host.substr(0, local_name.size()) != local_name ||
        host[local_name.size()] != ':') {
        return false;
    }
    const auto port = host.substr(local_name.size() + 1);
    return port.size() <= 5 &&
           std::all_of(port.begin(), port.end(), [](char digit) { return digit >= '0' && digit <= '9'; });
}

}  // namespace

Application::Application(const std::filesystem::path& data_directory, std::string pepper,
                         std::string jwt_secret, auth::Clock clock)
    : clock_(std::move(clock)), db_(database_path(data_directory)),
      auth_(db_, std::move(pepper), std::move(jwt_secret), clock_),
      notes_(db_, data_directory / "notes"), share_store_(db_.handle(), db_.mutex(), clock_),
      shares_(share_store_, token_generator_, clock_),
      cleanup_(shares_, std::chrono::seconds(access::DEFAULT_CLEANUP_INTERVAL_SECONDS),
               [this](const access::CleanupStats&) {
                   try {
                       auth_.delete_expired_sessions();
                   } catch (const std::exception&) {
                       std::cerr << "Session cleanup failed, retrying on the next cycle\n";
                   }
               }) {
    http_.set_payload_max_length(MAX_JSON_BYTES);
    http_.set_pre_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        using Result = httplib::Server::HandlerResponse;
        res.set_header("Cache-Control", "no-store");
        const std::string host = req.get_header_value("Host");
        if (req.get_header_value_count("Host") != 1 ||
            (!is_local_host(host, "127.0.0.1") && !is_local_host(host, "localhost")) ||
            req.has_header("Origin")) {
            reply(res, 403, {{"error", "Local CLI requests only"}});
            return Result::Handled;
        }
        if (req.method == "HEAD" && req.path.rfind("/api/v1/shares/", 0) == 0) {
            res.status = 405;
            res.set_header("Allow", "GET, DELETE");
            return Result::Handled;
        }
        return Result::Unhandled;
    });
    http_.set_exception_handler([](const httplib::Request&, httplib::Response& res,
                                    const std::exception_ptr& error) {
        try {
            std::rethrow_exception(error);
        } catch (const HttpError& e) {
            reply(res, e.status, {{"error", e.what()}});
        } catch (const Json::exception&) {
            reply(res, 400, {{"error", "Invalid JSON fields"}});
        } catch (...) {
            std::cerr << "Request failed internally\n";
            reply(res, 500, {{"error", "Internal server error"}});
        }
    });

    register_auth_routes();
    register_note_routes();
    register_share_routes();
    cleanup_.start();
}

void reply(httplib::Response& res, int status, const Json& json) {
    res.status = status;
    res.set_content(json.dump(), "application/json");
}

Json read_json(const httplib::Request& req) {
    auto content_type = req.get_header_value("Content-Type");
    content_type = content_type.substr(0, content_type.find(';'));
    if (content_type != "application/json") {
        throw HttpError(415, "Send application/json");
    }
    auto object = Json::parse(req.body);
    if (!object.is_object()) {
        throw HttpError(400, "Expected a JSON object");
    }
    return object;
}

std::int64_t integer_field(const Json& object, const char* field) {
    const auto& value = object.at(field);
    if (!value.is_number_integer() ||
        (value.is_number_unsigned() &&
         value.get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))) {
        throw HttpError(400, std::string(field) + " must be an integer");
    }
    return value.get<std::int64_t>();
}

std::optional<auth::Session> session(auth::AuthService& auth, const httplib::Request& req) {
    if (req.get_header_value_count("Authorization") != 1) {
        return std::nullopt;
    }
    const auto authorization = req.get_header_value("Authorization");
    constexpr std::string_view prefix = "Bearer ";
    if (std::string_view(authorization).substr(0, prefix.size()) != prefix) {
        return std::nullopt;
    }
    return auth.authenticate(std::string_view(authorization).substr(prefix.size()));
}

auth::Session require_session(auth::AuthService& auth, const httplib::Request& req) {
    auto result = session(auth, req);
    if (!result) {
        throw HttpError(401, "Authentication required");
    }
    return std::move(*result);
}

}  // namespace crypto_lab02::server
