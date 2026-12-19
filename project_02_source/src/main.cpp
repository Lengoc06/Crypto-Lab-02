#include "server/application.hpp"
#include "local_file_lock.hpp"

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

std::string secret(const char* name) {
    const auto* value = std::getenv(name);
    if (value == nullptr) {
        throw std::runtime_error(std::string("Set ") + name + " before starting the server");
    }
    return value;
}

int read_port(const std::string& text) {
    int port = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), port);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || port < 1 || port > 65535) {
        throw std::invalid_argument("Port must be between 1 and 65535");
    }
    return port;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 3) {
        std::cerr << "Usage: crypto_app [data-directory] [port]\n";
        return 1;
    }
    try {
#if !defined(_WIN32)
        umask(S_IRWXG | S_IRWXO);
#endif
        const std::filesystem::path directory = argc >= 2 ? argv[1] : "lab-data";
        std::filesystem::create_directories(directory);
        const crypto_lab02::LocalFileLock lock(directory / "server.lock");
        const int port = argc == 3 ? read_port(argv[2]) : 8080;
        crypto_lab02::server::Application application(
            directory, secret("APP_PASSWORD_PEPPER"), secret("APP_JWT_SECRET"));
        if (!application.http().bind_to_port("127.0.0.1", port)) {
            std::cerr << "Could not bind the localhost port\n";
            return 1;
        }
        std::cout << "Listening on http://127.0.0.1:" << port << "/api/v1" << std::endl;
        return application.http().listen_after_bind() ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
