#include <cstdlib>
#include <iostream>
#include <string>

#include "client/CliApp.hpp"
#include "client/ClientConfig.hpp"

namespace {

void print_usage(const char* program_name) {
    std::cout << "Usage: " << program_name << " [--host <host>] [--port <port>] [--mock]\n"
              << "Options:\n"
              << "  --host <host>   Server host (default: 127.0.0.1)\n"
              << "  --port <port>   Server port (default: 8080)\n"
              << "  --mock          Enable in-memory mock API mode\n"
              << "  -h, --help      Show this help message\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    crypto_lab02::client::ClientConfig config;
    config.mock_mode = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--mock") {
            config.mock_mode = true;
        } else if (arg == "--host") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --host requires a value.\n";
                return 1;
            }
            config.server_host = argv[++i];
        } else if (arg == "--port") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --port requires a value.\n";
                return 1;
            }
            try {
                const int parsed_port = std::stoi(argv[++i]);
                if (parsed_port <= 0 || parsed_port > 65535) {
                    std::cerr << "Error: --port must be between 1 and 65535.\n";
                    return 1;
                }
                config.server_port = parsed_port;
            } catch (const std::exception&) {
                std::cerr << "Error: Invalid --port value.\n";
                return 1;
            }
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Error: Unknown argument '" << arg << "'.\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    crypto_lab02::client::CliApp app(config);
    return app.run();
}

