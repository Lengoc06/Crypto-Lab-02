#pragma once

#include <string>

namespace crypto_lab02::client {

struct ClientConfig {
    std::string server_host = "127.0.0.1";
    int server_port = 8080;
    bool mock_mode = true;
};

}  // namespace crypto_lab02::client

