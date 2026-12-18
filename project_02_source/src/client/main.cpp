#include "cli.hpp"
#include "local_file_lock.hpp"

#include <sys/stat.h>

#include <iostream>

namespace fs = std::filesystem;

int main(int argc, char** argv) {
    if (argc > 3) {
        std::cerr << "Usage: crypto_cli [vault-file] [port]\n";
        return 1;
    }
    try {
        umask(S_IRWXG | S_IRWXO);
        const fs::path vault = argc >= 2 ? argv[1] : "lab-client.vault";
        if (vault.has_parent_path()) {
            fs::create_directories(vault.parent_path());
        }
        const crypto_lab02::LocalFileLock lock(vault.string() + ".lock");
        crypto_lab02::client::Cli(vault, argc == 3 ? crypto_lab02::client::number(argv[2], 1, 65535) : 8080).run();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
