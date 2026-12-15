cmake_minimum_required(VERSION 3.16)
project(CryptoLab02 VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)

# --- System Dependencies ---
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)

# --- Pinned Third-Party Header-Only Dependencies (Server Stack) ---
# 1. nlohmann/json v3.12.0
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

# 2. yhirose/cpp-httplib v0.69.0 (OpenSSL TLS support enabled)
set(HTTPLIB_REQUIRE_OPENSSL ON CACHE BOOL "" FORCE)
set(HTTPLIB_COMPILE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_TEST OFF CACHE BOOL "" FORCE)
set(HTTPLIB_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    cpp-httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG        v0.69.0
    GIT_SHALLOW    TRUE
)

# 3. Thalhammer/jwt-cpp v0.7.2 (using nlohmann/json traits, picojson disabled)
set(JWT_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(JWT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(JWT_DISABLE_PICOJSON ON CACHE BOOL "" FORCE)
set(JWT_CMAKE_FILES_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    jwt-cpp
    GIT_REPOSITORY https://github.com/Thalhammer/jwt-cpp.git
    GIT_TAG        v0.7.2
    GIT_SHALLOW    TRUE
)

FetchContent_MakeAvailable(nlohmann_json cpp-httplib jwt-cpp)

# Common interface target for server, client, and test executables
add_library(crypto_server_deps INTERFACE)
target_include_directories(crypto_server_deps INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/project_02_source/include
)
target_compile_definitions(crypto_server_deps INTERFACE JWT_DISABLE_PICOJSON)
if(WIN32)
    target_compile_definitions(crypto_server_deps INTERFACE _WIN32_WINNT=0x0A00)
endif()
target_link_libraries(crypto_server_deps INTERFACE
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite::SQLite3
    nlohmann_json::nlohmann_json
    httplib::httplib
    jwt-cpp::jwt-cpp
)

# --- Crypto Core Library ---
add_library(crypto_core STATIC
    project_02_source/src/crypto/CryptoCore.cpp
)
target_include_directories(crypto_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/project_02_source/include
)
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto)

# --- Main Application ---
add_executable(crypto_app project_02_source/src/main.cpp)
target_link_libraries(crypto_app PRIVATE crypto_server_deps crypto_core)

# --- Testing (CTest) ---
enable_testing()

add_executable(test_db_schema project_02_test/test_db_schema.cpp)
target_link_libraries(test_db_schema PRIVATE crypto_server_deps)
add_test(NAME db_schema_and_server_stack COMMAND test_db_schema)

add_executable(test_crypto_core project_02_test/test_crypto_core.cpp)
target_link_libraries(test_crypto_core PRIVATE crypto_core)
add_test(NAME crypto_core_tests COMMAND test_crypto_core)
# --- Access Control & Sharing Module ---
add_library(crypto_access_control STATIC
    project_02_source/src/access/token_utils_common.cpp
    project_02_source/src/access/token_utils.cpp
    project_02_source/src/access/access_policy.cpp
    project_02_source/src/access/in_memory_share_store.cpp
    project_02_source/src/access/sqlite_share_store.cpp
    project_02_source/src/access/access_manager.cpp
    project_02_source/src/access/share_cleanup_scheduler.cpp
)
target_include_directories(crypto_access_control PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/project_02_source/include
)
target_link_libraries(crypto_access_control PUBLIC
    Threads::Threads
    OpenSSL::Crypto
    SQLite::SQLite3
)

add_executable(test_access_control project_02_test/test_access_control.cpp)
target_link_libraries(test_access_control PRIVATE crypto_access_control)
add_test(NAME access_control_and_sharing COMMAND test_access_control)

# --- Client Module ---
add_library(crypto_client_lib STATIC
    project_02_source/src/client/SessionManager.cpp
    project_02_source/src/client/ApiClient.cpp
    project_02_source/src/client/CliApp.cpp
)
target_include_directories(crypto_client_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/project_02_source/include
)
target_link_libraries(crypto_client_lib PUBLIC
    crypto_core
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    nlohmann_json::nlohmann_json
    httplib::httplib
)
if(WIN32)
    target_compile_definitions(crypto_client_lib PUBLIC _WIN32_WINNT=0x0A00)
endif()

add_executable(crypto_client
    project_02_source/src/client/client_main.cpp
)
target_link_libraries(crypto_client PRIVATE crypto_client_lib)

add_executable(test_client project_02_test/test_client.cpp)
target_link_libraries(test_client PRIVATE crypto_client_lib)
add_test(NAME client_module_tests COMMAND test_client)

# --- TUI Client Module (FTXUI v5.0.0) ---
option(BUILD_TUI "Build FTXUI terminal UI client" ON)
if(BUILD_TUI)
    set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        ftxui
        GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
        GIT_TAG        v5.0.0
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(ftxui)

    add_executable(crypto_tui
        project_02_source/src/client/TuiApp.cpp
        project_02_source/src/client/tui_main.cpp
    )
    target_link_libraries(crypto_tui PRIVATE
        crypto_client_lib
        ftxui::screen
        ftxui::dom
        ftxui::component
    )
endif()