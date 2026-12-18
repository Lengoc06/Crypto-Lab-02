cmake_minimum_required(VERSION 4.5.1)
if(NOT CMAKE_VERSION VERSION_EQUAL "4.5.1")
    message(FATAL_ERROR "CryptoLab02 uses CMake and CTest 4.5.1")
endif()

project(CryptoLab02 VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(cmake/dependencies.cmake)

add_library(crypto_server_deps INTERFACE)
target_include_directories(crypto_server_deps INTERFACE project_02_source/include)
target_link_libraries(crypto_server_deps INTERFACE
    SQLite::SQLite3 httplib::httplib jwt-cpp::jwt-cpp
)

add_library(crypto_core STATIC
    project_02_source/src/crypto/CryptoCore.cpp
    project_02_source/src/crypto/password_kdf.cpp
)
target_include_directories(crypto_core PUBLIC project_02_source/include)
target_link_libraries(crypto_core PUBLIC OpenSSL::Crypto)

add_library(crypto_access_control STATIC
    project_02_source/src/access/access_manager.cpp
    project_02_source/src/access/access_policy.cpp
    project_02_source/src/access/in_memory_share_store.cpp
    project_02_source/src/access/share_cleanup_scheduler.cpp
    project_02_source/src/access/sqlite_share_store.cpp
    project_02_source/src/access/token_utils.cpp
    project_02_source/src/access/token_utils_common.cpp
)
target_include_directories(crypto_access_control PUBLIC project_02_source/include)
target_link_libraries(crypto_access_control PUBLIC OpenSSL::Crypto Threads::Threads SQLite::SQLite3)

add_library(crypto_server STATIC
    project_02_source/src/auth/auth_service.cpp
    project_02_source/src/db/database.cpp
    project_02_source/src/server/application.cpp
    project_02_source/src/server/auth_routes.cpp
    project_02_source/src/server/note_routes.cpp
    project_02_source/src/server/note_store.cpp
    project_02_source/src/server/share_routes.cpp
)
target_link_libraries(crypto_server PUBLIC crypto_server_deps crypto_core crypto_access_control)

add_executable(crypto_app project_02_source/src/main.cpp)
target_link_libraries(crypto_app PRIVATE crypto_server)

add_executable(crypto_cli
    project_02_source/src/client/cli.cpp
    project_02_source/src/client/files.cpp
    project_02_source/src/client/main.cpp
    project_02_source/src/client/note_commands.cpp
    project_02_source/src/client/vault.cpp
)
target_link_libraries(crypto_cli PRIVATE crypto_core crypto_access_control httplib::httplib
    nlohmann_json::nlohmann_json)

enable_testing()

add_executable(test_db_schema project_02_test/test_db_schema.cpp)
target_link_libraries(test_db_schema PRIVATE crypto_server_deps)
add_test(NAME db_schema_and_server_stack COMMAND test_db_schema)

add_executable(test_access_control project_02_test/test_access_control.cpp)
target_link_libraries(test_access_control PRIVATE crypto_access_control)
add_test(NAME access_control_and_sharing COMMAND test_access_control)

add_executable(test_crypto_core project_02_test/test_crypto_core.cpp)
target_link_libraries(test_crypto_core PRIVATE crypto_core)
add_test(NAME crypto_core_tests COMMAND test_crypto_core)

add_executable(test_server_api project_02_test/test_server_api.cpp)
target_link_libraries(test_server_api PRIVATE crypto_server)
add_test(NAME server_api COMMAND test_server_api)
set_tests_properties(server_api PROPERTIES TIMEOUT 60)
