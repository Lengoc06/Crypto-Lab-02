include(FetchContent)
include(ExternalProject)
find_package(Threads REQUIRED)
find_program(OPENSSL_MAKE NAMES gmake make REQUIRED)

# Use the same releases on macOS and Linux. Check the archive before building.
FetchContent_Declare(openssl_source
    URL https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz
    URL_HASH SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
    SOURCE_SUBDIR unused
)
FetchContent_Declare(sqlite_source
    URL https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip
    URL_HASH SHA256=c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782
    SOURCE_SUBDIR unused
)
FetchContent_Declare(nlohmann_json
    URL https://codeload.github.com/nlohmann/json/tar.gz/refs/tags/v3.12.0
    URL_HASH SHA256=4b92eb0c06d10683f7447ce9406cb97cd4b453be18d7279320f7b2f025c10187
    SOURCE_SUBDIR unused
)
FetchContent_Declare(cpp_httplib
    URL https://codeload.github.com/yhirose/cpp-httplib/tar.gz/refs/tags/v0.70.0
    URL_HASH SHA256=8692d235059c79e96967688f172e9db0ae3a3aebceeeadbe8606f28418775a48
    SOURCE_SUBDIR unused
)
FetchContent_Declare(jwt_cpp
    URL https://codeload.github.com/Thalhammer/jwt-cpp/tar.gz/refs/tags/v0.7.2
    URL_HASH SHA256=6e815d86c168eb521a27937d603747dec0ca3c39ffc12d6fa72e2cf78a5b02d2
    SOURCE_SUBDIR unused
)
FetchContent_MakeAvailable(openssl_source sqlite_source nlohmann_json cpp_httplib jwt_cpp)

set(OPENSSL_INSTALL_DIR "${CMAKE_CURRENT_BINARY_DIR}/openssl")
file(MAKE_DIRECTORY "${OPENSSL_INSTALL_DIR}/include")
ExternalProject_Add(build_openssl
    SOURCE_DIR "${openssl_source_SOURCE_DIR}"
    INSTALL_DIR "${OPENSSL_INSTALL_DIR}"
    CONFIGURE_COMMAND "${CMAKE_COMMAND}" -E env "CC=${CMAKE_C_COMPILER}"
        <SOURCE_DIR>/Configure --prefix=<INSTALL_DIR> --libdir=lib no-shared no-tests
    BUILD_COMMAND "${OPENSSL_MAKE}" -j4 build_libs
    INSTALL_COMMAND "${OPENSSL_MAKE}" install_dev
    INSTALL_BYPRODUCTS "${OPENSSL_INSTALL_DIR}/lib/libcrypto.a"
)
add_library(OpenSSL::Crypto STATIC IMPORTED)
set_target_properties(OpenSSL::Crypto PROPERTIES
    IMPORTED_LOCATION "${OPENSSL_INSTALL_DIR}/lib/libcrypto.a"
    INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${OPENSSL_INSTALL_DIR}/include"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INSTALL_DIR}/include"
    INTERFACE_LINK_LIBRARIES "Threads::Threads;${CMAKE_DL_LIBS}"
)
add_dependencies(OpenSSL::Crypto build_openssl)

add_library(sqlite_amalgamation STATIC "${sqlite_source_SOURCE_DIR}/sqlite3.c")
target_include_directories(sqlite_amalgamation SYSTEM PUBLIC "${sqlite_source_SOURCE_DIR}")
target_link_libraries(sqlite_amalgamation PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
add_library(SQLite::SQLite3 ALIAS sqlite_amalgamation)

add_library(nlohmann_json INTERFACE)
target_include_directories(nlohmann_json SYSTEM INTERFACE "${nlohmann_json_SOURCE_DIR}/include")
add_library(nlohmann_json::nlohmann_json ALIAS nlohmann_json)

add_library(httplib INTERFACE)
target_include_directories(httplib SYSTEM INTERFACE "${cpp_httplib_SOURCE_DIR}")
target_link_libraries(httplib INTERFACE Threads::Threads)
add_library(httplib::httplib ALIAS httplib)

add_library(jwt_cpp INTERFACE)
target_include_directories(jwt_cpp SYSTEM INTERFACE "${jwt_cpp_SOURCE_DIR}/include")
target_compile_definitions(jwt_cpp INTERFACE JWT_DISABLE_PICOJSON)
target_link_libraries(jwt_cpp INTERFACE OpenSSL::Crypto nlohmann_json::nlohmann_json)
add_library(jwt-cpp::jwt-cpp ALIAS jwt_cpp)
