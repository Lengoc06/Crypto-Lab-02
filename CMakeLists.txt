cmake_minimum_required(VERSION 3.16)
project(CryptoLab02 VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()

add_executable(crypto_app project_02_source/src/main.cpp)
target_include_directories(crypto_app PRIVATE project_02_source/include)
