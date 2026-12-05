cmake_minimum_required(VERSION 3.10.0)
project(shack VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(shack main.cpp)
target_include_directories(shack PRIVATE include)

# libsodium via vcpkg (installed at D:/vcpkg, 2026-12-05)
find_package(unofficial-sodium CONFIG REQUIRED)
target_link_libraries(shack PRIVATE unofficial-sodium::sodium)

