cmake_minimum_required(VERSION 3.10.0)
project(shack VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# New .cpp files under the root or tests/ are picked up automatically.
file(GLOB SHACK_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")
add_executable(shack ${SHACK_SOURCES})
target_include_directories(shack PRIVATE include)

# libsodium via vcpkg (installed at D:/vcpkg, 2026-12-05)
find_package(unofficial-sodium CONFIG REQUIRED)
target_link_libraries(shack PRIVATE unofficial-sodium::sodium)

enable_testing()
file(GLOB SHACK_TEST_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp")
if(SHACK_TEST_SOURCES)
    add_executable(shack_tests ${SHACK_TEST_SOURCES} key.cpp prompt.cpp)
    target_include_directories(shack_tests PRIVATE include)
    target_link_libraries(shack_tests PRIVATE unofficial-sodium::sodium)
    add_test(NAME key COMMAND shack_tests)
endif()

