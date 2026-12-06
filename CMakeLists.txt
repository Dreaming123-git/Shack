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
    foreach(test_src ${SHACK_TEST_SOURCES})
        get_filename_component(test_name ${test_src} NAME_WE)
        add_executable(${test_name} ${test_src}
                       key.cpp prompt.cpp container.cpp serve.cpp)
        target_include_directories(${test_name} PRIVATE include)
        target_link_libraries(${test_name} PRIVATE unofficial-sodium::sodium)
        add_test(NAME ${test_name} COMMAND ${test_name})
    endforeach()
endif()

