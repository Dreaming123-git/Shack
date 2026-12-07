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

# WinFsp (runtime installed via the official MSI). Override the location
# with -DWINFSP_ROOT=... or the WINFSP_ROOT environment variable.
if(NOT WINFSP_ROOT)
    if(DEFINED ENV{WINFSP_ROOT})
        set(WINFSP_ROOT "$ENV{WINFSP_ROOT}")
    else()
        set(WINFSP_ROOT "C:/Program Files (x86)/WinFsp")
    endif()
endif()
if(NOT EXISTS "${WINFSP_ROOT}/inc/winfsp/winfsp.h")
    message(FATAL_ERROR
        "WinFsp developer files not found under '${WINFSP_ROOT}'. "
        "Install WinFsp (msiexec /i winfsp-*.msi INSTALLLEVEL=1000) "
        "or set WINFSP_ROOT.")
endif()

function(shack_link_winfsp target)
    target_include_directories(${target} PRIVATE "${WINFSP_ROOT}/inc")
    # Delay-load: the DLL is resolved from the registry at runtime via
    # FspLoad, so shack.exe starts even where WinFsp is absent.
    target_link_libraries(${target} PRIVATE
        "${WINFSP_ROOT}/lib/winfsp-x64.lib" delayimp.lib)
    target_link_options(${target} PRIVATE
        "/DELAYLOAD:winfsp-x64.dll")
endfunction()

shack_link_winfsp(shack)

enable_testing()
file(GLOB SHACK_TEST_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp")
if(SHACK_TEST_SOURCES)
    foreach(test_src ${SHACK_TEST_SOURCES})
        get_filename_component(test_name ${test_src} NAME_WE)
        add_executable(${test_name} ${test_src}
                       key.cpp prompt.cpp container.cpp serve.cpp drive.cpp)
        target_include_directories(${test_name} PRIVATE include)
        target_link_libraries(${test_name} PRIVATE unofficial-sodium::sodium)
        shack_link_winfsp(${test_name})
        add_test(NAME ${test_name} COMMAND ${test_name})
    endforeach()
endif()

