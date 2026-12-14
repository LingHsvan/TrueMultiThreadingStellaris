cmake_minimum_required(VERSION 3.21)

if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin" AND NOT CMAKE_OSX_ARCHITECTURES)
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Target macOS architecture (Apple Silicon arm64 only)" FORCE)
endif()

project(TrueMultiThreadingStellaris LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME MATCHES "^(Windows|Darwin)$")
    message(FATAL_ERROR
        "Unsupported platform '${CMAKE_SYSTEM_NAME}'. "
        "TrueMultiThreadingStellaris only supports Windows x64 and macOS arm64 (Apple Silicon)."
    )
endif()

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")

if(WIN32)
    enable_language(ASM_MASM)
    include(WindowsToolchainOptions)
    include(Mimalloc)
elseif(APPLE)
    include(MacOSOptions)
endif()

enable_testing()

add_subdirectory(mt)
