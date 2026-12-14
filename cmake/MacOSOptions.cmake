include_guard(GLOBAL)

if(NOT APPLE)
    message(FATAL_ERROR "MacOSOptions.cmake may only be included on macOS (Darwin).")
endif()

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "^(AppleClang|Clang)$")
    message(FATAL_ERROR
        "macOS builds require Apple Clang / Clang, got '${CMAKE_CXX_COMPILER_ID}'."
    )
endif()

if(CMAKE_OSX_ARCHITECTURES)
    if(NOT CMAKE_OSX_ARCHITECTURES STREQUAL "arm64")
        message(FATAL_ERROR
            "macOS builds strictly target Apple Silicon arm64 (CMAKE_OSX_ARCHITECTURES='arm64'), "
            "got '${CMAKE_OSX_ARCHITECTURES}'."
        )
    endif()
else()
    if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
        message(FATAL_ERROR
            "macOS builds require Apple Silicon arm64 (got processor '${CMAKE_SYSTEM_PROCESSOR}')."
        )
    endif()
    set(CMAKE_OSX_ARCHITECTURES "arm64")
endif()

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MACOSX_RPATH ON)

# Match mt/build_macos.sh verbatim: -O3 without -DNDEBUG so Release macro environment
# matches the baseline script and NDEBUG can never disable assertions in test_mac_*.cpp.
set(CMAKE_C_FLAGS_RELEASE "-O3")
set(CMAKE_CXX_FLAGS_RELEASE "-O3")

set(MTS_MACOS_COMMON_COMPILE_OPTIONS
    -march=armv8.5-a+lse
    -Wall
    -Wextra
    -Wno-unused-parameter
)

set(MTS_MACOS_COMMON_LINK_OPTIONS
    -ObjC
)

set(MTS_MACOS_COMMON_LINK_LIBRARIES
    objc
    "-framework CoreFoundation"
    "-framework Foundation"
)
