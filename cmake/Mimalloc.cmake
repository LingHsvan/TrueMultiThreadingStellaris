include_guard(GLOBAL)

# macOS arm64 intentionally preserves Darwin's native nanov2 allocator (verified by mt/verify_macos.py).
if(NOT WIN32)
    return()
endif()

set(MTS_MIMALLOC_ROOT "${PROJECT_SOURCE_DIR}/mt/third_party/mimalloc")
set(MTS_MIMALLOC_STATIC_C "${MTS_MIMALLOC_ROOT}/src/static.c")
set(MTS_MIMALLOC_INCLUDE_DIR "${MTS_MIMALLOC_ROOT}/include")

if(NOT EXISTS "${MTS_MIMALLOC_STATIC_C}")
    message(FATAL_ERROR "Missing vendored mimalloc source: ${MTS_MIMALLOC_STATIC_C}")
endif()
if(NOT EXISTS "${MTS_MIMALLOC_INCLUDE_DIR}/mimalloc.h")
    message(FATAL_ERROR "Missing vendored mimalloc header: ${MTS_MIMALLOC_INCLUDE_DIR}/mimalloc.h")
endif()

# Usage-only headers + macros for C++ modules that include <mimalloc.h> without duplicating static.c.obj
add_library(mts_mimalloc_headers INTERFACE)
target_include_directories(mts_mimalloc_headers INTERFACE "${MTS_MIMALLOC_INCLUDE_DIR}")
target_compile_definitions(mts_mimalloc_headers INTERFACE
    MI_STATIC_LIB
    MI_BUILD_RELEASE
    MI_DEBUG=0
)

# Vendored mimalloc static.c compiled strictly as C with every MI_* macro & flag from mt/build.bat:
#   cl /nologo /c /O2 /Oi /MT /W3 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX
#      /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0
#      /DMI_WIN_USE_FLS /DMI_SKIP_COLLECT_ON_EXIT /DMI_USE_RTLGENRANDOM
add_library(mts_mimalloc OBJECT "${MTS_MIMALLOC_STATIC_C}")
set_source_files_properties("${MTS_MIMALLOC_STATIC_C}" PROPERTIES LANGUAGE C)
target_link_libraries(mts_mimalloc PUBLIC mts_mimalloc_headers)
target_compile_options(mts_mimalloc PRIVATE /W3)
target_compile_definitions(mts_mimalloc PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    MI_WIN_USE_FLS
    MI_SKIP_COLLECT_ON_EXIT
    MI_USE_RTLGENRANDOM
)
