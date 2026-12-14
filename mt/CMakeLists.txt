cmake_minimum_required(VERSION 3.20)
project(TrueMultiThreadingStellaris LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(APPLE)
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Build architecture on macOS" FORCE)
endif()

enable_testing()

# ============================================================================
# Third-Party: Microsoft mimalloc v2.2.7 (Non-overriding library mode)
# ============================================================================
# Built strictly without MI_MALLOC_OVERRIDE / MI_OSX_INTERPOSE / MI_OSX_ZONE;
# macOS dual-heap __DATA,__interpose + companion zone live in opt_allocator_macos.cpp.
add_library(stellaris_mimalloc STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/src/static.c
)
target_include_directories(stellaris_mimalloc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/include
)
target_compile_definitions(stellaris_mimalloc PUBLIC
    MI_SHARED_LIB=1
    MI_SKIP_COLLECT_ON_EXIT=1
)
target_compile_options(stellaris_mimalloc PRIVATE -O2)

# ============================================================================
# Platform Abstraction Layer (macOS)
# ============================================================================
add_library(stellaris_mt_pal STATIC
    src/pal/pal_macos.cpp
    src/pal/topology_macos.cpp
    src/pal/config_macos.cpp
    src/pal/target_detect_macos.cpp
)
target_include_directories(stellaris_mt_pal PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_options(stellaris_mt_pal PRIVATE -O2 -Wall -Wextra -Wno-missing-field-initializers)

# ============================================================================
# Pure C++20 Computational Kernels (9 Modules)
# ============================================================================
add_library(stellaris_mt_kernels STATIC
    src/kernels/kernel_distmatrix.cpp
    src/kernels/kernel_ai.cpp
    src/kernels/kernel_daily.cpp
    src/kernels/kernel_micro.cpp
    src/kernels/kernel_s4_daily.cpp
    src/kernels/kernel_s4_micro.cpp
    src/kernels/kernel_s4_ai.cpp
    src/kernels/kernel_s5_daily.cpp
    src/kernels/kernel_s6_render.cpp
)
target_include_directories(stellaris_mt_kernels PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(stellaris_mt_kernels PUBLIC stellaris_mt_pal)
target_compile_options(stellaris_mt_kernels PRIVATE -O2 -Wall -Wextra -Wno-missing-field-initializers)

# ============================================================================
# Phase 1 Portable Unit Tests (10 Suites)
# ============================================================================
function(mts_add_kernel_test name src)
    add_executable(${name} ${src})
    target_include_directories(${name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/test
    )
    target_link_libraries(${name} PRIVATE stellaris_mt_kernels stellaris_mt_pal)
    target_compile_options(${name} PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

mts_add_kernel_test(test_distmatrix test/test_distmatrix.cpp)
mts_add_kernel_test(test_daily      test/test_daily.cpp)
mts_add_kernel_test(test_micro      test/test_micro.cpp)
mts_add_kernel_test(test_s4_daily   test/test_s4_daily.cpp)
mts_add_kernel_test(test_s4_micro   test/test_s4_micro.cpp)
mts_add_kernel_test(test_s4_ai      test/test_s4_ai.cpp)
mts_add_kernel_test(test_s5_daily   test/test_s5_daily.cpp)
mts_add_kernel_test(test_s6_render  test/test_s6_render.cpp)

if(APPLE)
    add_executable(test_ai test/test_ai.cpp src/opt_ai_macos.cpp)
    target_include_directories(test_ai PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/test
    )
    target_link_libraries(test_ai PRIVATE stellaris_mt_hook stellaris_mt_pal)
    target_compile_options(test_ai PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
    add_test(NAME test_ai COMMAND test_ai)

    add_executable(test_scheduler test/test_scheduler.cpp src/opt_scheduler_macos.cpp)
    target_include_directories(test_scheduler PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/test
    )
    target_link_libraries(test_scheduler PRIVATE stellaris_mt_hook stellaris_mt_pal)
    target_compile_options(test_scheduler PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
    add_test(NAME test_scheduler COMMAND test_scheduler)
else()
    mts_add_kernel_test(test_ai test/test_ai.cpp)
endif()

if(APPLE)
    add_library(test_allocator_interpose SHARED src/opt_allocator_macos.cpp)
    target_include_directories(test_allocator_interpose
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
        PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/include
    )
    target_link_libraries(test_allocator_interpose PRIVATE stellaris_mimalloc stellaris_mt_pal)
    target_compile_options(test_allocator_interpose PRIVATE -O2 -Wall -Wextra -Wno-missing-field-initializers)

    add_executable(test_allocator test/test_allocator.cpp)
    target_include_directories(test_allocator PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/test
    )
    target_link_libraries(test_allocator PRIVATE test_allocator_interpose stellaris_mt_pal)
    target_compile_options(test_allocator PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
    add_test(NAME test_allocator COMMAND test_allocator)
else()
    add_executable(test_allocator test/test_allocator.cpp)
    target_include_directories(test_allocator PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/test
    )
    target_link_libraries(test_allocator PRIVATE stellaris_mimalloc stellaris_mt_pal)
    target_compile_options(test_allocator PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
    add_test(NAME test_allocator COMMAND test_allocator)
endif()

# ============================================================================
# Phase 2 ARM64 Hook Engine & Target Detect Tests
# ============================================================================
add_library(stellaris_mt_hook STATIC
    src/hook_arm64.cpp
)
target_include_directories(stellaris_mt_hook PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(stellaris_mt_hook PUBLIC stellaris_mt_pal)
target_compile_options(stellaris_mt_hook PRIVATE -O2 -Wall -Wextra -Wno-missing-field-initializers)

add_library(test_hook_target SHARED test/test_hook_target.cpp)
target_compile_options(test_hook_target PRIVATE -O2 -Wall -Wextra)

add_executable(test_hook test/test_hook.cpp)
target_include_directories(test_hook PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/test
)
target_link_libraries(test_hook PRIVATE stellaris_mt_hook stellaris_mt_pal test_hook_target)
target_compile_options(test_hook PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
add_test(NAME test_hook COMMAND test_hook)

add_executable(test_target_detect test/test_target_detect.cpp)
target_include_directories(test_target_detect PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/test
)
target_link_libraries(test_target_detect PRIVATE stellaris_mt_pal)
target_compile_options(test_target_detect PRIVATE -O2 -Wall -Wextra -Wno-unused-function -Wno-missing-field-initializers)
add_test(NAME test_target_detect COMMAND test_target_detect)

# ============================================================================
# Phase 2 Shared Library: libstellaris_mt.dylib (macOS ARM64 MVP)
# ============================================================================
if(APPLE)
    add_library(stellaris_mt SHARED
        src/hook_arm64.cpp
        src/opt_allocator_macos.cpp
        src/opt_distmatrix_macos.cpp
        src/opt_ai_macos.cpp
        src/opt_scheduler_macos.cpp
        src/kernels/kernel_distmatrix.cpp
        src/dylib_main_macos.cpp
    )
    target_include_directories(stellaris_mt PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(stellaris_mt PRIVATE
        stellaris_mimalloc
        stellaris_mt_pal
    )
    target_compile_options(stellaris_mt PRIVATE -O2 -Wall -Wextra -Wno-missing-field-initializers)
    set_target_properties(stellaris_mt PROPERTIES
        OUTPUT_NAME "stellaris_mt"
        PREFIX "lib"
        SUFFIX ".dylib"
        INSTALL_NAME_DIR "@loader_path"
        BUILD_WITH_INSTALL_NAME_DIR ON
    )
endif()
