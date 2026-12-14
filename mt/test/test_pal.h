#pragma once

// Portable test abstraction header shared across all unit tests (Windows MSVC + macOS Clang).

#include "../src/pal/pal_env.h"
#include "../src/pal/pal_mem.h"
#include "../src/pal/pal_platform.h"
#include "../src/pal/pal_sync.h"
#include "../src/pal/pal_thread.h"
#include "../src/pal/pal_time.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

inline int64_t test_qpc_now() noexcept {
    return static_cast<int64_t>(mts::mts_qpc_now());
}

inline int64_t test_qpc_freq() noexcept {
    return static_cast<int64_t>(mts::mts_qpc_freq());
}
