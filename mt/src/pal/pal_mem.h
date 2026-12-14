#pragma once

#include "pal_platform.h"

#include <cstddef>
#include <cstdint>

#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <unistd.h>
#endif

namespace mts {

inline size_t mts_page_size() noexcept {
#if defined(_WIN32)
    return 4096u;
#elif defined(__APPLE__)
    static const size_t ps = []() -> size_t {
        long v = sysconf(_SC_PAGESIZE);
        return (v > 0) ? static_cast<size_t>(v) : 16384u;
    }();
    return ps;
#else
    return 4096u;
#endif
}

inline void mts_icache_invalidate(void* addr, size_t len) noexcept {
#if defined(_WIN32)
    FlushInstructionCache(GetCurrentProcess(), addr, len);
#elif defined(__APPLE__)
    sys_icache_invalidate(addr, len);
#elif defined(__GNUC__) || defined(__clang__)
    __builtin___clear_cache(static_cast<char*>(addr), static_cast<char*>(addr) + len);
#else
    (void)addr;
    (void)len;
#endif
}

} // namespace mts
