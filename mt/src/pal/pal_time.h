#pragma once

#include "pal_platform.h"

#include <cstdint>

#if defined(__APPLE__)
#include <time.h>
#elif !defined(_WIN32)
#include <chrono>
#endif

namespace mts {

inline uint64_t mts_qpc_freq() noexcept {
#if defined(_WIN32)
    static const uint64_t freq = []() -> uint64_t {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        return li.QuadPart > 0 ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
    }();
    return freq;
#elif defined(__APPLE__)
    return 1000000000ULL; // clock_gettime_nsec_np(CLOCK_UPTIME_RAW) yields exact nanoseconds
#else
    return 1000000000ULL;
#endif
}

inline uint64_t mts_qpc_now() noexcept {
#if defined(_WIN32)
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
#elif defined(__APPLE__)
    return static_cast<uint64_t>(clock_gettime_nsec_np(CLOCK_UPTIME_RAW));
#else
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
#endif
}

inline uint64_t mts_monotonic_ns() noexcept {
#if defined(_WIN32)
    const uint64_t ticks = mts_qpc_now();
    const uint64_t freq  = mts_qpc_freq();
    const uint64_t sec   = ticks / freq;
    const uint64_t rem   = ticks % freq;
    return sec * 1000000000ULL + (rem * 1000000000ULL) / freq;
#else
    return mts_qpc_now();
#endif
}

inline uint64_t mts_monotonic_us() noexcept {
    return mts_monotonic_ns() / 1000ULL;
}

inline double mts_monotonic_ms() noexcept {
    return static_cast<double>(mts_monotonic_ns()) / 1000000.0;
}

} // namespace mts
