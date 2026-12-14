#pragma once
#include "mac_module.h"
#include <cstddef>
#include <cstdint>

namespace mts::mac {

struct MacPerfLevelDesc {
    const char* name;
    uint32_t    physical_cores;
    uint64_t    l2_bytes;
};

// Classify Apple Silicon perflevel clusters (2-tier M1-M4/M5 base and 3-tier
// M5 Pro/Max Super + Performance + Efficiency) into P-core vs E-core totals.
MacCpuTopology mac_classify_perflevels(
    const MacPerfLevelDesc* levels,
    size_t                  level_count,
    uint64_t                total_phys_fallback,
    uint64_t                fallback_l2_bytes,
    uint64_t                cntfrq_hz) noexcept;

// Query Apple Silicon physical core counts (total, P-cores, E-cores),
// P-cluster L2 cache size, and ARM generic timer frequency (`cntfrq_el0`).
MacCpuTopology mac_detect_topology() noexcept;

// Read ARM64 virtual timer frequency (`cntfrq_el0`, 24 MHz on Apple Silicon).
inline uint64_t mac_read_cntfrq_hz() noexcept {
    uint64_t freq = 0;
#if defined(__aarch64__)
    asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
#endif
    return freq ? freq : 24000000ULL;
}

// Read ARM64 monotonic virtual counter (`cntvct_el0`, 1-cycle register read, 0 syscalls).
#ifndef MTS_MAC_HAS_READ_CNTVCT
#define MTS_MAC_HAS_READ_CNTVCT 1
inline uint64_t mac_read_cntvct() noexcept {
    uint64_t cnt = 0;
#if defined(__aarch64__)
    asm volatile("mrs %0, cntvct_el0" : "=r"(cnt));
#endif
    return cnt;
}
#endif

// Convert `cntvct_el0` tick delta into microseconds without 64-bit overflow.
inline uint64_t mac_ticks_to_us(uint64_t delta_ticks, uint64_t freq_hz) noexcept {
    if (freq_hz == 0) freq_hz = 24000000ULL;
    return static_cast<uint64_t>((static_cast<__uint128_t>(delta_ticks) * 1000000ULL) / freq_hz);
}

} // namespace mts::mac
