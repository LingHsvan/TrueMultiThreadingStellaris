#pragma once

#include "pal_platform.h"

#include <cstdint>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#endif

namespace mts {

#if defined(__aarch64__) || defined(_M_ARM64)

// 2x-unrolled 128-bit NEON exact 32-bit ID search.
// Returns index in [0, count) or -1 if not found.
MTS_FORCEINLINE int32_t neon_find_i32_idx(const int32_t* ids, int32_t count, int32_t target) noexcept {
    const int32x4_t v_target = vdupq_n_s32(target);
    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const uint32x4_t cmp0 = vceqq_s32(vld1q_s32(ids + i), v_target);
        const uint32x4_t cmp1 = vceqq_s32(vld1q_s32(ids + i + 4), v_target);
        const uint32x4_t any  = vorrq_u32(cmp0, cmp1);
        if (vmaxvq_u32(any) != 0u) {
            const uint16x8_t packed16 = vcombine_u16(vmovn_u32(cmp0), vmovn_u32(cmp1));
            const uint8x8_t  packed8  = vmovn_u16(packed16);
            uint64_t mask = 0;
            __builtin_memcpy(&mask, &packed8, sizeof(mask));
            if (mask != 0ULL) {
                return i + (static_cast<int32_t>(__builtin_ctzll(mask)) >> 3);
            }
        }
    }
    for (; i + 4 <= count; i += 4) {
        const uint32x4_t cmp = vceqq_s32(vld1q_s32(ids + i), v_target);
        if (vmaxvq_u32(cmp) != 0u) {
            for (int32_t k = 0; k < 4; ++k) {
                if (ids[i + k] == target) return i + k;
            }
        }
    }
    for (; i < count; ++i) {
        if (ids[i] == target) return i;
    }
    return -1;
}

#endif // __aarch64__

} // namespace mts
