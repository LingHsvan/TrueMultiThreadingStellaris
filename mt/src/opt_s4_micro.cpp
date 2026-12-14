#include "opt_s4_micro.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <immintrin.h>
#include <intrin.h>
#include <vector>
#include <windows.h>
#include <xmmintrin.h>

namespace mts {

// ============================================================================
// Pure Mathematical & Core Helpers (tested directly in mt/test/test_s4_micro.cpp)
// ============================================================================

uint32_t s4_crandom_eval_exact(uint32_t seed, uint32_t counter) {
    // Exact bit-for-bit match of Stellaris 0x01c3e32e..0x01c3e383 (CRandom::GenerateBatch).
    uint32_t x = seed - counter * 0x4ad685b3u;
    x ^= (x >> 8);
    x += 0x68e31da4u;
    x ^= (x << 8);
    x *= 0x1b56c4e9u;
    x ^= (x >> 8);
    x *= 0x92d68ca2u;
    x ^= (x >> 8);
    return x & 0x7fffffffu;
}

uint32_t s4_murmur3_u32_exact(const uint32_t* data, int32_t count) {
    // Exact bit-for-bit match of Stellaris 0x01d06850(seed=0, data, count*4) -> 0x01d066b0.
    if (count <= 0 || !data) return 0u;
    uint32_t h = 0u;
    for (int32_t i = 0; i < count; ++i) {
        uint32_t k = data[i] * 0xcc9e2d51u;
        k = _rotl(k, 15);
        k *= 0x1b873593u;
        h ^= k;
        h = _rotl(h, 13);
        h = (h + 0xfaddaf14u) * 5u; // identical to h*5 + 0xe6546b64
    }
    h ^= static_cast<uint32_t>(count) * 4u;
    h ^= (h >> 16);
    h *= 0x85ebca6bu;
    h ^= (h >> 13);
    h *= 0xc2b2ae35u;
    h ^= (h >> 16);
    return h;
}

int64_t s4m_fixed_mul_exact(int64_t a, int64_t b) {
    constexpr uint64_t kMulOff  = 0xb504f333ULL;
    constexpr uint64_t kMulSpan = 0x16a09e666ULL;
    if ((static_cast<uint64_t>(a) + kMulOff) <= kMulSpan &&
        (static_cast<uint64_t>(b) + kMulOff) <= kMulSpan) {
        return (a * b) / kS4FixedScale;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / kS4FixedScale;
    const int64_t r  = hi - q * kS4FixedScale;
    return (r * lo) / kS4FixedScale + q * lo;
}

int64_t s4_fixed_div_exact(int64_t num, int64_t den) {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL;
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * kS4FixedScale) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) {
        return num / (den / kS4FixedScale);
    }
    const int64_t n_hi = (num / kS4FixedScale) * kS4FixedScale;
    const int64_t n_lo = num - n_hi;
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    return (n_lo * kS4FixedScale) / den + (r1 * kS4FixedScale) / den + q1 * kS4FixedScale;
}

int64_t s4_sin_quarter_taylor_exact(int64_t x) {
    int64_t term = x;
    int64_t sum  = 0;
    int32_t fact = 1;
    int32_t k    = 2;
    bool    add  = true;
    for (int iter = 0; iter < 3; ++iter) {
        const int64_t q = term / static_cast<int64_t>(fact);
        sum = add ? (sum + q) : (sum - q);
        const int64_t t1 = s4m_fixed_mul_exact(term, x);
        term = s4m_fixed_mul_exact(t1, x);
        add = !add;
        fact *= k * (k + 1);
        k += 2;
    }
    return sum;
}

void s4_build_sin_quarter_lut(int32_t* out_lut) {
    if (!out_lut) return;
    for (size_t i = 0; i < kS4SinLutSize; ++i) {
        out_lut[i] = static_cast<int32_t>(s4_sin_quarter_taylor_exact(static_cast<int64_t>(i)));
    }
}

int64_t s4_fixed_sin_lut(int64_t angle, const int32_t* lut) {
    int64_t r = angle % kS4FixedTwoPiMod;
    if (r < 0) r += kS4FixedTwoPiMod;
    bool neg = false;
    if (r > kS4FixedPiFold) {
        r -= kS4FixedPiFold;
        neg = true;
    }
    if (r > kS4FixedPiHalfMax) {
        r = 0x4cb30LL - r;
    }
    const int64_t val = static_cast<int64_t>(lut[static_cast<size_t>(r)]);
    return neg ? -val : val;
}

int64_t s4_fixed_cos_lut(int64_t angle, const int32_t* lut) {
    return s4_fixed_sin_lut(angle + kS4FixedPiHalfMax, lut);
}

int64_t s4_isqrt64_exact(int64_t n) {
    if (n <= 1) return n;
    const uint64_t un = static_cast<uint64_t>(n);
    uint64_t r = static_cast<uint64_t>(std::sqrt(static_cast<double>(un)));
    while ((r + 1ULL) * (r + 1ULL) <= un) {
        ++r;
    }
    while (r * r > un) {
        --r;
    }
    return static_cast<int64_t>(r);
}

int64_t s4_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                    int64_t two_pi, int64_t turn_divisor) {
    int64_t diff = target_angle - cur_angle;
    if (diff == 0 && max_turn >= 0) {
        return 0;
    }
    if (two_pi > 0) {
        while (diff > kS4FixedPiWrap)  diff -= two_pi;
        while (diff < -kS4FixedPiWrap) diff += two_pi;
    }
    const int64_t abs_diff = (diff < 0) ? -diff : diff;
    int64_t ratio = s4_fixed_div_exact(abs_diff, turn_divisor);
    if (ratio > kS4FixedScale) ratio = kS4FixedScale;
    const int64_t step = s4m_fixed_mul_exact(diff, ratio);
    const int64_t neg_max = -max_turn;
    if (step < neg_max) return neg_max;
    if (step > max_turn) return max_turn;
    return step;
}

uint32_t s4m_fnv1a_u32(uint32_t key) {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x1000193u;
    return h;
}

const uint8_t* s4_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id) {
    if (!map_hdr) return nullptr;
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(map_hdr + 0x08);
    const int32_t  count   = *reinterpret_cast<const int32_t*>(map_hdr + 0x10);
    if (!buckets || count <= 0) return nullptr;
    const int32_t  mask    = *reinterpret_cast<const int32_t*>(map_hdr + 0x14);
    const uint32_t hash    = s4m_fnv1a_u32(fleet_id);
    const int64_t  idx     = static_cast<int64_t>(static_cast<int32_t>(hash) & mask);
    const uint8_t* b       = buckets + idx * 0xC0LL;
    uint8_t psl = 1;
    if (b[0x04] < psl) return nullptr;
    for (;;) {
        if (*reinterpret_cast<const uint32_t*>(b + 0x08) == fleet_id) {
            return (b[0x04] == 0xFFu) ? nullptr : (b + 0x10);
        }
        b += 0xC0;
        ++psl;
        if (psl > b[0x04]) return nullptr;
    }
}

S4HangarModResult s4_scan_hangar_mods_scalar(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count) {
    S4HangarModResult r{};
    if (!ids || !vals_stride16 || count <= 0) return r;
    for (int32_t i = 0; i < count; ++i) {
        const uint32_t id = ids[i];
        if (id == 0x1bfu && !r.found_1bf) {
            r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1bf = true;
            if (r.found_1c0 && r.found_1c1) break;
        } else if (id == 0x1c0u && !r.found_1c0) {
            r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c0 = true;
            if (r.found_1bf && r.found_1c1) break;
        } else if (id == 0x1c1u && !r.found_1c1) {
            r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c1 = true;
            if (r.found_1bf && r.found_1c0) break;
        }
    }
    return r;
}

S4HangarModResult s4_scan_hangar_mods_avx2(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count) {
    S4HangarModResult r{};
    if (!ids || !vals_stride16 || count <= 0) return r;

    int32_t i = 0;
    if (count >= 8) {
        const __m256i v1bf = _mm256_set1_epi32(0x1bf);
        const __m256i v1c0 = _mm256_set1_epi32(0x1c0);
        const __m256i v1c1 = _mm256_set1_epi32(0x1c1);
        for (; i + 8 <= count; i += 8) {
            const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i m0 = _mm256_cmpeq_epi32(v, v1bf);
            const __m256i m1 = _mm256_cmpeq_epi32(v, v1c0);
            const __m256i m2 = _mm256_cmpeq_epi32(v, v1c1);
            const __m256i any = _mm256_or_si256(_mm256_or_si256(m0, m1), m2);
            if (!_mm256_testz_si256(any, any)) {
                if (!r.found_1bf) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m0));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1bf = true;
                    }
                }
                if (!r.found_1c0) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m1));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1c0 = true;
                    }
                }
                if (!r.found_1c1) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m2));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1c1 = true;
                    }
                }
                if (r.found_1bf && r.found_1c0 && r.found_1c1) {
                    return r;
                }
            }
        }
    }

    for (; i < count; ++i) {
        const uint32_t id = ids[i];
        if (id == 0x1bfu && !r.found_1bf) {
            r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1bf = true;
        } else if (id == 0x1c0u && !r.found_1c0) {
            r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c0 = true;
        } else if (id == 0x1c1u && !r.found_1c1) {
            r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c1 = true;
        }
    }
    return r;
}

void s4_compute_hangar_update_exact(const S4HangarUpdateParams& p,
                                    const S4HangarModResult& mods,
                                    int64_t* out_craft,
                                    int64_t* out_cooldown) {
    // 1. Regen rate per micro-tick (matches 0x00730079..0x0073023c)
    int64_t v_1bf = 0;
    if (mods.found_1bf) {
        v_1bf = mods.val_1bf;
        if (p.clamp_1bf) {
            if (v_1bf < 0) v_1bf = 0;
            else if (v_1bf > kS4FixedScale) v_1bf = kS4FixedScale;
        }
    }
    const int64_t regen_mult = v_1bf + kS4FixedScale;
    const int64_t regen_day  = s4m_fixed_mul_exact(regen_mult, p.base_regen);
    const int64_t regen_tick = s4_fixed_div_exact(regen_day, 1000000LL); // / 10.0 fixed

    // 2. Max strike craft count (matches 0x00bc3e40..0x00bc4002)
    int64_t v_1c1 = 0;
    if (mods.found_1c1) {
        v_1c1 = mods.val_1c1;
        if (p.clamp_1c1) {
            if (v_1c1 < 0) v_1c1 = 0;
            else if (v_1c1 > kS4FixedScale) v_1c1 = kS4FixedScale;
        }
    }
    int64_t count_mult = v_1c1 + kS4FixedScale;
    if (p.min_count_mult > count_mult) count_mult = p.min_count_mult;
    const int64_t base_fixed = static_cast<int64_t>(p.base_count) * kS4FixedScale;
    int64_t scaled = s4m_fixed_mul_exact(base_fixed, count_mult);

    int64_t v_1c0 = 0;
    if (mods.found_1c0) {
        v_1c0 = mods.val_1c0;
        if (p.clamp_1c0) {
            if (v_1c0 < 0) v_1c0 = 0;
            else if (v_1c0 > kS4FixedScale) v_1c0 = kS4FixedScale;
        }
    }
    scaled += v_1c0;

    // Exact floor(scaled / 100000) matching 0x00bc3fc6..0x00bc3ff5
    int64_t q = scaled / kS4FixedScale;
    if ((scaled - q * kS4FixedScale) != 0 && scaled < 0) {
        --q;
    }
    const int64_t max_craft_fixed = static_cast<int64_t>(static_cast<int32_t>(q)) * kS4FixedScale;

    int64_t new_craft = p.cur_craft + regen_tick;
    if (new_craft > max_craft_fixed) new_craft = max_craft_fixed;

    int64_t new_cd = p.cur_cooldown + 10000LL;
    if (new_cd > p.max_cooldown) new_cd = p.max_cooldown;

    *out_craft    = new_craft;
    *out_cooldown = new_cd;
}

// ============================================================================
// Audited Signatures & Verification Descriptor Table (compatible w/ verify_all.py)
// ============================================================================
namespace {

// 5 Detour prologues (all pdata=True, clean 5B stolen)
constexpr uint8_t kSigFleetMoveMgrMicro[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53
};
constexpr uint8_t kSigShipAuraMgrMicro[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
constexpr uint8_t kSigUpdateShipParallelTop[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x56
};
constexpr uint8_t kSigCombatParDispatch[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x44, 0x89, 0x4c, 0x24, 0x20, 0x89, 0x54
};
constexpr uint8_t kSigHangarMicroUpdate[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x48, 0x89, 0x6c, 0x24, 0x20, 0x57, 0x41
};

// 2 Verified mid-function patch blocks inside CGameState::MicroUpdate (0x002ef750)
// S4M5 @ 0x002ef97f (9B): test r15d, r15d; jle 0x1402efa25
constexpr uint8_t kPatchExpPhase3Combat[9] = {
    0x45, 0x85, 0xff,
    0x0f, 0x8e, 0x9d, 0x00, 0x00, 0x00
};
// S4M3 @ 0x002f003b (23B): mov rdi, [r13+0x338]; movsxd rax, [r13+0x344]; lea r15, [rdi+rax*4]; cmp rdi, r15; je 0x1402f00bd
constexpr uint8_t kPatchExpPhase5ShipPtr[23] = {
    0x49, 0x8b, 0xbd, 0x38, 0x03, 0x00, 0x00,
    0x49, 0x63, 0x85, 0x44, 0x03, 0x00, 0x00,
    0x4c, 0x8d, 0x3c, 0x87,
    0x49, 0x3b, 0xff,
    0x74, 0x6b
};

constexpr S4MicroHookVerifyEntry kS4MicroVerifyTable[] = {
    { "S4_FleetMoveMgr_Micro",    s4_micro_rva::kFleetMoveMgrMicro,       kSigFleetMoveMgrMicro,     sizeof(kSigFleetMoveMgrMicro),     false },
    { "S4_ShipAuraMgr_Micro",     s4_micro_rva::kShipAuraMgrMicro,        kSigShipAuraMgrMicro,      sizeof(kSigShipAuraMgrMicro),      false },
    { "S4_MicroPhase5ShipPtr",    s4_micro_rva::kMicroPhase5ShipPtrPatch, kPatchExpPhase5ShipPtr,    sizeof(kPatchExpPhase5ShipPtr),    true  },
    { "S4_UpdateShipParallelTop", s4_micro_rva::kUpdateShipParallelTop,   kSigUpdateShipParallelTop, sizeof(kSigUpdateShipParallelTop), false },
    { "S4_CombatParDispatch",     s4_micro_rva::kCombatParDispatch,       kSigCombatParDispatch,     sizeof(kSigCombatParDispatch),     false },
    { "S4_MicroPhase3Combat",     s4_micro_rva::kMicroPhase3CombatPatch,  kPatchExpPhase3Combat,     sizeof(kPatchExpPhase3Combat),     true  },
    { "S4_HangarMicroUpdate",     s4_micro_rva::kHangarMicroUpdate,       kSigHangarMicroUpdate,     sizeof(kSigHangarMicroUpdate),     false },
};

// ============================================================================
// Function Pointer Typedefs
// ============================================================================
using FleetMoveMgrFn      = void     (__fastcall*)(void* a1, void* a2);
using ShipAuraMgrFn       = void     (__fastcall*)();
using UpdateShipParTopFn  = void     (__fastcall*)(void* a1, void* a2);
using CombatParDispatchFn = void     (__fastcall*)(void* ctx, int32_t unused_edx, int32_t count, int32_t unused_r9d);
using HangarMicroFn       = void     (__fastcall*)(uint8_t* hangar, const void* ctx);

using FleetMoveP1BodyFn   = void     (__fastcall*)(uint8_t* fm);
using FleetMoveP2BodyFn   = void     (__fastcall*)(uint8_t* fm);
using FleetMovePostFn     = void     (__fastcall*)(uint8_t* fm);
using FleetHasArrivedFn   = uint8_t  (__fastcall*)(uint8_t* fm);
using DefaultMoveTempFn   = void*    (__fastcall*)(void* dst);
using AssignMoveTempFn    = void*    (__fastcall*)(void* dst, const void* src);
using ShipCombatMoveFn    = void     (__fastcall*)(uint8_t* ship, uint8_t* pos, int64_t* ang, int64_t* dir, int64_t* spd, uint32_t* extra);
using FleetCheckCombat1Fn = uint8_t  (__fastcall*)(uint8_t* fleet);
using FleetCheckCombat2Fn = uint8_t  (__fastcall*)(uint8_t* fleet, uint32_t order_type, void* pred);
using ShipMicroParBodyFn  = void     (__fastcall*)(uint8_t* ship, uint32_t rng, const void* cache);
using CombatParBodyFn     = void     (__fastcall*)(uint8_t* combat);
using CombatSerialBodyFn  = void     (__fastcall*)(uint8_t* combat);
using AuraBufResizeFn     = void     (__fastcall*)(void* unused_rcx, int32_t new_size);
using ShipAuraPhase2Fn    = void     (__fastcall*)(uint8_t* ship, const void* arr0, const void* arr2, const void* arr1, int32_t sum);
using AuraP2DispatchFn    = void     (__fastcall*)(void* pfor_cfg, void* ctx, void* task_pool);
using PdxArrU32InsertFn   = void     (__fastcall*)(void* arr, int32_t idx, const uint32_t* val);
using PdxArrPtrPushFn     = void*    (__fastcall*)(void* arr, void* const* val);
using ShipGetOwnerFn      = uint8_t* (__fastcall*)(uint8_t* ship);
using CountryHostileFn    = uint8_t  (__fastcall*)(uint8_t* c1, uint8_t* c2);
using CountryFriendlyFn   = uint8_t  (__fastcall*)(uint8_t* c1, uint8_t* c2, uint8_t flag);
using CoordGetGalObjFn    = uint8_t* (__fastcall*)(const uint8_t* coord);
using CoordUpdateZFn      = void     (__fastcall*)(uint8_t* coord);
using FixedAtan2Fn        = int64_t* (__fastcall*)(int64_t* out, const int64_t* y, const int64_t* x);
using GetDebugTrackerFn   = void*    (__fastcall*)();
using FlushDebugTrackerFn = void     (__fastcall*)(void* tracker);
using DbgTrackerLogRngFn  = void     (__fastcall*)(const char* file, int32_t line, const char* fmt, int32_t count, uint32_t last_val);
using Murmur3HashFn       = uint32_t (__fastcall*)(uint32_t seed, const void* data, int32_t len);
using CRandomGenBatchFn   = void     (__fastcall*)(const char* file, int32_t line, uint32_t* out, uint32_t count);
using VtableBoolFn        = uint8_t  (__fastcall*)(void* self);
using VtablePtrFn         = uint8_t* (__fastcall*)(void* self);

// ============================================================================
// Zero-Contention 128B-Padded Per-Thread Telemetry Counters
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(128) S4MicroTlsCounters {
    uint64_t m6_hangar_fast       = 0;
    uint64_t m6_hangar_unchanged  = 0;
    uint64_t m6_hangar_combat_fb  = 0;
    uint64_t verify_checked       = 0;
    uint64_t verify_mismatches    = 0;
};
#pragma warning(pop)

constexpr uint32_t kS4MaxCounterThreads = 256u;

// ============================================================================
// Persistent CCD0-Pinned CreateThread Worker Pool (valid PE .tls, 2-phase barrier,
// warm intra-MicroUpdate spin + instant park outside MicroUpdate = 0% idle CPU)
// ============================================================================
class S4MicroWorkerPool {
public:
    static constexpr uint32_t kMaxWorkers = 16u;

    using WorkFn = void (*)(uint32_t tid, uint32_t nthreads, void* user_ctx);

    void configure(uint32_t desired_total, bool pin_vcache, uint64_t vcache_mask) {
        if (desired_total < 1u) desired_total = 1u;
        if (desired_total > kMaxWorkers) desired_total = kMaxWorkers;
        total_threads_ = desired_total;
        pin_vcache_    = pin_vcache;
        vcache_mask_   = vcache_mask;
    }

    uint32_t total_threads() const { return total_threads_; }

    void set_keep_warm(bool warm) {
        keep_warm_ = warm ? 1 : 0;
        _ReadWriteBarrier();
    }

    void dispatch(WorkFn fn, void* user_ctx) {
        if (total_threads_ <= 1u) {
            fn(0u, 1u, user_ctx);
            return;
        }
        ensure_started();
        if (bg_count_ == 0u) {
            fn(0u, 1u, user_ctx);
            return;
        }
        const uint32_t nt = bg_count_ + 1u;
        cur_fn1_     = fn;
        cur_fn2_     = nullptr;
        cur_ctx_     = user_ctx;
        pending_     = static_cast<LONG>(bg_count_);
        _ReadWriteBarrier();

        AcquireSRWLockExclusive(&lock_);
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        fn(0u, nt, user_ctx);
        wait_done();
    }

    void dispatch_two_phase(WorkFn fn1, WorkFn fn2, void* user_ctx) {
        if (total_threads_ <= 1u) {
            fn1(0u, 1u, user_ctx);
            fn2(0u, 1u, user_ctx);
            return;
        }
        ensure_started();
        if (bg_count_ == 0u) {
            fn1(0u, 1u, user_ctx);
            fn2(0u, 1u, user_ctx);
            return;
        }
        const uint32_t nt = bg_count_ + 1u;
        cur_fn1_      = fn1;
        cur_fn2_      = fn2;
        cur_ctx_      = user_ctx;
        barrier_rem_  = static_cast<LONG>(nt);
        barrier_go_   = 0;
        pending_      = static_cast<LONG>(bg_count_);
        _ReadWriteBarrier();

        AcquireSRWLockExclusive(&lock_);
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        fn1(0u, nt, user_ctx);
        phase_barrier();
        fn2(0u, nt, user_ctx);
        wait_done();
    }

    void shutdown(bool process_terminating) {
        if (!started_) return;
        keep_warm_ = 0;
        if (process_terminating) {
            started_  = false;
            bg_count_ = 0;
            return;
        }
        AcquireSRWLockExclusive(&lock_);
        stop_ = true;
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        if (bg_count_ > 0u) {
            WaitForMultipleObjects(bg_count_, handles_, TRUE, 5000u);
            for (uint32_t i = 0; i < bg_count_; ++i) {
                if (handles_[i]) {
                    CloseHandle(handles_[i]);
                    handles_[i] = nullptr;
                }
            }
        }
        bg_count_ = 0;
        started_  = false;
        stop_     = false;
    }

private:
    struct WorkerArg {
        S4MicroWorkerPool* pool;
        uint32_t           idx;
    };

    void ensure_started() {
        if (started_) return;
        InitializeSRWLock(&lock_);
        InitializeConditionVariable(&cv_work_);
        stop_  = false;
        epoch_ = 0;

        const uint32_t want_bg = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
        uint32_t created = 0;
        for (uint32_t i = 0; i < want_bg; ++i) {
            args_[i].pool = this;
            args_[i].idx  = i + 1u;
            HANDLE h = CreateThread(nullptr, 0, &worker_entry, &args_[i], 0, nullptr);
            if (h != nullptr) {
                handles_[created] = h;
                if (pin_vcache_ && vcache_mask_ != 0) {
                    SetThreadAffinityMask(handles_[created], static_cast<DWORD_PTR>(vcache_mask_));
                }
                ++created;
            }
        }
        bg_count_ = created;
        started_  = true;
    }

    void phase_barrier() {
        if (InterlockedDecrement(&barrier_rem_) == 0) {
            InterlockedExchange(&barrier_go_, 1);
            return;
        }
        uint32_t spins = 0;
        while (InterlockedCompareExchange(&barrier_go_, 0, 0) == 0) {
            if (spins < 8192u) {
                _mm_pause();
                ++spins;
            } else {
                SwitchToThread();
            }
        }
    }

    void wait_done() {
        uint32_t spins = 0;
        while (InterlockedCompareExchange(&pending_, 0, 0) > 0) {
            if (spins < 4096u) {
                _mm_pause();
                ++spins;
            } else {
                SwitchToThread();
            }
        }
    }

    static DWORD WINAPI worker_entry(LPVOID p) {
        auto* arg = static_cast<WorkerArg*>(p);
        arg->pool->worker_loop(arg->idx);
        return 0;
    }

    void worker_loop(uint32_t my_idx) {
        uint64_t seen_epoch = 0;
        for (;;) {
            // Brief warm spin ONLY while inside MicroUpdate; park immediately outside (0% CPU!)
            uint32_t spins = 0;
            while (seen_epoch == epoch_ && !stop_ && keep_warm_ != 0 && spins < 6144u) {
                _mm_pause();
                ++spins;
            }
            if (seen_epoch == epoch_ && !stop_) {
                AcquireSRWLockExclusive(&lock_);
                while (seen_epoch == epoch_ && !stop_) {
                    SleepConditionVariableSRW(&cv_work_, &lock_, INFINITE, 0);
                }
                ReleaseSRWLockExclusive(&lock_);
            }
            if (stop_) return;
            seen_epoch = epoch_;
            WorkFn fn1 = cur_fn1_;
            WorkFn fn2 = cur_fn2_;
            void*  ctx = cur_ctx_;
            const uint32_t nt = bg_count_ + 1u;
            if (fn1) {
                fn1(my_idx, nt, ctx);
            }
            if (fn2) {
                phase_barrier();
                fn2(my_idx, nt, ctx);
            }
            InterlockedDecrement(&pending_);
        }
    }

    SRWLOCK            lock_          = SRWLOCK_INIT;
    CONDITION_VARIABLE cv_work_       = CONDITION_VARIABLE_INIT;
    volatile uint64_t  epoch_         = 0;
    volatile bool      stop_          = false;
    volatile LONG      keep_warm_     = 0;
    volatile LONG      pending_       = 0;
    volatile LONG      barrier_rem_   = 0;
    volatile LONG      barrier_go_    = 0;
    WorkFn             cur_fn1_       = nullptr;
    WorkFn             cur_fn2_       = nullptr;
    void*              cur_ctx_       = nullptr;
    uint32_t           total_threads_ = 1u;
    uint32_t           bg_count_      = 0u;
    bool               started_       = false;
    bool               pin_vcache_    = false;
    uint64_t           vcache_mask_   = 0;
    HANDLE             handles_[kMaxWorkers] = {};
    WorkerArg          args_[kMaxWorkers]    = {};
};

// ============================================================================
// Module Global State
// ============================================================================
struct alignas(8) S4EmptyCombatCache {
    uint8_t raw[0xB0];
};
static_assert(sizeof(S4EmptyCombatCache) == 0xB0, "S4EmptyCombatCache must be 0xB0 bytes");

struct S4MicroState {
    uintptr_t exe_base            = 0;
    MtLogFn   log_fn              = nullptr;
    bool      enabled             = false;
    bool      installed           = false;
    bool      has_avx2            = false;
    uint32_t  hooks_ok            = 0;
    uint32_t  hooks_failed        = 0;

    bool      feat_fleetmove      = false;
    bool      feat_aura           = false;
    bool      feat_shipptr        = false;
    bool      feat_shippar        = false;
    bool      feat_combat         = false;
    bool      feat_hangar         = false;
    uint64_t  verify_limit        = 0;
    volatile LONG64 verify_f1_budget     = 0;
    volatile LONG64 verify_murmur_budget = 0;
    volatile LONG64 verify_hangar_budget = 0;

    // Original trampolines (5 detours)
    FleetMoveMgrFn      orig_fleet_move_mgr  = nullptr;
    ShipAuraMgrFn       orig_ship_aura_mgr   = nullptr;
    UpdateShipParTopFn  orig_ship_par_top    = nullptr;
    CombatParDispatchFn orig_combat_par_disp = nullptr;
    HangarMicroFn       orig_hangar_micro    = nullptr;

    // Direct internal Stellaris function pointers
    FleetMoveP1BodyFn   fn_fleet_move_p1     = nullptr;
    FleetMoveP2BodyFn   fn_fleet_move_p2     = nullptr;
    FleetMovePostFn     fn_fleet_move_post   = nullptr;
    FleetHasArrivedFn   fn_fleet_has_arrived = nullptr;
    DefaultMoveTempFn   fn_default_move_temp = nullptr;
    AssignMoveTempFn    fn_assign_move_temp  = nullptr;
    ShipCombatMoveFn    fn_ship_combat_move  = nullptr;
    FleetCheckCombat1Fn fn_fleet_chk_c1      = nullptr;
    FleetCheckCombat2Fn fn_fleet_chk_c2      = nullptr;
    ShipMicroParBodyFn  fn_ship_par_body     = nullptr;
    CombatParBodyFn     fn_combat_par_body   = nullptr;
    CombatSerialBodyFn  fn_combat_ser_body   = nullptr;
    AuraBufResizeFn     fn_aura_buf_resize   = nullptr;
    ShipAuraPhase2Fn    fn_ship_aura_p2      = nullptr;
    AuraP2DispatchFn    fn_aura_p2_dispatch  = nullptr;
    PdxArrU32InsertFn   fn_pdx_u32_insert    = nullptr;
    PdxArrPtrPushFn     fn_pdx_ptr_push      = nullptr;
    ShipGetOwnerFn      fn_ship_get_owner    = nullptr;
    CountryHostileFn    fn_country_hostile   = nullptr;
    CountryFriendlyFn   fn_country_friendly  = nullptr;
    CoordGetGalObjFn    fn_coord_get_gal     = nullptr;
    CoordUpdateZFn      fn_coord_update_z    = nullptr;
    FixedAtan2Fn        fn_fixed_atan2       = nullptr;
    GetDebugTrackerFn   fn_get_dbg_tracker   = nullptr;
    FlushDebugTrackerFn fn_flush_dbg_tracker = nullptr;
    DbgTrackerLogRngFn  fn_dbg_tracker_log   = nullptr;
    Murmur3HashFn       fn_murmur3_hash      = nullptr;
    CRandomGenBatchFn   fn_crandom_gen_batch = nullptr;

    // Static reusable templates & LUT
    S4EmptyCombatCache empty_cache = {};
    uint8_t            default_move_temp[0x100] = {};
    volatile LONG      default_move_temp_ready  = 0;
    int32_t*           sin_lut = nullptr;
    bool               aura_statics_ready = false;

    // Persistent worker pool & reusable buffers (0 per-tick heap churn!)
    S4MicroWorkerPool     pool;
    std::vector<uint8_t*> fleet_moves;
    std::vector<uint32_t> f3_active_buckets[S4MicroWorkerPool::kMaxWorkers];
    std::vector<uint32_t> f5_dirty_ships[S4MicroWorkerPool::kMaxWorkers];
    std::vector<uint8_t*> ship_ptr_buckets[S4MicroWorkerPool::kMaxWorkers];
    std::vector<uint8_t*> aura_fleets;
    std::vector<uint8_t*> aura_fleet_buckets[S4MicroWorkerPool::kMaxWorkers];
    std::vector<uint8_t*> aura_changed_fleets[S4MicroWorkerPool::kMaxWorkers];
    std::vector<uint8_t*> aura_dirty_ships;
    std::vector<uint8_t*> active_combats;

    // Zero-contention 128B-padded per-thread counter table
    DWORD               tls_idx   = TLS_OUT_OF_INDEXES;
    volatile LONG       tls_count = 0;
    S4MicroTlsCounters* tls_slots = nullptr;

    // Main-thread aggregated counters (updated ONLY on main thread after pool barrier!)
    uint64_t m1_calls                = 0;
    uint64_t m1_f1_fast_idle         = 0;
    uint64_t m1_f1_fallback_order    = 0;
    uint64_t m1_f2_fast_skip         = 0;
    uint64_t m1_f2_active            = 0;
    uint64_t m1_f3_skipped_idle      = 0;
    uint64_t m1_f3_ran               = 0;
    uint64_t m1_f4_stationary_zerowr = 0;
    uint64_t m1_f4_moving            = 0;
    uint64_t m1_f4_combat            = 0;
    uint64_t m1_f5_dirty_copyback    = 0;
    uint64_t m2_calls                = 0;
    uint64_t m2_fleets_hashed        = 0;
    uint64_t m2_fleets_changed       = 0;
    uint64_t m2_p2_skipped_empty     = 0;
    uint64_t m2_p2_ships_applied     = 0;
    uint64_t m3_calls                = 0;
    uint64_t m3_ships_resolved       = 0;
    uint64_t m4_calls                = 0;
    uint64_t m4_rng_o1_skipped       = 0;
    uint64_t m4_ships_combat_ran     = 0;
    uint64_t m4_fallbacks            = 0;
    uint64_t m5_par_calls            = 0;
    uint64_t m5_par_skipped_inactive = 0;
    uint64_t m5_par_ran              = 0;
    uint64_t m5_serial_calls         = 0;
    uint64_t m5_serial_skipped_noop  = 0;
    uint64_t m5_serial_ran           = 0;
    uint64_t verify_rng_checked      = 0;
    uint64_t verify_rng_mismatches   = 0;
};

S4MicroState g_s4m{};

// Fast TEB-backed TLS lookup (zero Win32 call overhead for slots 0..63)
inline S4MicroTlsCounters* get_s4_tls_counters() {
    const DWORD idx = g_s4m.tls_idx;
    if (idx == TLS_OUT_OF_INDEXES || !g_s4m.tls_slots) return nullptr;
    S4MicroTlsCounters* c = (idx < 64u)
        ? reinterpret_cast<S4MicroTlsCounters*>(__readgsqword(0x1480u + static_cast<unsigned long>(idx) * 8u))
        : static_cast<S4MicroTlsCounters*>(TlsGetValue(idx));
    if (c) return c;
    const LONG slot = InterlockedIncrement(&g_s4m.tls_count) - 1;
    if (slot >= 0 && static_cast<uint32_t>(slot) < kS4MaxCounterThreads) {
        c = &g_s4m.tls_slots[slot];
        TlsSetValue(idx, c);
        return c;
    }
    return nullptr;
}

bool detect_avx2_support() {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool has_osxsave = (info[2] & (1 << 27)) != 0;
    const bool has_avx     = (info[2] & (1 << 28)) != 0;
    if (!has_osxsave || !has_avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
}

// ============================================================================
// Audited Entity Pool & Inline Helpers
// ============================================================================
inline uint8_t* resolve_fleet_fast(const uint8_t* pool, uint8_t* null_fleet, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x30) == handle) {
                return obj;
            }
        }
    }
    return null_fleet;
}

inline uint8_t* resolve_ship_fast(const uint8_t* pool, uint8_t* null_ship, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x18) == handle) {
                return obj;
            }
        }
    }
    return null_ship;
}

inline uint8_t* resolve_country_fast(const uint8_t* pool, uint8_t* null_country, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x20) == handle) {
                return obj;
            }
        }
    }
    return null_country;
}

inline uint8_t* resolve_gal_obj_fast(const uint8_t* pool, uint8_t* null_gal, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x08) == handle) {
                return obj;
            }
        }
    }
    return null_gal;
}

inline void prefetch_fleet_slot(const uint8_t* pool, uint32_t handle, bool for_move) {
    if (!pool) return;
    const uint32_t idx = handle & 0xFFFFFFu;
    if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
        const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
        const uint8_t* obj = slots[static_cast<size_t>(idx) * 2u + 1u];
        if (obj) {
            _mm_prefetch(reinterpret_cast<const char*>(obj), _MM_HINT_T0);
            if (for_move) {
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x2c0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x510), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x690), _MM_HINT_T0);
            } else {
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x798), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x8e0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(obj + 0x1260), _MM_HINT_T0);
            }
        }
    }
}

inline void prefetch_ship_slot_hdr(const uint8_t* pool, uint32_t handle) {
    if (!pool) return;
    const uint32_t idx = handle & 0xFFFFFFu;
    if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
        const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
        const uint8_t* obj = slots[static_cast<size_t>(idx) * 2u + 1u];
        if (obj) {
            _mm_prefetch(reinterpret_cast<const char*>(obj), _MM_HINT_T0);
        }
    }
}

inline void prefetch_ship_slot_aura(const uint8_t* pool, uint32_t handle) {
    if (!pool) return;
    const uint32_t idx = handle & 0xFFFFFFu;
    if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
        const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
        const uint8_t* obj = slots[static_cast<size_t>(idx) * 2u + 1u];
        if (obj) {
            _mm_prefetch(reinterpret_cast<const char*>(obj), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(obj + 0x9c0), _MM_HINT_T0);
        }
    }
}

inline bool call_fleet_is_valid(uint8_t* fleet) {
    void* sub = fleet + 0x18;
    auto* vtbl = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<VtableBoolFn>(vtbl[4])(sub) != 0; // +0x20
}

inline bool call_ship_is_valid(uint8_t* ship) {
    auto* vtbl = *reinterpret_cast<void***>(ship);
    return reinterpret_cast<VtableBoolFn>(vtbl[4])(ship) != 0; // +0x20
}

inline bool call_ship_is_alive(uint8_t* ship) {
    void* sub = ship + 0x20;
    auto* vtbl = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<VtableBoolFn>(vtbl[14])(sub) != 0; // +0x70
}

inline bool call_gal_obj_is_valid(uint8_t* gal) {
    auto* vtbl = *reinterpret_cast<void***>(gal);
    return reinterpret_cast<VtableBoolFn>(vtbl[1])(gal) != 0; // +0x08
}

inline bool is_fleet_in_combat_ship_check(const uint8_t* fleet) {
    const uint8_t* combat_fleet = *reinterpret_cast<const uint8_t* const*>(fleet + 0x810);
    if (!combat_fleet) return false;
    if (*reinterpret_cast<const int32_t*>(combat_fleet + 0x32c) == 0) return false;
    return (*reinterpret_cast<const int32_t*>(fleet + 0x7b4) != 0);
}

// Exact inline of CFleet::IsInactiveOrDead (0x00d980c0)
inline bool is_fleet_inactive_inline(const uint8_t* fleet, const uint8_t* country_pool, uint8_t* null_country) {
    if (((*reinterpret_cast<const uint32_t*>(fleet + 0x1268) >> 21) & 1u) != 0u) return true;
    const int32_t nships = *reinterpret_cast<const int32_t*>(fleet + 0x32c);
    if (nships == 0) return true;
    if (*reinterpret_cast<const int32_t*>(fleet + 0x1340) == nships) return true;
    const uint8_t ftype = fleet[0x1280];
    // Exact check from 0x00d980ea..0x00d980f4: (ftype - 5) & 0xFA == 0 && ftype != 0xA -> active (types 5, 6, 9)
    if ((((static_cast<uint8_t>(ftype - 5u)) & 0xFAu) == 0u) && (ftype != 0xAu)) {
        return false;
    }
    uint8_t* owner = resolve_country_fast(country_pool, null_country, *reinterpret_cast<const uint32_t*>(fleet + 0x44c));
    void* sub = owner + 0x18;
    auto* vtbl = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<VtableBoolFn>(vtbl[1])(sub) == 0; // +0x08
}

inline void init_empty_combat_cache(S4EmptyCombatCache* out) {
    std::memset(out->raw, 0, sizeof(out->raw));
    const uintptr_t vt_u32 = g_s4m.exe_base + s4_micro_rva::kVtablePdxArrayU32;
    const uintptr_t vt_t1  = g_s4m.exe_base + s4_micro_rva::kVtablePdxArrayTarget1;
    const uintptr_t vt_t2  = g_s4m.exe_base + s4_micro_rva::kVtablePdxArrayTarget2;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x00) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x18) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x30) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x48) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x60) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x78) = vt_t1;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x90) = vt_t2;
}

inline void ensure_default_move_temp_built() {
    if (g_s4m.default_move_temp_ready == 2) return;
    if (InterlockedCompareExchange(&g_s4m.default_move_temp_ready, 1, 0) == 0) {
        std::memset(g_s4m.default_move_temp, 0, sizeof(g_s4m.default_move_temp));
        g_s4m.fn_default_move_temp(g_s4m.default_move_temp);
        InterlockedExchange(&g_s4m.default_move_temp_ready, 2);
    } else {
        while (g_s4m.default_move_temp_ready != 2) {
            _mm_pause();
        }
    }
}

inline bool is_move_temp_already_default(const uint8_t* p) {
    if (*reinterpret_cast<const int32_t*>(p + 0x00) != -1) return false;
    if (p[0x04] != 0 || p[0x08] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x20) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x28) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x30) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0x38) != -1 ||
        p[0x3c] != 0 || p[0x3d] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x50) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x58) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x60) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0x68) != -1 ||
        p[0x6c] != 0 || p[0x6d] != 0) return false;
    if (*reinterpret_cast<const int32_t*>(p + 0x78) != 0xa ||
        *reinterpret_cast<const int32_t*>(p + 0x7c) != -1) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x88) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x90) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x98) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xa0) != -1 ||
        p[0xa4] != 0 || p[0xa5] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0xb0) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xb8) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xc0) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xc8) != -1 ||
        p[0xcc] != 0 || p[0xcd] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0xd8) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xe0) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xe8) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xf0) != -1 ||
        p[0xf4] != 0 || p[0xf5] != 0 || p[0xf8] != 0) return false;
    return true;
}

inline void reset_move_temp_fast(uint8_t* fm) {
    uint8_t* dst = fm + 0x188;
    if (is_move_temp_already_default(dst)) return;
    ensure_default_move_temp_built();
    g_s4m.fn_assign_move_temp(dst, g_s4m.default_move_temp);
}

inline void normalize_angle_to_dir_exact(int64_t angle, int64_t* out_dx, int64_t* out_dy) {
    const int64_t y = s4_fixed_cos_lut(angle, g_s4m.sin_lut);
    const int64_t x = -s4_fixed_sin_lut(angle, g_s4m.sin_lut);
    if (x == 0 && y == 0) {
        *out_dx = 0;
        *out_dy = 0;
        return;
    }
    const int64_t sq  = x * x + y * y;
    const int64_t len = s4_isqrt64_exact(sq);
    *out_dx = s4_fixed_div_exact(x, len);
    *out_dy = s4_fixed_div_exact(y, len);
}

// ============================================================================
// S4M1: Persistent 8T CCD0 CFleetMoveManager::MicroUpdate (0x00f55bb0)
// ============================================================================
struct S4M1FleetCtx {
    const uint32_t* handles;
    uint8_t**       fleet_moves;
    int32_t         count;
    const uint8_t*  fleet_pool;
    uint8_t*        null_fleet;
    const uint8_t*  country_pool;
    uint8_t*        null_country;
    uint64_t        f1_fast_idle[S4MicroWorkerPool::kMaxWorkers];
    uint64_t        f1_fallback_order[S4MicroWorkerPool::kMaxWorkers];
    uint64_t        f2_fast_skip[S4MicroWorkerPool::kMaxWorkers];
    uint64_t        f2_active[S4MicroWorkerPool::kMaxWorkers];
    uint64_t        f3_skipped_idle[S4MicroWorkerPool::kMaxWorkers];
};

inline void run_f1_no_order_fast(uint8_t* fm) {
    reset_move_temp_fast(fm);
    if (*reinterpret_cast<const int32_t*>(fm + 0x180) == 2 &&
        g_s4m.fn_fleet_has_arrived(fm) != 0) {
        const uint8_t  has_sub = fm[0x170];
        const int32_t  orb_id  = *reinterpret_cast<const int32_t*>(fm + 0x168);
        const uint8_t  orb_ty  = fm[0x16c];
        *reinterpret_cast<int32_t*>(fm + 0x188) = orb_id;
        fm[0x18c] = orb_ty;
        if (has_sub != 0) {
            *reinterpret_cast<uint64_t*>(fm + 0x198) = *reinterpret_cast<const uint64_t*>(fm + 0x178);
            fm[0x190] = 1;
        } else if (fm[0x190] != 0) {
            fm[0x190] = 0;
        }
    }
    if (std::memcmp(fm + 0x260, fm + 0x58, 0x1E) != 0) {
        *reinterpret_cast<int64_t*>(fm + 0x260)  = *reinterpret_cast<const int64_t*>(fm + 0x58);
        *reinterpret_cast<int64_t*>(fm + 0x268)  = *reinterpret_cast<const int64_t*>(fm + 0x60);
        *reinterpret_cast<int64_t*>(fm + 0x270)  = *reinterpret_cast<const int64_t*>(fm + 0x68);
        *reinterpret_cast<uint32_t*>(fm + 0x278) = *reinterpret_cast<const uint32_t*>(fm + 0x70);
        fm[0x27c] = fm[0x74];
        fm[0x27d] = fm[0x75];
    }
    if (fm[0x280] != 0) {
        fm[0x280] = 0;
    }
}

void s4m1_f1_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M1FleetCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    const uint32_t* const handles = ctx->handles;
    uint8_t** const fleet_moves   = ctx->fleet_moves;
    const uint8_t* const fpool    = ctx->fleet_pool;
    uint8_t* const null_fleet     = ctx->null_fleet;

    uint64_t fast_idle = 0;
    uint64_t fb_order  = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            prefetch_fleet_slot(fpool, handles[i + 4], true);
        }
        uint8_t* const fleet = resolve_fleet_fast(fpool, null_fleet, handles[i]);
        uint8_t* const fm    = fleet + 0x510;
        fleet_moves[i] = fm;

        // Exact order-queue check from 0x00f585fe..0x00f58654
        uint8_t* ord = *reinterpret_cast<uint8_t**>(fleet + 0x2c8);
        bool has_move_ord = false;
        if (ord) {
            for (;;) {
                uint8_t* nxt = *reinterpret_cast<uint8_t**>(ord + 0x08);
                if (!nxt) break;
                auto* vtbl_n = *reinterpret_cast<void***>(nxt);
                if (reinterpret_cast<VtableBoolFn>(vtbl_n[7])(nxt) == 0) break; // +0x38
                ord = nxt;
            }
            auto* vtbl_o = *reinterpret_cast<void***>(ord);
            has_move_ord =
                (reinterpret_cast<VtableBoolFn>(vtbl_o[7])(ord) != 0) &&   // +0x38
                (reinterpret_cast<VtableBoolFn>(vtbl_o[33])(ord) != 0);    // +0x108
        }

        if (has_move_ord) {
            g_s4m.fn_fleet_move_p1(fm);
            ++fb_order;
        } else {
            if (g_s4m.verify_limit > 0 && InterlockedDecrement64(&g_s4m.verify_f1_budget) >= 0) {
                uint8_t saved_in[0x100];
                std::memcpy(saved_in, fm + 0x188, sizeof(saved_in));
                run_f1_no_order_fast(fm);
                uint8_t fast_out[0x100];
                std::memcpy(fast_out, fm + 0x188, sizeof(fast_out));
                std::memcpy(fm + 0x188, saved_in, sizeof(saved_in));
                g_s4m.fn_fleet_move_p1(fm);
                // Compare key active data fields: +0x188..+0x19f (orbit), +0x260..+0x27d (snap), +0x280 (flag)
                const bool ok =
                    (*reinterpret_cast<const int32_t*>(fast_out + 0x00) == *reinterpret_cast<const int32_t*>(fm + 0x188)) &&
                    (fast_out[0x04] == fm[0x18c]) &&
                    (fast_out[0x08] == fm[0x190]) &&
                    (fast_out[0x08] == 0 || *reinterpret_cast<const uint64_t*>(fast_out + 0x10) == *reinterpret_cast<const uint64_t*>(fm + 0x198)) &&
                    (std::memcmp(fast_out + 0xD8, fm + 0x260, 0x1E) == 0) &&
                    (fast_out[0xF8] == fm[0x280]);
                if (auto* c = get_s4_tls_counters()) {
                    ++c->verify_checked;
                    if (!ok) ++c->verify_mismatches;
                }
                if (!ok && g_s4m.log_fn) {
                    g_s4m.log_fn("OPT S4_MICRO VERIFY MISMATCH in FleetMove F1 no-order fast path!");
                }
            } else {
                run_f1_no_order_fast(fm);
            }
            ++fast_idle;
        }
    }

    ctx->f1_fast_idle[tid]      = fast_idle;
    ctx->f1_fallback_order[tid] = fb_order;
}

void s4m1_f2_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M1FleetCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    auto& f3_vec = g_s4m.f3_active_buckets[tid];
    f3_vec.clear();

    uint8_t** const fms          = ctx->fleet_moves;
    const uint8_t* const cpool   = ctx->country_pool;
    uint8_t* const null_country  = ctx->null_country;

    uint64_t f2_skip = 0;
    uint64_t f2_act  = 0;
    uint64_t f3_skip = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf_fm = fms[i + 4];
            _mm_prefetch(reinterpret_cast<const char*>(pf_fm), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(pf_fm + 0x188), _MM_HINT_T0);
            const uint8_t* pf_fl = *reinterpret_cast<const uint8_t* const*>(pf_fm + 0x08);
            if (pf_fl) {
                _mm_prefetch(reinterpret_cast<const char*>(pf_fl + 0x320), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf_fl + 0x1260), _MM_HINT_T0);
            }
        }
        uint8_t* const fm    = fms[i];
        uint8_t* const fleet = *reinterpret_cast<uint8_t**>(fm + 0x08);

        const uint32_t flags = *reinterpret_cast<const uint32_t*>(fleet + 0x1268);
        const bool can_move  = ((flags >> 9) & 1u) != 0u;
        const bool inactive  = !can_move || is_fleet_inactive_inline(fleet, cpool, null_country);

        if (inactive) {
            ++f2_skip;
            if (is_move_temp_already_default(fm + 0x188)) {
                ++f3_skip;
            } else {
                f3_vec.push_back(static_cast<uint32_t>(i));
            }
            continue;
        }

        // Active movable fleet: run vanilla FleetMove P2 (0x00f59410) and schedule for ordered F3.
        g_s4m.fn_fleet_move_p2(fm);
        f3_vec.push_back(static_cast<uint32_t>(i));
        ++f2_act;
    }

    ctx->f2_fast_skip[tid]    = f2_skip;
    ctx->f2_active[tid]       = f2_act;
    ctx->f3_skipped_idle[tid] = f3_skip;
}

inline void copy_ship_to_shadow(uint8_t* s) {
    *reinterpret_cast<int64_t*>(s + 0x12d0)  = *reinterpret_cast<const int64_t*>(s + 0xab0);
    *reinterpret_cast<int64_t*>(s + 0x12d8)  = *reinterpret_cast<const int64_t*>(s + 0xab8);
    *reinterpret_cast<int64_t*>(s + 0x12e0)  = *reinterpret_cast<const int64_t*>(s + 0xac0);
    *reinterpret_cast<uint32_t*>(s + 0x12e8) = *reinterpret_cast<const uint32_t*>(s + 0xac8);
    s[0x12ec] = s[0xacc];
    s[0x12ed] = s[0xacd];
    *reinterpret_cast<int64_t*>(s + 0x12f0)  = *reinterpret_cast<const int64_t*>(s + 0xad0);
    *reinterpret_cast<int64_t*>(s + 0x12f8)  = *reinterpret_cast<const int64_t*>(s + 0xae8);
    *reinterpret_cast<int64_t*>(s + 0x1300)  = *reinterpret_cast<const int64_t*>(s + 0xad8);
    *reinterpret_cast<int64_t*>(s + 0x1308)  = *reinterpret_cast<const int64_t*>(s + 0xae0);
    *reinterpret_cast<uint32_t*>(s + 0x1310) = *reinterpret_cast<const uint32_t*>(s + 0xaf0);
    s[0x1320] = 1;
}

inline void copy_shadow_to_ship(uint8_t* s) {
    *reinterpret_cast<int64_t*>(s + 0xab0)  = *reinterpret_cast<const int64_t*>(s + 0x12d0);
    *reinterpret_cast<int64_t*>(s + 0xab8)  = *reinterpret_cast<const int64_t*>(s + 0x12d8);
    *reinterpret_cast<int64_t*>(s + 0xac0)  = *reinterpret_cast<const int64_t*>(s + 0x12e0);
    *reinterpret_cast<uint32_t*>(s + 0xac8) = *reinterpret_cast<const uint32_t*>(s + 0x12e8);
    s[0xacc] = s[0x12ec];
    s[0xacd] = s[0x12ed];
    *reinterpret_cast<int64_t*>(s + 0xad0)  = *reinterpret_cast<const int64_t*>(s + 0x12f0);
    *reinterpret_cast<int64_t*>(s + 0xae8)  = *reinterpret_cast<const int64_t*>(s + 0x12f8);
    *reinterpret_cast<int64_t*>(s + 0xad8)  = *reinterpret_cast<const int64_t*>(s + 0x1300);
    *reinterpret_cast<int64_t*>(s + 0xae0)  = *reinterpret_cast<const int64_t*>(s + 0x1308);
    *reinterpret_cast<uint32_t*>(s + 0xaf0) = *reinterpret_cast<const uint32_t*>(s + 0x1310);
    s[0x1320] = 0;
}

inline void s4_move_towards_formation_shadow(uint8_t* ship, int64_t two_pi, int64_t turn_divisor,
                                             const uint8_t* gal_pool, uint8_t* null_gal) {
    uint8_t* const pos       = ship + 0x12c8;
    int64_t* const speed_ptr = reinterpret_cast<int64_t*>(ship + 0x12f0);
    int64_t* const angle_ptr = reinterpret_cast<int64_t*>(ship + 0x12f8);
    int64_t* const dir_ptr   = reinterpret_cast<int64_t*>(ship + 0x1300);

    const int64_t cur_x = *reinterpret_cast<const int64_t*>(pos + 0x08);
    const int64_t cur_y = *reinterpret_cast<const int64_t*>(pos + 0x10);
    const int64_t tgt_x = *reinterpret_cast<const int64_t*>(ship + 0xa88);
    const int64_t tgt_y = *reinterpret_cast<const int64_t*>(ship + 0xa90);

    const int64_t dx = tgt_x - cur_x;
    const int64_t dy = tgt_y - cur_y;

    const int64_t dist_sq = static_cast<int64_t>(
        static_cast<uint64_t>(dx) * static_cast<uint64_t>(dx) +
        static_cast<uint64_t>(dy) * static_cast<uint64_t>(dy));
    const int64_t far_cmp = static_cast<int64_t>(static_cast<uint64_t>(dist_sq) - 0x5f5e100ULL);

    if (far_cmp <= 0) {
        if (dx == 0 && dy == 0) {
            const int64_t  tgt_ang = *reinterpret_cast<const int64_t*>(ship + 0xaf8);
            const int64_t  cur_ang = *angle_ptr;
            const int64_t  cur_spd = *speed_ptr;
            const int64_t  z_tgt   = *reinterpret_cast<const int64_t*>(ship + 0xa98);
            const uint32_t s_tgt   = *reinterpret_cast<const uint32_t*>(ship + 0xaa0);
            const uint8_t  f0_tgt  = ship[0xaa4];
            const uint8_t  f1_tgt  = ship[0xaa5];

            const int64_t max_turn = *reinterpret_cast<const int64_t*>(ship + 0x8b8);
            const int64_t step     = s4_compute_angle_step_exact(tgt_ang, cur_ang, max_turn, two_pi, turn_divisor);
            int64_t new_ang        = (step == 0) ? tgt_ang : (cur_ang + step);
            if (two_pi > 0) {
                while (new_ang > kS4FixedPiWrap)  new_ang -= two_pi;
                while (new_ang < -kS4FixedPiWrap) new_ang += two_pi;
            }
            int64_t nx = 0, ny = 0;
            normalize_angle_to_dir_exact(new_ang, &nx, &ny);

            const bool unchanged =
                (cur_spd == 0) &&
                (new_ang == cur_ang) &&
                (nx == dir_ptr[0]) &&
                (ny == dir_ptr[1]) &&
                (*reinterpret_cast<const int64_t*>(pos + 0x18) == z_tgt) &&
                (*reinterpret_cast<const uint32_t*>(pos + 0x20) == s_tgt) &&
                (pos[0x24] == f0_tgt) &&
                (pos[0x25] == f1_tgt);
            if (unchanged) {
                ship[0x1320] = 0;
                return;
            }
            *speed_ptr = 0;
            *reinterpret_cast<int64_t*>(pos + 0x08)  = tgt_x;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = tgt_y;
            *reinterpret_cast<int64_t*>(pos + 0x18)  = z_tgt;
            *reinterpret_cast<uint32_t*>(pos + 0x20) = s_tgt;
            pos[0x24] = f0_tgt;
            pos[0x25] = f1_tgt;
            *angle_ptr = new_ang;
            dir_ptr[0] = nx;
            dir_ptr[1] = ny;
            return;
        }

        const int64_t dist = s4_isqrt64_exact(dist_sq);
        if (dist < 0x2710LL) {
            *speed_ptr = 0;
            *reinterpret_cast<int64_t*>(pos + 0x08)  = tgt_x;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = tgt_y;
            *reinterpret_cast<int64_t*>(pos + 0x18)  = *reinterpret_cast<const int64_t*>(ship + 0xa98);
            *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(ship + 0xaa0);
            pos[0x24] = ship[0xaa4];
            pos[0x25] = ship[0xaa5];
        } else {
            int64_t spd = *speed_ptr;
            if (dist < spd) spd = dist;
            *speed_ptr = spd;

            const int64_t vx = s4m_fixed_mul_exact(s4m_fixed_mul_exact(s4_fixed_div_exact(dx, dist), spd), 10000LL);
            const int64_t vy = s4m_fixed_mul_exact(s4m_fixed_mul_exact(s4_fixed_div_exact(dy, dist), spd), 10000LL);
            const uint8_t* gal = g_s4m.fn_coord_get_gal(pos);
            *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(gal + 0x08);
            *reinterpret_cast<int64_t*>(pos + 0x08)  = cur_x + vx;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = cur_y + vy;
            if (pos[0x25] != 0 && *reinterpret_cast<const int64_t*>(pos + 0x18) == 0) {
                g_s4m.fn_coord_update_z(pos);
            }
        }

        const int64_t tgt_ang  = *reinterpret_cast<const int64_t*>(ship + 0xaf8);
        const int64_t max_turn = *reinterpret_cast<const int64_t*>(ship + 0x8b8);
        const int64_t step     = s4_compute_angle_step_exact(tgt_ang, *angle_ptr, max_turn, two_pi, turn_divisor);
        int64_t new_ang = (step == 0) ? tgt_ang : (*angle_ptr + step);
        if (two_pi > 0) {
            while (new_ang > kS4FixedPiWrap)  new_ang -= two_pi;
            while (new_ang < -kS4FixedPiWrap) new_ang += two_pi;
        }
        *angle_ptr = new_ang;
        normalize_angle_to_dir_exact(new_ang, &dir_ptr[0], &dir_ptr[1]);
        return;
    }

    // Far path (exact match of 0x00dc0b1a..0x00dc0ef9)
    int64_t atan_out = 0;
    g_s4m.fn_fixed_atan2(&atan_out, &dy, &dx);
    const int64_t target_ang = atan_out - 0x265acLL;

    int64_t old_dx = 0, old_dy = 0;
    normalize_angle_to_dir_exact(*reinterpret_cast<const int64_t*>(ship + 0xae8), &old_dx, &old_dy);

    int64_t dot = s4m_fixed_mul_exact(old_dx, dx) + s4m_fixed_mul_exact(old_dy, dy);
    if (dot < 0) dot = 0;

    const int64_t ship_turn_div = *reinterpret_cast<const int64_t*>(ship + 0x1010);
    int64_t turn_mult = s4_fixed_div_exact(dot, ship_turn_div);
    if (turn_mult < kS4FixedScale) turn_mult = kS4FixedScale;
    const int64_t max_turn = s4m_fixed_mul_exact(*reinterpret_cast<const int64_t*>(ship + 0x8b8), turn_mult);

    const int64_t step = s4_compute_angle_step_exact(target_ang, *angle_ptr, max_turn, two_pi, turn_divisor);
    int64_t new_ang = *angle_ptr + step;

    const int64_t accel   = *reinterpret_cast<const int64_t*>(ship + 0x8b0);
    const int64_t cand    = *speed_ptr + accel;
    const int64_t new_spd = (cand < dot) ? cand : dot;
    *speed_ptr = new_spd;

    if (two_pi > 0) {
        while (new_ang > kS4FixedPiWrap)  new_ang -= two_pi;
        while (new_ang < -kS4FixedPiWrap) new_ang += two_pi;
    }
    *angle_ptr = new_ang;

    int64_t nx = 0, ny = 0;
    normalize_angle_to_dir_exact(new_ang, &nx, &ny);
    dir_ptr[0] = nx;
    dir_ptr[1] = ny;

    const int64_t mx = s4m_fixed_mul_exact(s4m_fixed_mul_exact(nx, new_spd), 10000LL);
    const int64_t my = s4m_fixed_mul_exact(s4m_fixed_mul_exact(ny, new_spd), 10000LL);
    const uint8_t* gal = resolve_gal_obj_fast(gal_pool, null_gal, *reinterpret_cast<const uint32_t*>(pos + 0x20));
    *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(gal + 0x08);
    *reinterpret_cast<int64_t*>(pos + 0x08)  = cur_x + mx;
    *reinterpret_cast<int64_t*>(pos + 0x10)  = cur_y + my;
    if (pos[0x25] != 0 && *reinterpret_cast<const int64_t*>(pos + 0x18) == 0) {
        g_s4m.fn_coord_update_z(pos);
    }
}

struct S4M1ShipCtx {
    uint8_t**      ships;
    int32_t        count;
    int64_t        two_pi;
    int64_t        turn_divisor;
    int64_t        glow_step;
    const uint8_t* fleet_pool;
    uint8_t*       null_fleet;
    const uint8_t* gal_pool;
    uint8_t*       null_gal;
    volatile LONG  next_idx;
    uint64_t       f4_stationary_zerowr[S4MicroWorkerPool::kMaxWorkers];
    uint64_t       f4_moving[S4MicroWorkerPool::kMaxWorkers];
    uint64_t       f4_combat[S4MicroWorkerPool::kMaxWorkers];
    uint64_t       f5_dirty_copyback[S4MicroWorkerPool::kMaxWorkers];
};

void s4m1_f4_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M1ShipCtx*>(user_ctx);
    const int32_t total = ctx->count;

    auto& dirty_vec = g_s4m.f5_dirty_ships[tid];
    dirty_vec.clear();

    uint8_t** const ships     = ctx->ships;
    const int64_t two_pi      = ctx->two_pi;
    const int64_t turn_div    = ctx->turn_divisor;
    const int64_t glow_step   = ctx->glow_step;
    const uint8_t* fpool      = ctx->fleet_pool;
    uint8_t* const null_fleet = ctx->null_fleet;
    const uint8_t* gpool      = ctx->gal_pool;
    uint8_t* const null_gal   = ctx->null_gal;

    uint64_t stat_zero = 0;
    uint64_t stat_mov  = 0;
    uint64_t stat_cmb  = 0;

    constexpr LONG kChunk = 32;
    for (;;) {
        int32_t begin = 0;
        int32_t end   = total;
        if (nthreads > 1u) {
            begin = static_cast<int32_t>(InterlockedExchangeAdd(&ctx->next_idx, kChunk));
            if (begin >= total) break;
            end = std::min<int32_t>(begin + static_cast<int32_t>(kChunk), total);
        }

        for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = ships[i + 4];
            if (pf) {
                _mm_prefetch(reinterpret_cast<const char*>(pf), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x500), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xa40), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xaa0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xeb0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x1300), _MM_HINT_T0);
            }
        }

        uint8_t* const s = ships[i];
        if (!call_ship_is_valid(s)) continue;

        if (call_ship_is_alive(s)) {
            const uint32_t sflags = *reinterpret_cast<const uint32_t*>(s + 0x510);
            if ((((sflags >> 5) & 1u) != 0u) || (((sflags >> 8) & 1u) != 0u)) {
                if (s[0x1320] != 0) s[0x1320] = 0;
            } else {
                // Short-circuit combat move check: only invoke 0x00d89860/0x00d896e0 on ~0.6% in-combat ships!
                const uint8_t* behavior = *reinterpret_cast<const uint8_t* const*>(s + 0xa28);
                const uint8_t  b100     = behavior[0x100];
                bool use_combat = false;
                if (b100 != 0) {
                    const uint32_t fhandle = *reinterpret_cast<const uint32_t*>(s + 0xa58);
                    uint8_t* const fleet = resolve_fleet_fast(fpool, null_fleet, fhandle);
                    if (is_fleet_in_combat_ship_check(fleet) &&
                        (((*reinterpret_cast<const uint32_t*>(fleet + 0x1268) >> 1) & 1u) == 0u)) {
                        const bool c1 = (b100 <= 1u) && (g_s4m.fn_fleet_chk_c1(fleet) != 0);
                        bool c2 = false;
                        if (!c1 && behavior[0x101] != 0) {
                            alignas(8) uint8_t pred[0x40] = {};
                            *reinterpret_cast<uintptr_t*>(pred + 0x00) = g_s4m.exe_base + s4_micro_rva::kPredVtable3391;
                            *reinterpret_cast<void**>(pred + 0x38)     = pred;
                            c2 = (g_s4m.fn_fleet_chk_c2(fleet, 0x3392u, pred) != 0);
                        }
                        use_combat = (!c1 && !c2);
                    }
                }

                if (use_combat) {
                    copy_ship_to_shadow(s);
                    g_s4m.fn_ship_combat_move(
                        s,
                        s + 0x12c8,
                        reinterpret_cast<int64_t*>(s + 0x12f8),
                        reinterpret_cast<int64_t*>(s + 0x1300),
                        reinterpret_cast<int64_t*>(s + 0x12f0),
                        reinterpret_cast<uint32_t*>(s + 0x1310));
                    dirty_vec.push_back(static_cast<uint32_t>(i));
                    ++stat_cmb;
                } else {
                    // Zero-write stationary check directly on s+0xab0..0xaf8 (touches 1 cache line, 0 writes!)
                    const int64_t cur_x   = *reinterpret_cast<const int64_t*>(s + 0xab0);
                    const int64_t cur_y   = *reinterpret_cast<const int64_t*>(s + 0xab8);
                    const int64_t tgt_x   = *reinterpret_cast<const int64_t*>(s + 0xa88);
                    const int64_t tgt_y   = *reinterpret_cast<const int64_t*>(s + 0xa90);
                    bool zero_write_done  = false;

                    if (cur_x == tgt_x && cur_y == tgt_y &&
                        *reinterpret_cast<const int64_t*>(s + 0xad0) == 0) {
                        const int64_t cur_ang  = *reinterpret_cast<const int64_t*>(s + 0xae8);
                        const int64_t tgt_ang  = *reinterpret_cast<const int64_t*>(s + 0xaf8);
                        const int64_t max_turn = *reinterpret_cast<const int64_t*>(s + 0x8b8);
                        if (cur_ang == tgt_ang &&
                            max_turn >= 0 &&
                            cur_ang >= -kS4FixedPiWrap && cur_ang <= kS4FixedPiWrap &&
                            *reinterpret_cast<const int64_t*>(s + 0xac0) == *reinterpret_cast<const int64_t*>(s + 0xa98) &&
                            *reinterpret_cast<const uint32_t*>(s + 0xac8) == *reinterpret_cast<const uint32_t*>(s + 0xaa0) &&
                            s[0xacc] == s[0xaa4] &&
                            s[0xacd] == s[0xaa5]) {
                            int64_t nx = 0, ny = 0;
                            normalize_angle_to_dir_exact(cur_ang, &nx, &ny);
                            if (nx == *reinterpret_cast<const int64_t*>(s + 0xad8) &&
                                ny == *reinterpret_cast<const int64_t*>(s + 0xae0)) {
                                if (s[0x1320] != 0) s[0x1320] = 0;
                                zero_write_done = true;
                                ++stat_zero;
                            }
                        }
                    }

                    if (!zero_write_done) {
                        copy_ship_to_shadow(s);
                        s4_move_towards_formation_shadow(s, two_pi, turn_div, gpool, null_gal);
                        if (s[0x1320] != 0) {
                            dirty_vec.push_back(static_cast<uint32_t>(i));
                            ++stat_mov;
                        } else {
                            ++stat_zero;
                        }
                    }
                }
            }
        }

        // Exact thruster glow update from 0x00f64ad9..0x00f64b31 (skip store when unchanged!)
        const int32_t eb0      = *reinterpret_cast<const int32_t*>(s + 0xeb0);
        const int64_t old_glow = *reinterpret_cast<const int64_t*>(s + 0x1318);
        int64_t new_glow       = (eb0 == 1) ? (old_glow + glow_step) : (old_glow - glow_step);
        if (new_glow < 0) new_glow = 0;
        else if (new_glow > 0x186a0LL) new_glow = 0x186a0LL;
        if (new_glow != old_glow) {
            *reinterpret_cast<int64_t*>(s + 0x1318) = new_glow;
        }
        }
        if (nthreads <= 1u) break;
    }

    ctx->f4_stationary_zerowr[tid] = stat_zero;
    ctx->f4_moving[tid]            = stat_mov;
    ctx->f4_combat[tid]            = stat_cmb;
}

void s4m1_f5_worker(uint32_t tid, uint32_t /*nthreads*/, void* user_ctx) {
    auto* ctx = static_cast<S4M1ShipCtx*>(user_ctx);
    if (tid == 0u) {
        *reinterpret_cast<uint32_t*>(g_s4m.exe_base + s4_micro_rva::kParallelPhaseMaskGlobal) = 0x80u;
    }
    uint8_t** const ships = ctx->ships;
    const auto& dirty_vec = g_s4m.f5_dirty_ships[tid];
    const size_t n = dirty_vec.size();
    for (size_t k = 0; k < n; ++k) {
        if (k + 4 < n) {
            const uint8_t* pf = ships[dirty_vec[k + 4]];
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0xab0), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x12d0), _MM_HINT_T0);
        }
        uint8_t* const s = ships[dirty_vec[k]];
        if (s[0x1320] != 0) {
            copy_shadow_to_ship(s);
        }
    }
    ctx->f5_dirty_copyback[tid] = static_cast<uint64_t>(n);
}

void __fastcall detour_fleet_move_mgr(void* a1, void* a2) {
    // Debug instant-snap flag (0 in normal gameplay): fall back to vanilla
    if (*reinterpret_cast<const uint8_t*>(g_s4m.exe_base + s4_micro_rva::kInstantSnapFlagGlobal) != 0) {
        g_s4m.orig_fleet_move_mgr(a1, a2);
        return;
    }

    ++g_s4m.m1_calls;
    g_s4m.pool.set_keep_warm(true);

    const uintptr_t b = g_s4m.exe_base;
    auto* const in_par_ptr  = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kInParallelFlagGlobal);
    auto* const pmask_ptr   = reinterpret_cast<uint32_t*>(b + s4_micro_rva::kParallelPhaseMaskGlobal);
    const uint8_t  old_par  = *in_par_ptr;
    const uint32_t old_mask = *pmask_ptr;

    // --- Fleet Phases F1, F2, F3 ---
    const int32_t n_fleets = *reinterpret_cast<const int32_t*>(b + s4_micro_rva::kStaticFleetHandleArr + 0x14);
    const uint32_t* fhandles = *reinterpret_cast<const uint32_t* const*>(b + s4_micro_rva::kStaticFleetHandleArr + 0x08);

    if (n_fleets > 0 && fhandles) {
        if (static_cast<int32_t>(g_s4m.fleet_moves.size()) < n_fleets) {
            g_s4m.fleet_moves.resize(static_cast<size_t>(n_fleets));
        }

        S4M1FleetCtx fctx{};
        fctx.handles      = fhandles;
        fctx.fleet_moves  = g_s4m.fleet_moves.data();
        fctx.count        = n_fleets;
        fctx.fleet_pool   = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
        fctx.null_fleet   = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);
        fctx.country_pool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kCountryPoolPtr);
        fctx.null_country = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullCountryPtr);

        const uint32_t nf_threads = (n_fleets >= 16) ? g_s4m.pool.total_threads() : 1u;

        // F1
        *in_par_ptr = 1;
        *pmask_ptr  = 0x400u;
        if (nf_threads > 1u) {
            g_s4m.pool.dispatch(&s4m1_f1_worker, &fctx);
        } else {
            s4m1_f1_worker(0u, 1u, &fctx);
        }

        // F2 (with debug tracker bit 1 parity matching 0x00f55cd2..0x00f55d87)
        *pmask_ptr = 0x800u;
        void* const tracker = g_s4m.fn_get_dbg_tracker();
        const uint32_t old_dbg_flags = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags | 2u;

        if (nf_threads > 1u) {
            g_s4m.pool.dispatch(&s4m1_f2_worker, &fctx);
        } else {
            s4m1_f2_worker(0u, 1u, &fctx);
        }

        if (((*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38) & 2u) != 0u) &&
            ((old_dbg_flags & 2u) == 0u)) {
            g_s4m.fn_flush_dbg_tracker(tracker);
        }
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags;
        *pmask_ptr  = old_mask;
        *in_par_ptr = old_par;

        // F3: Deterministic ascending-order SerialPost ONLY on active / non-default fleets
        uint64_t f3_ran_tot = 0;
        uint8_t** const fms = g_s4m.fleet_moves.data();
        for (uint32_t t = 0; t < nf_threads; ++t) {
            g_s4m.m1_f1_fast_idle      += fctx.f1_fast_idle[t];
            g_s4m.m1_f1_fallback_order += fctx.f1_fallback_order[t];
            g_s4m.m1_f2_fast_skip      += fctx.f2_fast_skip[t];
            g_s4m.m1_f2_active         += fctx.f2_active[t];
            g_s4m.m1_f3_skipped_idle   += fctx.f3_skipped_idle[t];
            const auto& vec = g_s4m.f3_active_buckets[t];
            const size_t vn = vec.size();
            for (size_t k = 0; k < vn; ++k) {
                if (k + 4 < vn) {
                    const uint8_t* pf = fms[vec[k + 4]];
                    _mm_prefetch(reinterpret_cast<const char*>(pf), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(pf + 0x188), _MM_HINT_T0);
                }
                g_s4m.fn_fleet_move_post(fms[vec[k]]);
            }
            f3_ran_tot += static_cast<uint64_t>(vn);
        }
        g_s4m.m1_f3_ran += f3_ran_tot;
    }

    // --- Ship Phases F4 + F5 (fused 2-phase barrier!) ---
    const int32_t n_ships = *reinterpret_cast<const int32_t*>(b + s4_micro_rva::kStaticShipPtrArr + 0x14);
    uint8_t** const ships = *reinterpret_cast<uint8_t***>(b + s4_micro_rva::kStaticShipPtrArr + 0x08);

    if (n_ships > 0 && ships) {
        S4M1ShipCtx sctx{};
        sctx.ships        = ships;
        sctx.count        = n_ships;
        sctx.two_pi       = *reinterpret_cast<const int64_t*>(b + s4_micro_rva::kFixedTwoPiGlobal);
        sctx.turn_divisor = *reinterpret_cast<const int64_t*>(b + s4_micro_rva::kTurnRateDivisorGlobal);
        sctx.glow_step    = *reinterpret_cast<const int64_t*>(b + s4_micro_rva::kThrusterGlowStepGlobal);
        sctx.fleet_pool   = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
        sctx.null_fleet   = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);
        sctx.gal_pool     = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kGalObjPoolPtr);
        sctx.null_gal     = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullGalObjPtr);

        *in_par_ptr = 1;
        *pmask_ptr  = 0x100u;
        void* const tracker = g_s4m.fn_get_dbg_tracker();
        const uint32_t old_dbg_flags = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags | 2u;

        const uint32_t ns_threads = (n_ships >= 256) ? g_s4m.pool.total_threads() : 1u;
        if (ns_threads > 1u) {
            g_s4m.pool.dispatch_two_phase(&s4m1_f4_worker, &s4m1_f5_worker, &sctx);
        } else {
            s4m1_f4_worker(0u, 1u, &sctx);
            s4m1_f5_worker(0u, 1u, &sctx);
        }

        if (((*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38) & 2u) != 0u) &&
            ((old_dbg_flags & 2u) == 0u)) {
            g_s4m.fn_flush_dbg_tracker(tracker);
        }
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags;
        *pmask_ptr  = old_mask;
        *in_par_ptr = old_par;

        for (uint32_t t = 0; t < ns_threads; ++t) {
            g_s4m.m1_f4_stationary_zerowr += sctx.f4_stationary_zerowr[t];
            g_s4m.m1_f4_moving            += sctx.f4_moving[t];
            g_s4m.m1_f4_combat            += sctx.f4_combat[t];
            g_s4m.m1_f5_dirty_copyback    += sctx.f5_dirty_copyback[t];
        }
    }

    // If S4M2 and S4M4 are both off, park pool immediately so we never spin past FleetMove
    if (!g_s4m.feat_aura && !g_s4m.feat_shippar) {
        g_s4m.pool.set_keep_warm(false);
    }
}

// ============================================================================
// S4M2: Parallel CShipAuraManager::MicroUpdate (0x00eb37b0) + Fused Murmur3 Diff
// ============================================================================
inline void push_u32_aura_arr(uint8_t* arr_hdr, uint32_t val) {
    const int32_t cap  = *reinterpret_cast<const int32_t*>(arr_hdr + 0x10);
    const int32_t size = *reinterpret_cast<const int32_t*>(arr_hdr + 0x14);
    if (size < cap) {
        uint32_t* data = *reinterpret_cast<uint32_t**>(arr_hdr + 0x08);
        data[size] = val;
        *reinterpret_cast<int32_t*>(arr_hdr + 0x14) = size + 1;
        return;
    }
    g_s4m.fn_pdx_u32_insert(arr_hdr, size, &val);
}

struct S4M2ResolveCtx {
    const uint32_t* handles;
    int32_t         count;
    const uint8_t*  fleet_pool;
    uint8_t*        null_fleet;
};

void s4m2_resolve_fleets_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M2ResolveCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    auto& out = g_s4m.aura_fleet_buckets[tid];
    out.clear();

    const uint32_t* const handles = ctx->handles;
    const uint8_t* const fpool    = ctx->fleet_pool;
    uint8_t* const null_fleet     = ctx->null_fleet;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            prefetch_fleet_slot(fpool, handles[i + 4], false);
        }
        uint8_t* const f = resolve_fleet_fast(fpool, null_fleet, handles[i]);
        if (call_fleet_is_valid(f)) {
            out.push_back(f);
        }
    }
}

struct S4M2AuraCtx {
    uint8_t**      fleets;
    int32_t        count;
    uint8_t*       aura_data_base;
    const uint8_t* ship_pool;
    uint8_t*       null_ship;
    const uint8_t* country_pool;
    uint8_t*       null_country;
    const uint8_t* gal_pool;
    uint8_t*       null_gal;
    uint64_t       fleets_hashed[S4MicroWorkerPool::kMaxWorkers];
    uint64_t       fleets_changed[S4MicroWorkerPool::kMaxWorkers];
};

void s4m2_aura_p1_and_diff_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M2AuraCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    auto& changed_vec = g_s4m.aura_changed_fleets[tid];
    changed_vec.clear();

    uint8_t** const fleets       = ctx->fleets;
    uint8_t* const aura_base     = ctx->aura_data_base;
    const uint8_t* const spool   = ctx->ship_pool;
    uint8_t* const null_ship     = ctx->null_ship;
    const uint8_t* const cpool   = ctx->country_pool;
    uint8_t* const null_country  = ctx->null_country;
    const uint8_t* const gpool   = ctx->gal_pool;
    uint8_t* const null_gal      = ctx->null_gal;

    uint64_t hashed  = 0;
    uint64_t changed = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = fleets[i + 4];
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x30), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x320), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x448), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x1318), _MM_HINT_T0);
        }

        uint8_t* const fleet    = fleets[i];
        const uint32_t slot_idx = (*reinterpret_cast<const uint32_t*>(fleet + 0x30)) & 0xFFFFFFu;
        uint8_t* const aura_out = aura_base + static_cast<size_t>(slot_idx) * 0x98u;

        // Reset slot sizes in-place (preserves inline/heap capacity, ZERO 2.3MB clear!)
        *reinterpret_cast<int32_t*>(aura_out + 0x14) = 0;
        *reinterpret_cast<int32_t*>(aura_out + 0x44) = 0;
        *reinterpret_cast<int32_t*>(aura_out + 0x74) = 0;
        int32_t aura_sum = 0;

        // 1. Scan fleet's own ships with hoisted pool & single (c0 | c1) branch
        const int32_t   n_ships  = *reinterpret_cast<const int32_t*>(fleet + 0x32c);
        const uint32_t* ship_ids = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320);

        for (int32_t k = 0; k < n_ships; ++k) {
            if (k + 4 < n_ships) {
                prefetch_ship_slot_aura(spool, ship_ids[k + 4]);
            }
            const uint32_t h = ship_ids[k];
            const uint8_t* s = resolve_ship_fast(spool, null_ship, h);
            const int32_t c0 = *reinterpret_cast<const int32_t*>(s + 0x9dc);
            const int32_t c1 = *reinterpret_cast<const int32_t*>(s + 0x9f4);
            if ((c0 | c1) != 0) {
                if (c0 != 0) {
                    push_u32_aura_arr(aura_out + 0x00, h);
                    aura_sum += c0;
                }
                if (c1 != 0) {
                    push_u32_aura_arr(aura_out + 0x30, h);
                    aura_sum += c1;
                }
            }
        }

        // 2. Scan system-wide aura emitters ([sys + 0x1280], size [sys + 0x128c])
        void* fc_sub = fleet + 0x38;
        auto* vtbl_fc = *reinterpret_cast<void***>(fc_sub);
        const uint8_t* coord = reinterpret_cast<VtablePtrFn>(vtbl_fc[1])(fc_sub); // +0x08
        uint8_t* const sys = resolve_gal_obj_fast(gpool, null_gal, *reinterpret_cast<const uint32_t*>(coord + 0x20));
        if (call_gal_obj_is_valid(sys)) {
            const int32_t n_emit = *reinterpret_cast<const int32_t*>(sys + 0x128c);
            if (n_emit > 0) {
                const uint32_t* emitters = *reinterpret_cast<const uint32_t* const*>(sys + 0x1280);
                uint8_t* const fowner    = resolve_country_fast(cpool, null_country, *reinterpret_cast<const uint32_t*>(fleet + 0x448));

                for (int32_t k = 0; k < n_emit; ++k) {
                    if (k + 4 < n_emit) {
                        prefetch_ship_slot_aura(spool, emitters[k + 4]);
                    }
                    const uint32_t h = emitters[k];
                    uint8_t* const s = resolve_ship_fast(spool, null_ship, h);
                    if (!call_ship_is_valid(s)) continue;

                    const int32_t   a1_sz = *reinterpret_cast<const int32_t*>(aura_out + 0x44);
                    const uint32_t* a1_d  = *reinterpret_cast<const uint32_t* const*>(aura_out + 0x38);
                    bool dup = false;
                    for (int32_t j = 0; j < a1_sz; ++j) {
                        if (a1_d[j] == h) {
                            dup = true;
                            break;
                        }
                    }
                    if (dup) continue;

                    uint8_t* const sowner = g_s4m.fn_ship_get_owner(s);
                    if (g_s4m.fn_country_hostile(sowner, fowner) != 0) {
                        push_u32_aura_arr(aura_out + 0x60, h);
                        aura_sum += *reinterpret_cast<const int32_t*>(s + 0xa0c);
                    } else if (sowner == fowner || g_s4m.fn_country_friendly(sowner, fowner, 1) != 0) {
                        push_u32_aura_arr(aura_out + 0x30, h);
                        aura_sum += *reinterpret_cast<const int32_t*>(s + 0x9f4);
                    }
                }
            }
        }
        *reinterpret_cast<int32_t*>(aura_out + 0x90) = aura_sum;

        // 3. Fused Murmur3 + Disjoint fleet+0x1318..0x1330 Diff (exact match of 0x00da6a70!)
        const int32_t n0 = *reinterpret_cast<const int32_t*>(aura_out + 0x14);
        const int32_t n1 = *reinterpret_cast<const int32_t*>(aura_out + 0x44);
        const int32_t n2 = *reinterpret_cast<const int32_t*>(aura_out + 0x74);
        const uint32_t* const d0 = *reinterpret_cast<const uint32_t* const*>(aura_out + 0x08);
        const uint32_t* const d1 = *reinterpret_cast<const uint32_t* const*>(aura_out + 0x38);
        const uint32_t* const d2 = *reinterpret_cast<const uint32_t* const*>(aura_out + 0x68);

        const uint32_t h0 = s4_murmur3_u32_exact(d0, n0);
        const uint32_t h1 = s4_murmur3_u32_exact(d1, n1);
        const uint32_t h2 = s4_murmur3_u32_exact(d2, n2);

        if (g_s4m.verify_limit > 0 && (n0 > 0 || n1 > 0 || n2 > 0) &&
            InterlockedDecrement64(&g_s4m.verify_murmur_budget) >= 0) {
            const uint32_t v0 = g_s4m.fn_murmur3_hash(0u, d0, n0 * 4);
            const uint32_t v1 = g_s4m.fn_murmur3_hash(0u, d1, n1 * 4);
            const uint32_t v2 = g_s4m.fn_murmur3_hash(0u, d2, n2 * 4);
            const bool ok = (h0 == v0 && h1 == v1 && h2 == v2);
            if (auto* c = get_s4_tls_counters()) {
                ++c->verify_checked;
                if (!ok) ++c->verify_mismatches;
            }
            if (!ok && g_s4m.log_fn) {
                g_s4m.log_fn("OPT S4_MICRO VERIFY MISMATCH in Murmur3: (%u,%u,%u) vs (%u,%u,%u)", h0, h1, h2, v0, v1, v2);
            }
        }

        const bool diff =
            (*reinterpret_cast<const int32_t*>(fleet + 0x131c) != n0) ||
            (*reinterpret_cast<const uint32_t*>(fleet + 0x1318) != h0) ||
            (*reinterpret_cast<const int32_t*>(fleet + 0x1324) != n1) ||
            (*reinterpret_cast<const uint32_t*>(fleet + 0x1320) != h1) ||
            (*reinterpret_cast<const int32_t*>(fleet + 0x132c) != n2) ||
            (*reinterpret_cast<const uint32_t*>(fleet + 0x1328) != h2) ||
            (*reinterpret_cast<const int32_t*>(fleet + 0x1330) != aura_sum);

        if (diff) {
            *reinterpret_cast<int32_t*>(fleet + 0x131c)  = n0;
            *reinterpret_cast<uint32_t*>(fleet + 0x1318) = h0;
            *reinterpret_cast<int32_t*>(fleet + 0x1324)  = n1;
            *reinterpret_cast<uint32_t*>(fleet + 0x1320) = h1;
            *reinterpret_cast<int32_t*>(fleet + 0x132c)  = n2;
            *reinterpret_cast<uint32_t*>(fleet + 0x1328) = h2;
            *reinterpret_cast<int32_t*>(fleet + 0x1330)  = aura_sum;
            changed_vec.push_back(fleet);
            ++changed;
        }
        ++hashed;
    }

    ctx->fleets_hashed[tid]  = hashed;
    ctx->fleets_changed[tid] = changed;
}

// Exact layout of pfor_cfg passed to 0x00eb5e70 (matches 0x00eb3bc6..0x00eb3c35)
struct S4PForCfg {
    void*    task_pool;
    int32_t  prio;
    int32_t  begin;
    int32_t  end;
    int32_t  n_workers;
    int32_t  chunk;
    int32_t  mode;
};
struct S4AuraP2Ctx {
    void* dirty_ships_arr;
    void* aura_data_arr;
};

void __fastcall detour_ship_aura_mgr() {
    // First call initializes MSVC static guards (0x037493d0/d4/d8) & atexit destructors safely
    if (!g_s4m.aura_statics_ready) {
        g_s4m.orig_ship_aura_mgr();
        g_s4m.aura_statics_ready = true;
        return;
    }

    ++g_s4m.m2_calls;
    const uintptr_t b = g_s4m.exe_base;
    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kGameStatePtrGlobal);
    const uint8_t* const fpool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
    if (!gs || !fpool) {
        g_s4m.orig_ship_aura_mgr();
        return;
    }

    // Grow g_AuraData ONLY if max_fleet_id + 1 exceeds current size (zero 2.3MB per-tick clear!)
    const int32_t max_fid   = *reinterpret_cast<const int32_t*>(fpool + 0x24);
    const int32_t needed    = max_fid + 1;
    const int32_t cur_asize = *reinterpret_cast<const int32_t*>(b + s4_micro_rva::kAuraDataArr + 0x14);
    if (needed > cur_asize) {
        g_s4m.fn_aura_buf_resize(nullptr, needed);
    }

    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(gs + 0x2f0);
    const int32_t         nhand   = *reinterpret_cast<const int32_t*>(gs + 0x2fc);

    g_s4m.aura_fleets.clear();
    if (nhand > 0 && handles) {
        S4M2ResolveCtx rctx{};
        rctx.handles    = handles;
        rctx.count      = nhand;
        rctx.fleet_pool = fpool;
        rctx.null_fleet = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);

        const uint32_t nt = (nhand >= 256) ? g_s4m.pool.total_threads() : 1u;
        if (nt > 1u) {
            g_s4m.pool.dispatch(&s4m2_resolve_fleets_worker, &rctx);
        } else {
            s4m2_resolve_fleets_worker(0u, 1u, &rctx);
        }

        size_t total_valid = 0;
        for (uint32_t t = 0; t < nt; ++t) total_valid += g_s4m.aura_fleet_buckets[t].size();
        g_s4m.aura_fleets.resize(total_valid);
        size_t off = 0;
        for (uint32_t t = 0; t < nt; ++t) {
            const auto& bv = g_s4m.aura_fleet_buckets[t];
            if (!bv.empty()) {
                std::memcpy(g_s4m.aura_fleets.data() + off, bv.data(), bv.size() * sizeof(uint8_t*));
                off += bv.size();
            }
        }
    }

    const int32_t nf = static_cast<int32_t>(g_s4m.aura_fleets.size());
    if (nf <= 0) {
        *reinterpret_cast<int32_t*>(b + s4_micro_rva::kAuraDirtyShipsArr + 0x14) = 0;
        ++g_s4m.m2_p2_skipped_empty;
        if (!g_s4m.feat_shippar) g_s4m.pool.set_keep_warm(false);
        return;
    }

    auto* const in_par_ptr  = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kInParallelFlagGlobal);
    auto* const pmask_ptr   = reinterpret_cast<uint32_t*>(b + s4_micro_rva::kParallelPhaseMaskGlobal);
    const uint8_t  old_par  = *in_par_ptr;
    const uint32_t old_mask = *pmask_ptr;

    *in_par_ptr = 1;
    *pmask_ptr  = 0x200u;
    void* const tracker = g_s4m.fn_get_dbg_tracker();
    const uint32_t old_dbg_flags = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags | 2u;

    S4M2AuraCtx actx{};
    actx.fleets         = g_s4m.aura_fleets.data();
    actx.count          = nf;
    actx.aura_data_base = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kAuraDataArr + 0x08);
    actx.ship_pool      = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kShipPoolPtr);
    actx.null_ship      = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullShipPtr);
    actx.country_pool   = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kCountryPoolPtr);
    actx.null_country   = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullCountryPtr);
    actx.gal_pool       = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kGalObjPoolPtr);
    actx.null_gal       = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullGalObjPtr);

    const uint32_t nt = (nf >= 16) ? g_s4m.pool.total_threads() : 1u;
    if (nt > 1u) {
        g_s4m.pool.dispatch(&s4m2_aura_p1_and_diff_worker, &actx);
    } else {
        s4m2_aura_p1_and_diff_worker(0u, 1u, &actx);
    }

    if (((*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38) & 2u) != 0u) &&
        ((old_dbg_flags & 2u) == 0u)) {
        g_s4m.fn_flush_dbg_tracker(tracker);
    }
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags;
    *pmask_ptr  = old_mask;
    *in_par_ptr = old_par;

    // Collect dirty ships ONLY from changed fleets in exact ascending order (0 std::rotate!)
    g_s4m.aura_dirty_ships.clear();
    for (uint32_t t = 0; t < nt; ++t) {
        g_s4m.m2_fleets_hashed  += actx.fleets_hashed[t];
        g_s4m.m2_fleets_changed += actx.fleets_changed[t];
        for (uint8_t* fl : g_s4m.aura_changed_fleets[t]) {
            const uint32_t* sids = *reinterpret_cast<const uint32_t* const*>(fl + 0x320);
            const int32_t   ns   = *reinterpret_cast<const int32_t*>(fl + 0x32c);
            for (int32_t k = 0; k < ns; ++k) {
                uint8_t* s = resolve_ship_fast(actx.ship_pool, actx.null_ship, sids[k]);
                if (!call_ship_is_valid(s)) continue;
                if (!call_ship_is_alive(s)) continue;
                if (((*reinterpret_cast<const uint32_t*>(s + 0x510) >> 5) & 1u) != 0u) continue;
                g_s4m.aura_dirty_ships.push_back(s);
            }
        }
    }

    const int32_t ndirty = static_cast<int32_t>(g_s4m.aura_dirty_ships.size());
    *reinterpret_cast<int32_t*>(b + s4_micro_rva::kAuraDirtyShipsArr + 0x14) = 0;

    if (ndirty == 0) {
        ++g_s4m.m2_p2_skipped_empty;
        if (!g_s4m.feat_shippar) g_s4m.pool.set_keep_warm(false);
        return;
    }

    g_s4m.m2_p2_ships_applied += static_cast<uint64_t>(ndirty);

    // Phase 2 calls CShip::ApplyAuras (0x00dda310) -> CModifierNode::AddModifier -> MarkDirty!
    // MUST run on main thread (for small batches < 64) or Clausewitz's own pool (0x00eb5e70 for >= 64)
    // so CModifierNode::MarkDirty ALWAYS writes to a valid Clausewitz thread dirty slot!
    if (ndirty < 64) {
        uint8_t* const aura_base = actx.aura_data_base;
        for (int32_t k = 0; k < ndirty; ++k) {
            uint8_t* const s = g_s4m.aura_dirty_ships[static_cast<size_t>(k)];
            const uint32_t fidx = (*reinterpret_cast<const uint32_t*>(s + 0xa58)) & 0xFFFFFFu;
            const uint8_t* const entry = aura_base + static_cast<size_t>(fidx) * 0x98u;
            const int32_t sum = *reinterpret_cast<const int32_t*>(entry + 0x90);
            g_s4m.fn_ship_aura_p2(s, entry + 0x00, entry + 0x60, entry + 0x30, sum);
        }
    } else {
        // Populate g_AuraDirtyShips cleanly and dispatch via vanilla 0x00eb5e70
        uint8_t* const dirty_arr = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kAuraDirtyShipsArr);
        const int32_t cap = *reinterpret_cast<const int32_t*>(dirty_arr + 0x10);
        if (cap >= ndirty) {
            uint8_t** dst = *reinterpret_cast<uint8_t***>(dirty_arr + 0x08);
            std::memcpy(dst, g_s4m.aura_dirty_ships.data(), static_cast<size_t>(ndirty) * sizeof(uint8_t*));
            *reinterpret_cast<int32_t*>(dirty_arr + 0x14) = ndirty;
        } else {
            for (int32_t k = 0; k < ndirty; ++k) {
                void* p = g_s4m.aura_dirty_ships[static_cast<size_t>(k)];
                g_s4m.fn_pdx_ptr_push(dirty_arr, &p);
            }
        }

        // Park our pool while Clausewitz workers run rare >= 64 dirty aura batch
        g_s4m.pool.set_keep_warm(false);
        *in_par_ptr = 1;
        *pmask_ptr  = 0x80u;
        const uint32_t old_dbg2 = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg2 | 2u;

        void* const tpool = *reinterpret_cast<void* const*>(b + 0x0384a800u);
        const int32_t nw  = tpool ? (*reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(tpool) + 0x6c8) + 1) : 1;
        int32_t chunk     = (ndirty / nw) / 3;
        if (chunk < 1) chunk = 1;

        S4PForCfg pcfg{};
        pcfg.task_pool = tpool;
        pcfg.prio      = 1;
        pcfg.begin     = 0;
        pcfg.end       = ndirty;
        pcfg.n_workers = nw;
        pcfg.chunk     = chunk;
        pcfg.mode      = 1;

        S4AuraP2Ctx p2ctx{};
        p2ctx.dirty_ships_arr = dirty_arr;
        p2ctx.aura_data_arr   = reinterpret_cast<void*>(b + s4_micro_rva::kAuraDataArr);

        g_s4m.fn_aura_p2_dispatch(&pcfg, &p2ctx, tpool);

        if (((*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38) & 2u) != 0u) &&
            ((old_dbg2 & 2u) == 0u)) {
            g_s4m.fn_flush_dbg_tracker(tracker);
        }
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg2;
        *pmask_ptr  = old_mask;
        *in_par_ptr = old_par;
    }

    if (!g_s4m.feat_shippar) {
        g_s4m.pool.set_keep_warm(false);
    }
}

// ============================================================================
// S4M3: Parallel Prefetched Ship Pointer Table Build (0x002f003b -> 0x002f00bd)
// ============================================================================
struct S4M3ShipPtrCtx {
    const uint32_t* handles;
    int32_t         count;
    const uint8_t*  ship_pool;
    uint8_t*        null_ship;
};

void s4m3_build_ship_ptrs_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M3ShipPtrCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    auto& out = g_s4m.ship_ptr_buckets[tid];
    out.clear();
    if (out.capacity() < static_cast<size_t>(end - begin)) {
        out.reserve(static_cast<size_t>(end - begin));
    }

    const uint32_t* const handles = ctx->handles;
    const uint8_t* const spool    = ctx->ship_pool;
    uint8_t* const null_ship      = ctx->null_ship;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 8 < end) {
            prefetch_ship_slot_hdr(spool, handles[i + 8]);
        }
        uint8_t* const s = resolve_ship_fast(spool, null_ship, handles[i]);
        if (call_ship_is_valid(s)) {
            out.push_back(s);
        }
    }
}

extern "C" void __fastcall micro_s4_build_ship_ptrs(uint8_t* game_state) {
    ++g_s4m.m3_calls;
    if (!game_state) return;

    const int32_t count = *reinterpret_cast<const int32_t*>(game_state + 0x344);
    if (count <= 0) return;

    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(game_state + 0x338);
    if (!handles) return;

    const uintptr_t b = g_s4m.exe_base;
    uint8_t* const arr_hdr = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kStaticShipPtrArr);
    uint8_t** const dst    = *reinterpret_cast<uint8_t***>(arr_hdr + 0x08);
    const int32_t   cap    = *reinterpret_cast<const int32_t*>(arr_hdr + 0x10);
    if (!dst || cap < count) return; // Vanilla 0x002effb5..0x002f0035 guarantees cap >= count

    g_s4m.pool.set_keep_warm(true);

    S4M3ShipPtrCtx ctx{};
    ctx.handles   = handles;
    ctx.count     = count;
    ctx.ship_pool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kShipPoolPtr);
    ctx.null_ship = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullShipPtr);

    const uint32_t nt = (count >= 512) ? g_s4m.pool.total_threads() : 1u;
    if (nt > 1u) {
        g_s4m.pool.dispatch(&s4m3_build_ship_ptrs_worker, &ctx);
    } else {
        s4m3_build_ship_ptrs_worker(0u, 1u, &ctx);
    }

    int32_t out_sz = 0;
    for (uint32_t t = 0; t < nt; ++t) {
        const auto& bv = g_s4m.ship_ptr_buckets[t];
        const int32_t bn = static_cast<int32_t>(bv.size());
        if (bn > 0) {
            std::memcpy(dst + out_sz, bv.data(), static_cast<size_t>(bn) * sizeof(uint8_t*));
            out_sz += bn;
        }
    }
    *reinterpret_cast<int32_t*>(arr_hdr + 0x14) = out_sz;
    g_s4m.m3_ships_resolved += static_cast<uint64_t>(out_sz);

    if (!g_s4m.feat_fleetmove && !g_s4m.feat_aura && !g_s4m.feat_shippar) {
        g_s4m.pool.set_keep_warm(false);
    }
}

// ============================================================================
// S4M4: O(1) Stateless Counter-PRNG UpdateShipParallel (0x002ef450)
// ============================================================================
struct S4M4ShipParCtx {
    uint8_t**      ships;
    int32_t        count;
    uint32_t       seed;
    uint32_t       counter0;
    const uint8_t* fleet_pool;
    uint8_t*       null_fleet;
    const uint8_t* map_hdr;
    volatile LONG  next_idx;
    uint64_t       combat_ran[S4MicroWorkerPool::kMaxWorkers];
};

void s4m4_ship_par_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<S4M4ShipParCtx*>(user_ctx);
    const int32_t total = ctx->count;

    uint8_t** const ships     = ctx->ships;
    const uint32_t seed       = ctx->seed;
    const uint32_t counter0   = ctx->counter0;
    const uint8_t* fpool      = ctx->fleet_pool;
    uint8_t* const null_fleet = ctx->null_fleet;
    const uint8_t* map_hdr    = ctx->map_hdr;

    uint64_t ran = 0;

    constexpr LONG kChunk = 32;
    for (;;) {
        int32_t begin = 0;
        int32_t end   = total;
        if (nthreads > 1u) {
            begin = static_cast<int32_t>(InterlockedExchangeAdd(&ctx->next_idx, kChunk));
            if (begin >= total) break;
            end = std::min<int32_t>(begin + static_cast<int32_t>(kChunk), total);
        }

        for (int32_t i = begin; i < end; ++i) {
            if (i + 8 < end) {
                const uint8_t* pf = ships[i + 8];
                if (pf) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf + 0xa40), _MM_HINT_T0);
                }
            }
            uint8_t* const ship = ships[i];
            const uint32_t fhandle = *reinterpret_cast<const uint32_t*>(ship + 0xa58);
            const uint8_t* fleet   = resolve_fleet_fast(fpool, null_fleet, fhandle);
            if (!is_fleet_in_combat_ship_check(fleet)) continue;

            const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(fleet + 0x30);
            const uint8_t* val_ptr  = s4_probe_fleet_combat_map(map_hdr, fleet_id);
            const void* cache_ptr   = val_ptr
                ? static_cast<const void*>(val_ptr)
                : static_cast<const void*>(&g_s4m.empty_cache);

            const uint32_t rng_val = s4_crandom_eval_exact(seed, counter0 + static_cast<uint32_t>(i));
            g_s4m.fn_ship_par_body(ship, rng_val, cache_ptr);
            ++ran;
        }
        if (nthreads <= 1u) break;
    }

    ctx->combat_ran[tid] = ran;
}

void __fastcall detour_update_ship_par_top(void* a1, void* a2) {
    ++g_s4m.m4_calls;
    const uintptr_t b = g_s4m.exe_base;
    const int32_t n = *reinterpret_cast<const int32_t*>(b + s4_micro_rva::kStaticShipPtrArr + 0x14);
    if (n <= 0) {
        g_s4m.pool.set_keep_warm(false);
        return;
    }

    // Fallback to vanilla ONLY if random history ring-buffer recording (0x0339b062) is active.
    // Verified @ 0x01c3e29f..0x01c3e314: 0x0339b400 is g_bMainThreadInitialized (always 1), 0x0339b061 is
    // g_bSuppressMainThreadWarning (always 0 on main thread because TLS+0x10648==1 skips it), and vanilla
    // 0x002ef4fc..0x002ef5eb clears tracker+0x38 bit 0 before CRandom::GenerateBatch and logs only rng[n-1]
    // once via 0x01d0bad0 if bit 0 was set; we mirror that in O(1) below!
    const uint8_t rec_hist = *reinterpret_cast<const uint8_t*>(b + s4_micro_rva::kRecordRngHistoryGlobal);
    if (rec_hist != 0) {
        g_s4m.pool.set_keep_warm(false);
        ++g_s4m.m4_fallbacks;
        g_s4m.orig_ship_par_top(a1, a2);
        return;
    }

    void* const tracker    = g_s4m.fn_get_dbg_tracker();
    const uint32_t dbg_flg = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);

    // O(1) Stateless Counter-PRNG Advance (identical to 0x01c3e240 for count=n!)
    auto* const rng_cnt_ptr = reinterpret_cast<uint32_t*>(b + s4_micro_rva::kRngCounterGlobal);
    auto* const rng_shd_ptr = reinterpret_cast<uint32_t*>(b + s4_micro_rva::kRngCounterShadowGlobal);
    const uint32_t counter0 = *rng_cnt_ptr;
    const uint32_t seed     = *reinterpret_cast<const uint32_t*>(b + s4_micro_rva::kRngSeedGlobal);
    const uint32_t counter1 = counter0 + static_cast<uint32_t>(n);

    // One-time live shadow verification of s4_crandom_eval_exact vs real 0x01c3e240 when MTS_S4_MICRO_VERIFY=1!
    if (g_s4m.verify_limit > 0 && g_s4m.verify_rng_checked == 0) {
        const uint32_t sample_n = static_cast<uint32_t>(std::min<int32_t>(n, 256));
        uint32_t real_buf[256] = {};
        auto* const log_rng_ptr = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kLogRngGlobal);
        auto* const in_par_ptr  = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kInParallelFlagGlobal);
        auto* const dbg_flg_ptr = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38);
        const uint8_t saved_log = *log_rng_ptr;
        const uint8_t saved_par = *in_par_ptr;
        *log_rng_ptr = 0;
        *dbg_flg_ptr = dbg_flg & ~1u;
        *in_par_ptr  = 0;
        g_s4m.fn_crandom_gen_batch("s4_verify", 0, real_buf, sample_n);
        *in_par_ptr  = saved_par;
        *dbg_flg_ptr = dbg_flg;
        *log_rng_ptr = saved_log;

        uint64_t mm = 0;
        for (uint32_t k = 0; k < sample_n; ++k) {
            const uint32_t fast_v = s4_crandom_eval_exact(seed, counter0 + k);
            if (fast_v != real_buf[k]) ++mm;
        }
        g_s4m.verify_rng_checked    += sample_n;
        g_s4m.verify_rng_mismatches += mm;
        if (mm > 0 && g_s4m.log_fn) {
            g_s4m.log_fn("OPT S4_MICRO VERIFY MISMATCH in CRandom O(1): %llu / %u",
                         static_cast<unsigned long long>(mm), sample_n);
        }
        // Advance remaining (n - sample_n) counters
        *rng_cnt_ptr = counter1;
        *rng_shd_ptr = counter1;
    } else {
        *rng_cnt_ptr = counter1;
        *rng_shd_ptr = counter1;
    }
    if ((dbg_flg & 1u) != 0u) {
        const uint32_t last_rng = s4_crandom_eval_exact(seed, counter0 + static_cast<uint32_t>(n - 1));
        g_s4m.fn_dbg_tracker_log(
            reinterpret_cast<const char*>(b + s4_micro_rva::kS4M4LogFileStr),
            0xbf8,
            reinterpret_cast<const char*>(b + s4_micro_rva::kS4M4LogFmtStr),
            n,
            last_rng);
    }
    g_s4m.m4_rng_o1_skipped += static_cast<uint64_t>(n);

    // Dispatch parallel scan over g_StaticShipPtrArr on S4MicroPool, then PARK pool immediately
    // (S4M4 is the LAST S4MicroPool phase before Stage 3B M1's MicroWorkerPool runs at 0x002f00cc!)
    uint8_t** const ships = *reinterpret_cast<uint8_t***>(b + s4_micro_rva::kStaticShipPtrArr + 0x08);
    if (ships) {
        auto* const in_par_ptr = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kInParallelFlagGlobal);
        const uint8_t old_par  = *in_par_ptr;
        *in_par_ptr = 1;

        S4M4ShipParCtx ctx{};
        ctx.ships      = ships;
        ctx.count      = n;
        ctx.seed       = seed;
        ctx.counter0   = counter0;
        ctx.fleet_pool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
        ctx.null_fleet = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);
        ctx.map_hdr    = reinterpret_cast<const uint8_t*>(b + s4_micro_rva::kFleetCombatBuffMap);

        // Verified @ 0x002ef615..0x002ef68c: [0x02a42708] == 1 enables parallel dispatch (0 = serial fallback)
        const bool par_disabled = (*reinterpret_cast<const uint8_t*>(b + s4_micro_rva::kDisableParallelFlagGlobal) == 0);
        const uint32_t nt = (!par_disabled && n >= 32) ? g_s4m.pool.total_threads() : 1u;

        // Clear keep_warm BEFORE dispatch so workers park immediately on SleepConditionVariableSRW upon completion!
        g_s4m.pool.set_keep_warm(false);
        if (nt > 1u) {
            g_s4m.pool.dispatch(&s4m4_ship_par_worker, &ctx);
        } else {
            s4m4_ship_par_worker(0u, 1u, &ctx);
        }

        *in_par_ptr = old_par;

        for (uint32_t t = 0; t < nt; ++t) {
            g_s4m.m4_ships_combat_ran += ctx.combat_ran[t];
        }
    } else {
        g_s4m.pool.set_keep_warm(false);
    }
}

// ============================================================================
// S4M5: Fast Parallel CCombat::UpdateParallel (0x003486a0) + Early-Out CCombatSerial (0x002ef97f)
// ============================================================================
struct S4M5CombatParCtx {
    uint8_t* const* active_combats;
    int32_t         active_count;
    volatile LONG   next_idx;
    uint64_t        ran[S4MicroWorkerPool::kMaxWorkers];
};

void s4m5_combat_par_worker(uint32_t tid, uint32_t /*nthreads*/, void* user_ctx) {
    auto* ctx = static_cast<S4M5CombatParCtx*>(user_ctx);
    uint8_t* const* const combats = ctx->active_combats;
    const int32_t total           = ctx->active_count;

    uint64_t rn = 0;
    for (;;) {
        const LONG idx = InterlockedIncrement(&ctx->next_idx) - 1;
        if (idx >= static_cast<LONG>(total)) break;
        g_s4m.fn_combat_par_body(combats[idx]);
        ++rn;
    }

    ctx->ran[tid] = rn;
}

void __fastcall detour_combat_par_dispatch(void* ctx_ptr, int32_t /*unused_edx*/, int32_t count, int32_t /*unused_r9d*/) {
    ++g_s4m.m5_par_calls;
    if (count <= 0 || !ctx_ptr) return;

    const uintptr_t b = g_s4m.exe_base;
    const uint8_t* const arr_hdr = *reinterpret_cast<const uint8_t* const*>(ctx_ptr);
    if (!arr_hdr) return;
    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(arr_hdr + 0x08);
    if (!handles) return;

    const uint8_t* const fpool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
    uint8_t* const null_fleet  = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);

    // Filter out inactive/non-combat fleets upfront (avoids waking pool at all when 0-1 fleets are in combat,
    // and guarantees full multi-core dynamic work-stealing even when < 128 massive doomstack fleets battle!)
    g_s4m.active_combats.clear();
    uint64_t sk = 0;
    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count) {
            prefetch_fleet_slot(fpool, handles[i + 4], false);
        }
        uint8_t* const fleet = resolve_fleet_fast(fpool, null_fleet, handles[i]);
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(fleet + 0x1268);
        if (((flags >> 21) & 1u) != 0u) {
            ++sk;
            continue;
        }
        uint8_t* const c = fleet + 0x798;
        // Fast check matching 0x00e9603c..0x00e9608c before full 0x00e96010 call:
        // zero c+0x154, c+0x16c, c+0x170 only if non-zero (avoids dirtying cache lines on idle fleets!)
        const uint32_t state = *reinterpret_cast<const uint32_t*>(fleet + 0x690);
        const bool bad_state = (state == 0u || state == 1u || state == 4u || state == 5u);
        const bool can_comb  = (((flags >> 10) & 1u) != 0u) && (fleet[0x1280] != 0x0cu);
        if (bad_state || !can_comb) {
            if (*reinterpret_cast<const int32_t*>(c + 0x154) != 0) *reinterpret_cast<int32_t*>(c + 0x154) = 0;
            if (*reinterpret_cast<const int32_t*>(c + 0x16c) != 0) *reinterpret_cast<int32_t*>(c + 0x16c) = 0;
            if (c[0x170] != 0) c[0x170] = 0;
            ++sk;
            continue;
        }
        g_s4m.active_combats.push_back(c);
    }
    g_s4m.m5_par_skipped_inactive += sk;

    const int32_t n_active = static_cast<int32_t>(g_s4m.active_combats.size());
    if (n_active <= 0) {
        return;
    }

    // LPT descending order by fleet ship count [fleet + 0x32c] prevents heavy doomstacks from becoming tail stragglers
    if (n_active >= 4) {
        std::sort(g_s4m.active_combats.begin(), g_s4m.active_combats.end(), [](const uint8_t* a, const uint8_t* b_ptr) {
            const int32_t sa = *reinterpret_cast<const int32_t*>(a - 0x798 + 0x32c);
            const int32_t sb = *reinterpret_cast<const int32_t*>(b_ptr - 0x798 + 0x32c);
            return sa > sb;
        });
    }

    auto* const in_par_ptr = reinterpret_cast<uint8_t*>(b + s4_micro_rva::kInParallelFlagGlobal);
    const uint8_t old_par  = *in_par_ptr;
    *in_par_ptr = 1;

    void* const tracker = g_s4m.fn_get_dbg_tracker();
    const uint32_t old_dbg_flags = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags | 2u;

    // Keep pool warm if subsequent S4M phases will run right after P3/P4
    const bool keep_after = g_s4m.feat_shipptr || g_s4m.feat_fleetmove || g_s4m.feat_aura || g_s4m.feat_shippar;
    g_s4m.pool.set_keep_warm(keep_after);

    if (n_active == 1 || g_s4m.pool.total_threads() <= 1u) {
        g_s4m.fn_combat_par_body(g_s4m.active_combats[0]);
        ++g_s4m.m5_par_ran;
    } else {
        S4M5CombatParCtx cctx{};
        cctx.active_combats = g_s4m.active_combats.data();
        cctx.active_count   = n_active;
        cctx.next_idx       = 0;

        g_s4m.pool.dispatch(&s4m5_combat_par_worker, &cctx);

        const uint32_t nt = g_s4m.pool.total_threads();
        for (uint32_t t = 0; t < nt; ++t) {
            g_s4m.m5_par_ran += cctx.ran[t];
        }
    }

    if (((*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38) & 2u) != 0u) &&
        ((old_dbg_flags & 2u) == 0u)) {
        g_s4m.fn_flush_dbg_tracker(tracker);
    }
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38) = old_dbg_flags;
    *in_par_ptr = old_par;
}

extern "C" void __fastcall micro_s4_phase3_combat_serial(int64_t fleet_count) {
    ++g_s4m.m5_serial_calls;
    if (fleet_count <= 0) return;

    const uintptr_t b = g_s4m.exe_base;
    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(b + s4_micro_rva::kStaticFleetHandleArr + 0x08);
    if (!handles) return;

    const uint8_t* const fpool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kFleetPoolPtr);
    uint8_t* const null_fleet  = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullFleetPtr);

    uint64_t skipped = 0;
    uint64_t ran     = 0;

    for (int64_t i = 0; i < fleet_count; ++i) {
        if (i + 4 < fleet_count) {
            prefetch_fleet_slot(fpool, handles[i + 4], false);
        }
        uint8_t* const fleet = resolve_fleet_fast(fpool, null_fleet, handles[i]);
        if (!call_fleet_is_valid(fleet)) {
            ++skipped;
            continue;
        }
        if (((*reinterpret_cast<const uint32_t*>(fleet + 0x1268) >> 21) & 1u) != 0u) {
            ++skipped;
            continue;
        }
        const int32_t nships = *reinterpret_cast<const int32_t*>(fleet + 0x32c);
        if (nships != 0) {
            const int32_t active_ships = nships - *reinterpret_cast<const int32_t*>(fleet + 0x1340);
            const int32_t c134c        = *reinterpret_cast<const int32_t*>(fleet + 0x134c);
            if (c134c > 0 && c134c >= active_ships) {
                ++skipped;
                continue;
            }
        }
        // Proven in 0x00e97860: skip 0x00d770e0 cache-miss & call completely when no combat state exists!
        const uint32_t state = *reinterpret_cast<const uint32_t*>(fleet + 0x690);
        if (state == 0u || state == 1u || state == 4u || state == 5u) {
            ++skipped;
            continue;
        }
        uint8_t* const c = fleet + 0x798;
        const bool has_work =
            (*reinterpret_cast<const int32_t*>(c + 0x16c) != 0) ||
            (c[0x170] != 0) ||
            (*reinterpret_cast<const int32_t*>(c + 0x1c) != 0) ||
            (*reinterpret_cast<const int32_t*>(c + 0x154) > 0);
        if (!has_work) {
            ++skipped;
            continue;
        }
        g_s4m.fn_combat_ser_body(c);
        ++ran;
    }

    g_s4m.m5_serial_skipped_noop += skipped;
    g_s4m.m5_serial_ran          += ran;
}

// ============================================================================
// S4M6: Single-Pass AVX2 3-ID CHangar::MicroUpdate (0x0072ffd0)
// ============================================================================
void __fastcall detour_hangar_micro(uint8_t* hangar, const void* ctx_ptr) {
    const uint8_t* const ctx = static_cast<const uint8_t*>(ctx_ptr);
    // In-combat (~1% of calls): handles strike craft launch -> delegate to vanilla
    if (ctx[0x10] != 0) {
        if (auto* c = get_s4_tls_counters()) ++c->m6_hangar_combat_fb;
        g_s4m.orig_hangar_micro(hangar, ctx_ptr);
        return;
    }

    auto* tls_c = get_s4_tls_counters();

    // Resolve owning ship (fast hit via ctx->ship avoiding CShip pool lookup!)
    const uint8_t* const section = *reinterpret_cast<const uint8_t* const*>(hangar + 0x18);
    const uint8_t* const tmpl    = *reinterpret_cast<const uint8_t* const*>(hangar + 0x08);
    const uint8_t* const mod_db  = *reinterpret_cast<const uint8_t* const*>(g_s4m.exe_base + s4_micro_rva::kModifierDbPtrGlobal);
    if (!section || !tmpl || !mod_db) {
        g_s4m.orig_hangar_micro(hangar, ctx_ptr);
        return;
    }
    const uint32_t ship_handle = *reinterpret_cast<const uint32_t*>(section + 0x80);
    uint8_t* ship              = *reinterpret_cast<uint8_t* const*>(ctx + 0x00);
    if (!ship || *reinterpret_cast<const uint32_t*>(ship + 0x18) != ship_handle) {
        const uintptr_t b = g_s4m.exe_base;
        const uint8_t* spool = *reinterpret_cast<const uint8_t* const*>(b + s4_micro_rva::kShipPoolPtr);
        uint8_t* null_ship   = *reinterpret_cast<uint8_t**>(b + s4_micro_rva::kNullShipPtr);
        ship = resolve_ship_fast(spool, null_ship, ship_handle);
    }

    void* const mod_sub = ship + 0x40;
    auto* const vtbl_m  = *reinterpret_cast<void***>(mod_sub);
    const uint8_t* const mods_obj = reinterpret_cast<VtablePtrFn>(vtbl_m[18])(mod_sub); // +0x90 (18 * 8 = 0x90)

    const uint32_t* const mod_ids = *reinterpret_cast<const uint32_t* const*>(mods_obj + 0x10);
    const int32_t         mod_cnt = *reinterpret_cast<const int32_t*>(mods_obj + 0x1c);
    const uint8_t*  const mod_v16 = *reinterpret_cast<const uint8_t* const*>(mods_obj + 0x38);

    const S4HangarModResult mr = g_s4m.has_avx2
        ? s4_scan_hangar_mods_avx2(mod_ids, mod_v16, mod_cnt)
        : s4_scan_hangar_mods_scalar(mod_ids, mod_v16, mod_cnt);

    S4HangarUpdateParams p{};
    p.base_count     = *reinterpret_cast<const int32_t*>(tmpl + 0x1170);
    p.base_regen     = *reinterpret_cast<const int64_t*>(tmpl + 0x1178);
    p.max_cooldown   = *reinterpret_cast<const int64_t*>(tmpl + 0x1180);
    p.min_count_mult = *reinterpret_cast<const int64_t*>(mod_db + 0x13550);
    p.clamp_1bf      = ((*reinterpret_cast<const uint32_t*>(mod_db + 0x133f8) >> 5) & 1u) != 0u;
    p.clamp_1c0      = ((*reinterpret_cast<const uint32_t*>(mod_db + 0x134a8) >> 5) & 1u) != 0u;
    p.clamp_1c1      = ((*reinterpret_cast<const uint32_t*>(mod_db + 0x13558) >> 5) & 1u) != 0u;
    p.cur_craft      = *reinterpret_cast<const int64_t*>(hangar + 0x20);
    p.cur_cooldown   = *reinterpret_cast<const int64_t*>(hangar + 0x28);

    int64_t new_craft = 0;
    int64_t new_cd    = 0;
    s4_compute_hangar_update_exact(p, mr, &new_craft, &new_cd);

    if (g_s4m.verify_limit > 0 && InterlockedDecrement64(&g_s4m.verify_hangar_budget) >= 0) {
        g_s4m.orig_hangar_micro(hangar, ctx_ptr);
        const int64_t van_craft = *reinterpret_cast<const int64_t*>(hangar + 0x20);
        const int64_t van_cd    = *reinterpret_cast<const int64_t*>(hangar + 0x28);
        const bool ok = (new_craft == van_craft && new_cd == van_cd);
        if (tls_c) {
            ++tls_c->verify_checked;
            if (!ok) ++tls_c->verify_mismatches;
        }
        if (!ok && g_s4m.log_fn) {
            g_s4m.log_fn("OPT S4_MICRO VERIFY MISMATCH in CHangar: craft(%lld vs %lld) cd(%lld vs %lld)",
                         new_craft, van_craft, new_cd, van_cd);
        }
        if (tls_c) ++tls_c->m6_hangar_fast;
        return;
    }

    if (new_craft != p.cur_craft) {
        *reinterpret_cast<int64_t*>(hangar + 0x20) = new_craft;
    }
    if (new_cd != p.cur_cooldown) {
        *reinterpret_cast<int64_t*>(hangar + 0x28) = new_cd;
    }
    if (tls_c) {
        ++tls_c->m6_hangar_fast;
        if (new_craft == p.cur_craft && new_cd == p.cur_cooldown) {
            ++tls_c->m6_hangar_unchanged;
        }
    }
}

// ============================================================================
// Mid-Function Near-Exec Stub Emitter (exact Win64 16B-aligned stack)
// ============================================================================
bool install_s4_midfn_stub(
    const char*    name,
    uintptr_t      patch_addr,
    uintptr_t      resume_addr,
    const uint8_t* expected_bytes,
    size_t         patch_len,
    const uint8_t* stub_code,
    size_t         stub_len)
{
    if (patch_len < 5u || patch_len > 32u || stub_len > 64u) return false;

    uint8_t* stub_mem = static_cast<uint8_t*>(mts_alloc_near_exec(patch_addr, 64u));
    if (!stub_mem) return false;

    const int64_t jmp_to_stub_rel = reinterpret_cast<int64_t>(stub_mem) - static_cast<int64_t>(patch_addr + 5u);
    if (jmp_to_stub_rel < INT32_MIN || jmp_to_stub_rel > INT32_MAX) return false;

    const uintptr_t back_jmp_ip  = reinterpret_cast<uintptr_t>(stub_mem) + stub_len;
    const int64_t   jmp_back_rel = static_cast<int64_t>(resume_addr) - static_cast<int64_t>(back_jmp_ip + 5u);
    if (jmp_back_rel < INT32_MIN || jmp_back_rel > INT32_MAX) return false;

    std::memcpy(stub_mem, stub_code, stub_len);
    stub_mem[stub_len] = 0xE9u;
    const int32_t back_rel32 = static_cast<int32_t>(jmp_back_rel);
    std::memcpy(stub_mem + stub_len + 1u, &back_rel32, 4u);
    FlushInstructionCache(GetCurrentProcess(), stub_mem, stub_len + 5u);

    uint8_t patch_bytes[32];
    patch_bytes[0] = 0xE9u;
    const int32_t to_rel32 = static_cast<int32_t>(jmp_to_stub_rel);
    std::memcpy(patch_bytes + 1u, &to_rel32, 4u);
    for (size_t i = 5u; i < patch_len; ++i) {
        patch_bytes[i] = 0x90u;
    }
    return mts_apply_code_patch(name, patch_addr, expected_bytes, patch_bytes, patch_len);
}

bool install_s4m3_ship_ptr_patch(uintptr_t exe_base) {
    // Entry @ 0x002f003b: rsp%16==0, r13=CGameState*, r12=ship_count, rsi=0
    // Call micro_s4_build_ship_ptrs(r13), then jmp 0x002f00bd
    uint8_t stub[32];
    size_t p = 0;
    stub[p++] = 0x4Cu; stub[p++] = 0x89u; stub[p++] = 0xE9u;             // mov rcx, r13
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xECu; stub[p++] = 0x20u; // sub rsp, 0x20
    stub[p++] = 0x48u; stub[p++] = 0xB8u;                                // mov rax, imm64
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&micro_s4_build_ship_ptrs);
    std::memcpy(stub + p, &fn_addr, 8u); p += 8u;
    stub[p++] = 0xFFu; stub[p++] = 0xD0u;                                // call rax
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xC4u; stub[p++] = 0x20u; // add rsp, 0x20

    return install_s4_midfn_stub(
        "S4_MicroPhase5ShipPtr",
        exe_base + s4_micro_rva::kMicroPhase5ShipPtrPatch,
        exe_base + s4_micro_rva::kMicroPhase5ShipPtrResume,
        kPatchExpPhase5ShipPtr,
        sizeof(kPatchExpPhase5ShipPtr),
        stub, p);
}

bool install_s4m5_phase3_combat_patch(uintptr_t exe_base) {
    // Entry @ 0x002ef97f: rsp%16==0, r15=fleet_count ([rsp+0x40] already written @ 0x002ef97a), rsi=0, r13=CGameState*
    // Call micro_s4_phase3_combat_serial(r15), then jmp 0x002efa25
    uint8_t stub[32];
    size_t p = 0;
    stub[p++] = 0x4Cu; stub[p++] = 0x89u; stub[p++] = 0xF9u;             // mov rcx, r15
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xECu; stub[p++] = 0x20u; // sub rsp, 0x20
    stub[p++] = 0x48u; stub[p++] = 0xB8u;                                // mov rax, imm64
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&micro_s4_phase3_combat_serial);
    std::memcpy(stub + p, &fn_addr, 8u); p += 8u;
    stub[p++] = 0xFFu; stub[p++] = 0xD0u;                                // call rax
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xC4u; stub[p++] = 0x20u; // add rsp, 0x20

    return install_s4_midfn_stub(
        "S4_MicroPhase3Combat",
        exe_base + s4_micro_rva::kMicroPhase3CombatPatch,
        exe_base + s4_micro_rva::kMicroPhase3CombatResume,
        kPatchExpPhase3Combat,
        sizeof(kPatchExpPhase3Combat),
        stub, p);
}

} // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

size_t get_s4_micro_verify_table(const S4MicroHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kS4MicroVerifyTable;
    return sizeof(kS4MicroVerifyTable) / sizeof(kS4MicroVerifyTable[0]);
}

S4MicroStatsSnapshot get_opt_s4_micro_stats() {
    S4MicroStatsSnapshot s{};
    s.enabled                 = g_s4m.enabled;
    s.installed               = g_s4m.installed;
    s.hooks_ok                = g_s4m.hooks_ok;
    s.hooks_failed            = g_s4m.hooks_failed;
    s.worker_threads          = g_s4m.pool.total_threads();
    s.has_avx2                = g_s4m.has_avx2;
    s.feat_fleetmove          = g_s4m.feat_fleetmove;
    s.feat_aura               = g_s4m.feat_aura;
    s.feat_shipptr            = g_s4m.feat_shipptr;
    s.feat_shippar            = g_s4m.feat_shippar;
    s.feat_combat             = g_s4m.feat_combat;
    s.feat_hangar             = g_s4m.feat_hangar;
    s.m1_calls                = g_s4m.m1_calls;
    s.m1_f1_fast_idle         = g_s4m.m1_f1_fast_idle;
    s.m1_f1_fallback_order    = g_s4m.m1_f1_fallback_order;
    s.m1_f2_fast_skip         = g_s4m.m1_f2_fast_skip;
    s.m1_f2_active            = g_s4m.m1_f2_active;
    s.m1_f3_skipped_idle      = g_s4m.m1_f3_skipped_idle;
    s.m1_f3_ran               = g_s4m.m1_f3_ran;
    s.m1_f4_stationary_zerowr = g_s4m.m1_f4_stationary_zerowr;
    s.m1_f4_moving            = g_s4m.m1_f4_moving;
    s.m1_f4_combat            = g_s4m.m1_f4_combat;
    s.m1_f5_dirty_copyback    = g_s4m.m1_f5_dirty_copyback;
    s.m2_calls                = g_s4m.m2_calls;
    s.m2_fleets_hashed        = g_s4m.m2_fleets_hashed;
    s.m2_fleets_changed       = g_s4m.m2_fleets_changed;
    s.m2_p2_skipped_empty     = g_s4m.m2_p2_skipped_empty;
    s.m2_p2_ships_applied     = g_s4m.m2_p2_ships_applied;
    s.m3_calls                = g_s4m.m3_calls;
    s.m3_ships_resolved       = g_s4m.m3_ships_resolved;
    s.m4_calls                = g_s4m.m4_calls;
    s.m4_rng_o1_skipped       = g_s4m.m4_rng_o1_skipped;
    s.m4_ships_combat_ran     = g_s4m.m4_ships_combat_ran;
    s.m4_fallbacks            = g_s4m.m4_fallbacks;
    s.m5_par_calls            = g_s4m.m5_par_calls;
    s.m5_par_skipped_inactive = g_s4m.m5_par_skipped_inactive;
    s.m5_par_ran              = g_s4m.m5_par_ran;
    s.m5_serial_calls         = g_s4m.m5_serial_calls;
    s.m5_serial_skipped_noop  = g_s4m.m5_serial_skipped_noop;
    s.m5_serial_ran           = g_s4m.m5_serial_ran;
    s.verify_checked          = g_s4m.verify_rng_checked;
    s.verify_mismatches       = g_s4m.verify_rng_mismatches;

    if (g_s4m.tls_slots) {
        const LONG cur_cnt = InterlockedCompareExchange(&g_s4m.tls_count, 0, 0);
        const uint32_t n = static_cast<uint32_t>(std::min<LONG>(cur_cnt, static_cast<LONG>(kS4MaxCounterThreads)));
        for (uint32_t i = 0; i < n; ++i) {
            const auto& c = g_s4m.tls_slots[i];
            s.m6_hangar_fast      += c.m6_hangar_fast;
            s.m6_hangar_unchanged += c.m6_hangar_unchanged;
            s.m6_hangar_combat_fb += c.m6_hangar_combat_fb;
            s.verify_checked      += c.verify_checked;
            s.verify_mismatches   += c.verify_mismatches;
        }
    }
    return s;
}

OptModuleResult init_opt_s4_micro(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s4_micro";

    const bool master = mts_env_bool(L"MTS_OPT_S4_MICRO", false);
    if (!master) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S4_MICRO=0)");
        return res;
    }

    g_s4m.exe_base = ctx.exe_base;
    g_s4m.log_fn   = ctx.log_fn;
    g_s4m.enabled  = true;
    g_s4m.has_avx2 = detect_avx2_support();

    g_s4m.feat_fleetmove = mts_env_bool(L"MTS_OPT_S4_MICRO_FLEETMOVE", true);
    g_s4m.feat_aura      = mts_env_bool(L"MTS_OPT_S4_MICRO_AURA",      true);
    g_s4m.feat_shipptr   = mts_env_bool(L"MTS_OPT_S4_MICRO_SHIPPTR",   true);
    g_s4m.feat_shippar   = mts_env_bool(L"MTS_OPT_S4_MICRO_SHIPPAR",   true);
    g_s4m.feat_combat    = mts_env_bool(L"MTS_OPT_S4_MICRO_COMBAT",    true);
    g_s4m.feat_hangar    = mts_env_bool(L"MTS_OPT_S4_MICRO_HANGAR",    true);

    const int verify_env = mts_env_int(L"MTS_S4_MICRO_VERIFY", 0);
    g_s4m.verify_limit = (verify_env > 0) ? static_cast<uint64_t>(verify_env) : 0ULL;
    const LONG64 budget = (verify_env == 1) ? 5000LL : static_cast<LONG64>(g_s4m.verify_limit);
    g_s4m.verify_f1_budget     = budget;
    g_s4m.verify_murmur_budget = budget;
    g_s4m.verify_hangar_budget = budget;

    const uintptr_t b = ctx.exe_base;
    g_s4m.fn_fleet_move_p1     = reinterpret_cast<FleetMoveP1BodyFn>(b + s4_micro_rva::kFleetMoveP1Body);
    g_s4m.fn_fleet_move_p2     = reinterpret_cast<FleetMoveP2BodyFn>(b + s4_micro_rva::kFleetMoveP2Body);
    g_s4m.fn_fleet_move_post   = reinterpret_cast<FleetMovePostFn>(b + s4_micro_rva::kFleetMoveSerialPost);
    g_s4m.fn_fleet_has_arrived = reinterpret_cast<FleetHasArrivedFn>(b + s4_micro_rva::kFleetHasArrivedOrbit);
    g_s4m.fn_default_move_temp = reinterpret_cast<DefaultMoveTempFn>(b + s4_micro_rva::kDefaultMoveTempCtor);
    g_s4m.fn_assign_move_temp  = reinterpret_cast<AssignMoveTempFn>(b + s4_micro_rva::kAssignMoveTemp);
    g_s4m.fn_ship_combat_move  = reinterpret_cast<ShipCombatMoveFn>(b + s4_micro_rva::kShipCombatMove);
    g_s4m.fn_fleet_chk_c1      = reinterpret_cast<FleetCheckCombat1Fn>(b + s4_micro_rva::kFleetCheckCombat1);
    g_s4m.fn_fleet_chk_c2      = reinterpret_cast<FleetCheckCombat2Fn>(b + s4_micro_rva::kFleetCheckCombat2);
    g_s4m.fn_ship_par_body     = reinterpret_cast<ShipMicroParBodyFn>(b + s4_micro_rva::kShipMicroParallelBody);
    g_s4m.fn_combat_par_body   = reinterpret_cast<CombatParBodyFn>(b + s4_micro_rva::kCombatParBody);
    g_s4m.fn_combat_ser_body   = reinterpret_cast<CombatSerialBodyFn>(b + s4_micro_rva::kCombatSerialBody);
    g_s4m.fn_aura_buf_resize   = reinterpret_cast<AuraBufResizeFn>(b + s4_micro_rva::kAuraBufResize);
    g_s4m.fn_ship_aura_p2      = reinterpret_cast<ShipAuraPhase2Fn>(b + s4_micro_rva::kShipAuraPhase2Body);
    g_s4m.fn_aura_p2_dispatch  = reinterpret_cast<AuraP2DispatchFn>(b + 0x00eb5e70u);
    g_s4m.fn_pdx_u32_insert    = reinterpret_cast<PdxArrU32InsertFn>(b + s4_micro_rva::kPdxArrayU32Insert);
    g_s4m.fn_pdx_ptr_push      = reinterpret_cast<PdxArrPtrPushFn>(b + s4_micro_rva::kPdxArrayPtrGrowPush);
    g_s4m.fn_ship_get_owner    = reinterpret_cast<ShipGetOwnerFn>(b + s4_micro_rva::kShipGetOwner);
    g_s4m.fn_country_hostile   = reinterpret_cast<CountryHostileFn>(b + s4_micro_rva::kCountryIsHostileTo);
    g_s4m.fn_country_friendly  = reinterpret_cast<CountryFriendlyFn>(b + s4_micro_rva::kCountryIsAlliedOrFriendly);
    g_s4m.fn_coord_get_gal     = reinterpret_cast<CoordGetGalObjFn>(b + s4_micro_rva::kCoordGetGalacticObject);
    g_s4m.fn_coord_update_z    = reinterpret_cast<CoordUpdateZFn>(b + s4_micro_rva::kCoordUpdateZ);
    g_s4m.fn_fixed_atan2       = reinterpret_cast<FixedAtan2Fn>(b + s4_micro_rva::kFixedAtan2);
    g_s4m.fn_get_dbg_tracker   = reinterpret_cast<GetDebugTrackerFn>(b + s4_micro_rva::kGetDebugTracker);
    g_s4m.fn_flush_dbg_tracker = reinterpret_cast<FlushDebugTrackerFn>(b + s4_micro_rva::kFlushDebugTracker);
    g_s4m.fn_dbg_tracker_log   = reinterpret_cast<DbgTrackerLogRngFn>(b + s4_micro_rva::kDbgTrackerLog);
    g_s4m.fn_murmur3_hash      = reinterpret_cast<Murmur3HashFn>(b + s4_micro_rva::kMurmur3Hash);
    g_s4m.fn_crandom_gen_batch = reinterpret_cast<CRandomGenBatchFn>(b + s4_micro_rva::kCRandomGenerateBatch);

    init_empty_combat_cache(&g_s4m.empty_cache);

    g_s4m.tls_idx = TlsAlloc();
    if (g_s4m.tls_idx != TLS_OUT_OF_INDEXES) {
        g_s4m.tls_slots = static_cast<S4MicroTlsCounters*>(
            VirtualAlloc(nullptr, sizeof(S4MicroTlsCounters) * kS4MaxCounterThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    }

    const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
    const uint32_t smt_target = (!ctx.is_asymmetric_vcache && ctx.logical_processors > phys)
        ? std::max<uint32_t>(phys, (ctx.logical_processors * 3u) / 4u)
        : phys;
    const uint32_t def_t = mts_cap_helper_pool_threads(std::min<uint32_t>(smt_target, S4MicroWorkerPool::kMaxWorkers));
    const int req_t = mts_env_int(L"MTS_S4_MICRO_THREADS", static_cast<int>(def_t));
    const uint32_t use_t = static_cast<uint32_t>(std::clamp(req_t, 1, static_cast<int>(S4MicroWorkerPool::kMaxWorkers)));
    g_s4m.pool.configure(use_t, ctx.is_asymmetric_vcache, ctx.vcache_ccd_mask);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    // S4M1: FleetMoveMgr::MicroUpdate
    if (g_s4m.feat_fleetmove) {
        g_s4m.sin_lut = static_cast<int32_t*>(
            VirtualAlloc(nullptr, sizeof(int32_t) * kS4SinLutSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (g_s4m.sin_lut) {
            s4_build_sin_quarter_lut(g_s4m.sin_lut);
            if (mts_install_detour(
                    "S4_FleetMoveMgr_Micro",
                    b + s4_micro_rva::kFleetMoveMgrMicro,
                    reinterpret_cast<void*>(&detour_fleet_move_mgr),
                    reinterpret_cast<void**>(&g_s4m.orig_fleet_move_mgr),
                    kSigFleetMoveMgrMicro,
                    sizeof(kSigFleetMoveMgrMicro))) {
                ++ok;
            } else {
                ++fail;
                g_s4m.feat_fleetmove = false;
            }
        } else {
            ++fail;
            g_s4m.feat_fleetmove = false;
        }
    }

    // S4M2: ShipAuraMgr::MicroUpdate
    if (g_s4m.feat_aura) {
        if (mts_install_detour(
                "S4_ShipAuraMgr_Micro",
                b + s4_micro_rva::kShipAuraMgrMicro,
                reinterpret_cast<void*>(&detour_ship_aura_mgr),
                reinterpret_cast<void**>(&g_s4m.orig_ship_aura_mgr),
                kSigShipAuraMgrMicro,
                sizeof(kSigShipAuraMgrMicro))) {
            ++ok;
        } else {
            ++fail;
            g_s4m.feat_aura = false;
        }
    }

    // S4M3: Parallel Ship Pointer Table Build
    if (g_s4m.feat_shipptr) {
        if (install_s4m3_ship_ptr_patch(b)) {
            ++ok;
        } else {
            ++fail;
            g_s4m.feat_shipptr = false;
        }
    }

    // S4M4: O(1) Counter-PRNG UpdateShipParallel
    if (g_s4m.feat_shippar) {
        if (mts_install_detour(
                "S4_UpdateShipParallelTop",
                b + s4_micro_rva::kUpdateShipParallelTop,
                reinterpret_cast<void*>(&detour_update_ship_par_top),
                reinterpret_cast<void**>(&g_s4m.orig_ship_par_top),
                kSigUpdateShipParallelTop,
                sizeof(kSigUpdateShipParallelTop))) {
            ++ok;
        } else {
            ++fail;
            g_s4m.feat_shippar = false;
        }
    }

    // S4M5: CombatParDispatch + Phase 3 Early-Out CCombatSerial
    if (g_s4m.feat_combat) {
        bool ok_par = mts_install_detour(
            "S4_CombatParDispatch",
            b + s4_micro_rva::kCombatParDispatch,
            reinterpret_cast<void*>(&detour_combat_par_dispatch),
            reinterpret_cast<void**>(&g_s4m.orig_combat_par_disp),
            kSigCombatParDispatch,
            sizeof(kSigCombatParDispatch));
        if (ok_par) ++ok; else ++fail;

        bool ok_ser = install_s4m5_phase3_combat_patch(b);
        if (ok_ser) ++ok; else ++fail;

        if (!ok_par && !ok_ser) {
            g_s4m.feat_combat = false;
        }
    }

    // S4M6: Single-Pass AVX2 CHangar::MicroUpdate
    if (g_s4m.feat_hangar) {
        if (mts_install_detour(
                "S4_HangarMicroUpdate",
                b + s4_micro_rva::kHangarMicroUpdate,
                reinterpret_cast<void*>(&detour_hangar_micro),
                reinterpret_cast<void**>(&g_s4m.orig_hangar_micro),
                kSigHangarMicroUpdate,
                sizeof(kSigHangarMicroUpdate))) {
            ++ok;
        } else {
            ++fail;
            g_s4m.feat_hangar = false;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_s4m.orig_fleet_move_mgr  = nullptr;
        g_s4m.orig_ship_aura_mgr   = nullptr;
        g_s4m.orig_ship_par_top    = nullptr;
        g_s4m.orig_combat_par_disp = nullptr;
        g_s4m.orig_hangar_micro    = nullptr;
        g_s4m.feat_fleetmove       = false;
        g_s4m.feat_aura            = false;
        g_s4m.feat_shipptr         = false;
        g_s4m.feat_shippar         = false;
        g_s4m.feat_combat          = false;
        g_s4m.feat_hangar          = false;
        ok = 0u;
    }

    g_s4m.hooks_ok     = ok;
    g_s4m.hooks_failed = fail;
    g_s4m.installed    = (ok > 0u && fail == 0u);

    res.enabled      = true;
    res.installed    = g_s4m.installed;
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(res.summary, sizeof(res.summary),
                  "fmove=%d aura=%d shipptr=%d shippar=%d combat=%d hangar=%d(%s) T=%u verify=%llu",
                  g_s4m.feat_fleetmove ? 1 : 0,
                  g_s4m.feat_aura ? 1 : 0,
                  g_s4m.feat_shipptr ? 1 : 0,
                  g_s4m.feat_shippar ? 1 : 0,
                  g_s4m.feat_combat ? 1 : 0,
                  g_s4m.feat_hangar ? 1 : 0,
                  g_s4m.has_avx2 ? "avx2" : "scalar",
                  g_s4m.pool.total_threads(),
                  static_cast<unsigned long long>(g_s4m.verify_limit));
    return res;
}

void shutdown_opt_s4_micro(bool process_terminating) {
    if (!g_s4m.enabled) return;
    g_s4m.pool.shutdown(process_terminating);
    if (!process_terminating) {
        if (g_s4m.sin_lut) {
            VirtualFree(g_s4m.sin_lut, 0, MEM_RELEASE);
            g_s4m.sin_lut = nullptr;
        }
        if (g_s4m.tls_slots) {
            VirtualFree(g_s4m.tls_slots, 0, MEM_RELEASE);
            g_s4m.tls_slots = nullptr;
        }
        if (g_s4m.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s4m.tls_idx);
            g_s4m.tls_idx = TLS_OUT_OF_INDEXES;
        }
        g_s4m.enabled   = false;
        g_s4m.installed = false;
    }
}

void append_opt_s4_micro_json(char* buf, size_t buf_cap, size_t* pos) {
    const S4MicroStatsSnapshot s = get_opt_s4_micro_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"has_avx2\": %s, "
        "\"features\": {\"fleetmove\": %s, \"aura\": %s, \"shipptr\": %s, \"shippar\": %s, \"combat\": %s, \"hangar\": %s}, "
        "\"m1_calls\": %llu, "
        "\"m1_f1_fast_idle\": %llu, "
        "\"m1_f1_fallback_order\": %llu, "
        "\"m1_f2_fast_skip\": %llu, "
        "\"m1_f2_active\": %llu, "
        "\"m1_f3_skipped_idle\": %llu, "
        "\"m1_f3_ran\": %llu, "
        "\"m1_f4_stationary_zerowr\": %llu, "
        "\"m1_f4_moving\": %llu, "
        "\"m1_f4_combat\": %llu, "
        "\"m1_f5_dirty_copyback\": %llu, "
        "\"m2_calls\": %llu, "
        "\"m2_fleets_hashed\": %llu, "
        "\"m2_fleets_changed\": %llu, "
        "\"m2_p2_skipped_empty\": %llu, "
        "\"m2_p2_ships_applied\": %llu, "
        "\"m3_calls\": %llu, "
        "\"m3_ships_resolved\": %llu, "
        "\"m4_calls\": %llu, "
        "\"m4_rng_o1_skipped\": %llu, "
        "\"m4_ships_combat_ran\": %llu, "
        "\"m4_fallbacks\": %llu, "
        "\"m5_par_calls\": %llu, "
        "\"m5_par_skipped_inactive\": %llu, "
        "\"m5_par_ran\": %llu, "
        "\"m5_serial_calls\": %llu, "
        "\"m5_serial_skipped_noop\": %llu, "
        "\"m5_serial_ran\": %llu, "
        "\"m6_hangar_fast\": %llu, "
        "\"m6_hangar_unchanged\": %llu, "
        "\"m6_hangar_combat_fb\": %llu, "
        "\"verify_checked\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.has_avx2 ? "true" : "false",
        s.feat_fleetmove ? "true" : "false",
        s.feat_aura ? "true" : "false",
        s.feat_shipptr ? "true" : "false",
        s.feat_shippar ? "true" : "false",
        s.feat_combat ? "true" : "false",
        s.feat_hangar ? "true" : "false",
        static_cast<unsigned long long>(s.m1_calls),
        static_cast<unsigned long long>(s.m1_f1_fast_idle),
        static_cast<unsigned long long>(s.m1_f1_fallback_order),
        static_cast<unsigned long long>(s.m1_f2_fast_skip),
        static_cast<unsigned long long>(s.m1_f2_active),
        static_cast<unsigned long long>(s.m1_f3_skipped_idle),
        static_cast<unsigned long long>(s.m1_f3_ran),
        static_cast<unsigned long long>(s.m1_f4_stationary_zerowr),
        static_cast<unsigned long long>(s.m1_f4_moving),
        static_cast<unsigned long long>(s.m1_f4_combat),
        static_cast<unsigned long long>(s.m1_f5_dirty_copyback),
        static_cast<unsigned long long>(s.m2_calls),
        static_cast<unsigned long long>(s.m2_fleets_hashed),
        static_cast<unsigned long long>(s.m2_fleets_changed),
        static_cast<unsigned long long>(s.m2_p2_skipped_empty),
        static_cast<unsigned long long>(s.m2_p2_ships_applied),
        static_cast<unsigned long long>(s.m3_calls),
        static_cast<unsigned long long>(s.m3_ships_resolved),
        static_cast<unsigned long long>(s.m4_calls),
        static_cast<unsigned long long>(s.m4_rng_o1_skipped),
        static_cast<unsigned long long>(s.m4_ships_combat_ran),
        static_cast<unsigned long long>(s.m4_fallbacks),
        static_cast<unsigned long long>(s.m5_par_calls),
        static_cast<unsigned long long>(s.m5_par_skipped_inactive),
        static_cast<unsigned long long>(s.m5_par_ran),
        static_cast<unsigned long long>(s.m5_serial_calls),
        static_cast<unsigned long long>(s.m5_serial_skipped_noop),
        static_cast<unsigned long long>(s.m5_serial_ran),
        static_cast<unsigned long long>(s.m6_hangar_fast),
        static_cast<unsigned long long>(s.m6_hangar_unchanged),
        static_cast<unsigned long long>(s.m6_hangar_combat_fb),
        static_cast<unsigned long long>(s.verify_checked),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
