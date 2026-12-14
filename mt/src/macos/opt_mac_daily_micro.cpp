#include "opt_mac_daily_micro.h"

#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <new>
#include <vector>

namespace mts::mac {

namespace {

// ============================================================================
// Audited arm64 Hook Specification Table (12 LC_FUNCTION_STARTS entries)
// ============================================================================
// Verified byte-for-byte against Stellaris v4.6.2 (9281) arm64 Mach-O
// (LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2):
//   - All 12 RVAs are exact LC_FUNCTION_STARTS entries inside __TEXT,__text.
//   - All 12 stolen 4-byte instructions are non-PC-relative prologues.
//   - Zero RVA or byte-range overlap with sibling macOS modules.
constexpr MacDailyMicroHookSpec kMacDailyMicroHookSpecs[] = {
    { "S4D3a_HasExploredSystem",       0x00dd434cu, { 0xF4, 0x4F, 0xBE, 0xA9, 0xFD, 0x7B, 0x01, 0xA9, 0xFD, 0x43, 0x00, 0x91 } },
    { "S4D3b_AddExploredSystem",       0x00dd4414u, { 0xFF, 0xC3, 0x01, 0xD1, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9 } },
    { "S4D3c_CountryCanSeeFleet",      0x002889ccu, { 0xF8, 0x5F, 0xBC, 0xA9, 0xF6, 0x57, 0x01, 0xA9, 0xF4, 0x4F, 0x02, 0xA9 } },
    { "S4D3d_SensorVisOuter",          0x0025ca40u, { 0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9 } },
    { "D4_UpdateSystemAccessCache",    0x002619b4u, { 0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9 } },
    { "D1a_SectorHopStrictSector",     0x00c4a104u, { 0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9 } },
    { "D1b_SectorHopAllowUnassigned",  0x00c4a858u, { 0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9 } },
    { "M2a_SinQuarterTurn",            0x0272efa4u, { 0xE9, 0xCC, 0x9C, 0xD2, 0x29, 0x41, 0xAD, 0xF2, 0x29, 0x00, 0xC0, 0xF2 } },
    { "M2b_ShipUpdateMove",            0x012d8960u, { 0xFF, 0x43, 0x02, 0xD1, 0xFC, 0x6F, 0x03, 0xA9, 0xFA, 0x67, 0x04, 0xA9 } },
    { "M2c_ShipCopyBackShadow",        0x012d3434u, { 0xF4, 0x4F, 0xBE, 0xA9, 0xFD, 0x7B, 0x01, 0xA9, 0xFD, 0x43, 0x00, 0x91 } },
    { "S4M4a_CRandomGenerateBatch",    0x024d3e50u, { 0xFF, 0x43, 0x01, 0xD1, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9 } },
    { "S4M4b_UpdateShipParallelRange", 0x00844a80u, { 0xFF, 0x83, 0x05, 0xD1, 0xFC, 0x6F, 0x10, 0xA9, 0xFA, 0x67, 0x11, 0xA9 } },
};

// ============================================================================
// AAPCS64 Game Function Typedefs
// ============================================================================
using HasExploredSystemFn    = uint32_t (*)(const void* ti, const void* sys);
using AddExploredSystemFn    = void     (*)(void* ti, const void* sys, uint32_t flag);
using CountryCanSeeFleetFn   = uint32_t (*)(void* country, void* fleet, uint32_t ignore_cloak);
using SensorVisOuterFn       = void     (*)(void* country);
using UpdateSysAccessCacheFn = void     (*)(void* country);
using SectorHopBfsFn         = uint16_t (*)(void* src, void* dst, uint16_t* out_err,
                                            const uint32_t* p_country_id,
                                            void* const* pp_sector,
                                            const uint16_t* p_max_jumps);
using SinQuarterTurnFn       = int64_t  (*)(const int64_t* in);
using ShipUpdateMoveFn       = void     (*)(uint8_t* ship);
using ShipCopyBackShadowFn   = void     (*)(uint8_t* ship);
using CRandomGenerateBatchFn = void     (*)(const char* file, int32_t line,
                                            uint32_t* out_buf, uint32_t count);
using UpdateShipParRangeFn   = void     (*)(void* ctx, int32_t begin, int32_t end);

// Internal unhooked Stellaris helpers
using CountryHasAccessToFn   = uint32_t (*)(void* country, int32_t access_type,
                                            void* owner, void* out_reason);
using CountryGetSysVisFn     = int32_t  (*)(void* country, void* sys);
using RecordUnseenSysFn      = void     (*)(void* unseen_arr, void* sys);
using SysHasHostileFn        = uint32_t (*)(void* sys, void* country,
                                            uint32_t a2, uint32_t a3);
using ShipMoveFormationFn    = void     (*)(uint8_t* ship, uint8_t* pos,
                                            int64_t* angle_ptr, int64_t* dir_ptr,
                                            int64_t* speed_ptr);
using ShipMicroParBodyFn     = void     (*)(uint8_t* ship, uint32_t rng_val,
                                            const void* cache_ptr);
using SetDebugLoopIdxFn      = void     (*)(int64_t idx);
using IsMainThreadFn         = uint32_t (*)();
using PdxMallocFn            = void*    (*)(size_t bytes);
using VtableBoolFn           = uint32_t (*)(void* self);
using VtableVoidFn           = void     (*)(void* self);

// Mach-O __DATA,__thread_vars descriptor layout
struct MachOTlvDescriptor {
    void*  (*thunk)(MachOTlvDescriptor*);
    void*  key;
    size_t offset;
};

// CPdxArray<uint16_t> layout at [CCountry + 0x1f8]
struct PdxUint16ArrayArm64 {
    void*     vtable;
    uint16_t* data;
    int32_t   capacity;
    int32_t   size;
};
static_assert(sizeof(PdxUint16ArrayArm64) == 24, "CPdxArray<uint16_t> must be 24 bytes");

// Read-only empty SCombatTargetCache (0xB0 bytes = 7 x 24B CPdxArray + uint64_t zero)
struct alignas(16) CombatTargetCacheArm64 {
    uint8_t raw[0xB0];

    void init_empty(uintptr_t exe_base) noexcept {
        std::memset(raw, 0, sizeof(raw));
        if (exe_base == 0) return;
        const uintptr_t vt_u32 = exe_base + mac_dm_off::kVtPdxArrayU32;
        const uintptr_t vt_t1  = exe_base + mac_dm_off::kVtPdxArrayTarget1;
        const uintptr_t vt_t2  = exe_base + mac_dm_off::kVtPdxArrayTarget2;
        *reinterpret_cast<uintptr_t*>(raw + 0x00u) = vt_u32;
        *reinterpret_cast<uintptr_t*>(raw + 0x18u) = vt_u32;
        *reinterpret_cast<uintptr_t*>(raw + 0x30u) = vt_u32;
        *reinterpret_cast<uintptr_t*>(raw + 0x48u) = vt_u32;
        *reinterpret_cast<uintptr_t*>(raw + 0x60u) = vt_u32;
        *reinterpret_cast<uintptr_t*>(raw + 0x78u) = vt_t1;
        *reinterpret_cast<uintptr_t*>(raw + 0x90u) = vt_t2;
    }
};
static_assert(sizeof(CombatTargetCacheArm64) == 0xB0, "CombatTargetCacheArm64 must be 0xB0 bytes");

// ============================================================================
// 128-Byte-Aligned Per-Thread Telemetry (Zero Cross-Core False Sharing!)
// ============================================================================
struct alignas(kAppleCacheLine) MacDmThreadStats {
    uint64_t explored_calls           = 0;
    uint64_t explored_o1_hits         = 0;
    uint64_t explored_builds          = 0;
    uint64_t explored_neon_scans      = 0;

    uint64_t cansee_calls             = 0;
    uint64_t cansee_fast_hits         = 0;
    uint64_t cansee_fallbacks         = 0;

    uint64_t access_calls             = 0;
    uint64_t access_owner_hits        = 0;
    uint64_t access_owner_misses      = 0;

    uint64_t sector_calls             = 0;
    uint64_t sector_self_hits         = 0;
    uint64_t sector_pred_rejects      = 0;
    uint64_t sector_hop_lb_rejects    = 0;
    uint64_t sector_bfs_runs          = 0;
    uint64_t sector_bfs_nodes         = 0;

    uint64_t sin_lut_hits             = 0;
    uint64_t sin_fallbacks            = 0;

    uint64_t move_calls               = 0;
    uint64_t move_stationary_zerowr   = 0;
    uint64_t move_active_noncombat    = 0;
    uint64_t move_combat_fallbacks    = 0;
    uint64_t copyback_calls           = 0;
    uint64_t copyback_clean_skips     = 0;

    uint64_t rng_batch_calls          = 0;
    uint64_t rng_batch_neon_generated = 0;
    uint64_t rng_batch_fallbacks      = 0;

    uint64_t shippar_ranges           = 0;
    uint64_t shippar_skipped_ooc      = 0;
    uint64_t shippar_combat_zerocopy  = 0;

    uint64_t pad_[2]                  = {};
};
static_assert(sizeof(MacDmThreadStats) == 2 * kAppleCacheLine,
              "MacDmThreadStats must be an exact multiple of 128-byte Apple cache lines");

constexpr uint32_t kMaxStatThreads = 128u;
alignas(kAppleCacheLine) MacDmThreadStats g_stat_slots[kMaxStatThreads]{};
alignas(kAppleCacheLine) std::atomic<uint32_t> g_stat_slot_count{0};

inline MacDmThreadStats* get_tls_stats() noexcept {
    static thread_local MacDmThreadStats* tl_slot = nullptr;
    if (!tl_slot) {
        const uint32_t idx = g_stat_slot_count.fetch_add(1u, std::memory_order_relaxed);
        tl_slot = &g_stat_slots[idx < kMaxStatThreads ? idx : (kMaxStatThreads - 1u)];
    }
    return tl_slot;
}

// ============================================================================
// Isolated 128-Byte-Aligned Shared State & Sin_QuarterTurn LUT
// ============================================================================
struct alignas(kAppleCacheLine) ExploredEpochLine {
    std::atomic<uint64_t> epoch{1u};
    std::atomic<uint64_t> mutations{0u};
};

ExploredEpochLine g_explored_epoch{};
alignas(kAppleCacheLine) int32_t g_sin_lut[kMacSinLutSize]{};
bool g_sin_lut_ready = false;

struct alignas(kAppleCacheLine) MacDmGlobalState {
    std::atomic<bool>      active{false};
    bool                   enabled          = false;
    bool                   installed        = false;
    bool                   daily_verify     = false;
    bool                   micro_verify     = false;
    uint32_t               hooks_ok         = 0;
    uint32_t               hooks_failed     = 0;
    uintptr_t              exe_base         = 0;
    MacLogFn               log_fn           = nullptr;

    // Original trampolines
    HasExploredSystemFn    orig_has_explored    = nullptr;
    AddExploredSystemFn    orig_add_explored    = nullptr;
    CountryCanSeeFleetFn   orig_can_see_fleet   = nullptr;
    SensorVisOuterFn       orig_sensor_vis      = nullptr;
    UpdateSysAccessCacheFn orig_sys_access      = nullptr;
    SectorHopBfsFn         orig_sector_strict   = nullptr;
    SectorHopBfsFn         orig_sector_allow    = nullptr;
    SinQuarterTurnFn       orig_sin_quarter     = nullptr;
    ShipUpdateMoveFn       orig_ship_move       = nullptr;
    ShipCopyBackShadowFn   orig_ship_copyback   = nullptr;
    CRandomGenerateBatchFn orig_crandom_batch   = nullptr;
    UpdateShipParRangeFn   orig_shippar_range   = nullptr;

    // Direct game helpers
    CountryHasAccessToFn   fn_country_access    = nullptr;
    CountryGetSysVisFn     fn_country_sys_vis   = nullptr;
    RecordUnseenSysFn      fn_record_unseen     = nullptr;
    SysHasHostileFn        fn_sys_has_hostile   = nullptr;
    ShipMoveFormationFn    fn_move_formation    = nullptr;
    ShipMicroParBodyFn     fn_ship_par_body     = nullptr;
    SetDebugLoopIdxFn      fn_set_dbg_idx       = nullptr;
    IsMainThreadFn         fn_is_main_thread    = nullptr;
    PdxMallocFn            fn_pdx_malloc        = nullptr;

    CombatTargetCacheArm64 empty_combat_cache{};

    std::atomic<uint64_t>  daily_verify_checks{0};
    std::atomic<uint64_t>  daily_verify_mismatches{0};
    std::atomic<uint64_t>  micro_verify_checks{0};
    std::atomic<uint64_t>  micro_verify_mismatches{0};
    std::atomic<uint32_t>  verify_logs_emitted{0};
};

MacDmGlobalState g_dm{};

template <typename... Args>
inline void dm_logf(const char* fmt, Args... args) noexcept {
    if (g_dm.log_fn) {
        g_dm.log_fn(fmt, args...);
    }
}

// ============================================================================
// Exact Stellaris CEntityPool Lookup & Fleet Combat Predicates
// ============================================================================
template <size_t HandleOffset>
inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + mac_dm_off::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + mac_dm_off::kPoolSlotsOff);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + HandleOffset) == handle) {
                    return obj;
                }
            }
        }
    }
    return null_obj;
}

inline const uint8_t* read_global_ptr(uintptr_t rva) noexcept {
    return g_dm.exe_base
        ? *reinterpret_cast<const uint8_t* const*>(g_dm.exe_base + rva)
        : nullptr;
}

inline void* read_global_voidp(uintptr_t rva) noexcept {
    return g_dm.exe_base
        ? *reinterpret_cast<void* const*>(g_dm.exe_base + rva)
        : nullptr;
}

// Exact inline of CCombat::IsInCombat(fleet + 0x780) (0x1011990ec..0x10119910c)
inline bool is_fleet_in_combat_arm64(const uint8_t* fleet) noexcept {
    if (!fleet) return false;
    const uint8_t* combat_fleet = *reinterpret_cast<const uint8_t* const*>(
        fleet + mac_dm_off::kFleetCombatFleetPtrOff);
    if (!combat_fleet) return false;
    if (*reinterpret_cast<const int32_t*>(combat_fleet + mac_dm_off::kFleetShipCountOff) == 0) {
        return false;
    }
    return *reinterpret_cast<const int32_t*>(fleet + mac_dm_off::kFleetCombatActiveIntOff) != 0;
}

// ============================================================================
// S4D3: L1D-Resident O(1) Explored-Systems Dense Bitset + NEON Content Cache
// ============================================================================
// Fits comfortably inside M1 Pro's 128 KB P-core L1D:
//   - 16 per-country slots x 1 KB inline bitset (8,192 stars) = 16 KB
//   - 1 MRU handle-position table (uint16_t[]) for generation-bit > 0 verification
//   - Dynamic overflow bitset up to 65,536 sparse star IDs + NEON fallback above 65,536
//   - Validated by atomic release/acquire mutation epoch (AddExploredSystem),
//     pointer/count/4-corner checks inside SensorVisOuter, and 16-wide ARM NEON
//     position-sensitive content hashing outside SensorVisOuter so even raw
//     in-place array mutations never return stale results.

constexpr size_t   kInlineBitWords     = 128u;               // 128 * 64 = 8,192 star IDs (1 KB)
constexpr uint32_t kInlineMaxStars     = 8192u;
constexpr uint32_t kMaxDirectBitStars  = 65536u;             // 8 KB max ext bitset
constexpr size_t   kExploredCacheSlots = 16u;

struct ExploredCountrySlot {
    const void*           ti_ptr       = nullptr;
    const uint32_t*       data_ptr     = nullptr;
    int32_t               count        = 0;
    uint32_t              max_idx      = 0;
    uint64_t              epoch        = 0;
    uint64_t              content_hash = 0;
    uint32_t              sample0      = 0;
    uint32_t              sample_q1    = 0;
    uint32_t              sample_mid   = 0;
    uint32_t              sample_last  = 0;
    uint64_t              last_use     = 0;
    bool                  all_gen_zero = true;
    bool                  has_huge_idx = false;
    uint64_t              inline_bits[kInlineBitWords]{};
    std::vector<uint64_t> ext_bits;
};

struct ExploredTlsCache {
    ExploredCountrySlot   slots[kExploredCacheSlots]{};
    uint64_t              use_clock         = 0;
    uint32_t              pass_depth        = 0;

    // MRU exact index map for O(1) verification when handle generation bits != 0
    const void*           mru_ti            = nullptr;
    const uint32_t*       mru_data          = nullptr;
    int32_t               mru_count         = 0;
    uint64_t              mru_epoch         = 0;
    bool                  mru_idx_collision = false;
    std::vector<uint16_t> mru_pos_plus1;

    void reset() noexcept {
        for (auto& s : slots) {
            s.ti_ptr = nullptr;
            s.count  = 0;
        }
        mru_ti     = nullptr;
        pass_depth = 0;
        use_clock  = 0;
    }
};

thread_local ExploredTlsCache t_explored_cache;

inline bool slot_get_bit(const ExploredCountrySlot& s, uint32_t idx) noexcept {
    const size_t word = idx >> 6;
    const uint64_t mask = 1ULL << (idx & 63u);
    if (idx < kInlineMaxStars) {
        return (s.inline_bits[word] & mask) != 0ULL;
    }
    return (word < s.ext_bits.size()) && ((s.ext_bits[word] & mask) != 0ULL);
}

inline void slot_build(
    ExploredTlsCache&    cache,
    ExploredCountrySlot& s,
    const void*          ti,
    const uint32_t*      arr,
    int32_t              cnt,
    uint64_t             cur_epoch,
    uint64_t             hash_val,
    bool                 hash_ready) noexcept
{
    uint32_t max_idx = 0;
    uint32_t or_all  = 0;
    bool     huge    = false;

    for (int32_t i = 0; i < cnt; ++i) {
        const uint32_t h   = arr[i];
        const uint32_t idx = h & 0x00FFFFFFu;
        or_all |= h;
        if (idx > max_idx) max_idx = idx;
        if (idx >= kMaxDirectBitStars) {
            huge = true;
        }
    }

    const uint32_t capped_max = (max_idx < kMaxDirectBitStars) ? max_idx : (kMaxDirectBitStars - 1u);
    const size_t   need_words = (static_cast<size_t>(capped_max) >> 6) + 1u;

    if (need_words <= kInlineBitWords) {
        std::memset(s.inline_bits, 0, need_words * sizeof(uint64_t));
    } else {
        std::memset(s.inline_bits, 0, sizeof(s.inline_bits));
        s.ext_bits.assign(need_words, 0ULL);
    }

    const bool all_gen0 = ((or_all & 0xFF000000u) == 0u);

    if (!all_gen0 && cnt <= 65534) {
        const size_t pos_len = static_cast<size_t>(capped_max) + 1u;
        cache.mru_pos_plus1.assign(pos_len, 0u);
        cache.mru_idx_collision = false;
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t h   = arr[i];
            const uint32_t idx = h & 0x00FFFFFFu;
            if (idx < kInlineMaxStars) {
                s.inline_bits[idx >> 6] |= (1ULL << (idx & 63u));
            } else if (idx < kMaxDirectBitStars) {
                s.ext_bits[idx >> 6] |= (1ULL << (idx & 63u));
            }
            if (idx < pos_len) {
                if (cache.mru_pos_plus1[idx] != 0u) {
                    const uint32_t prev_h = arr[cache.mru_pos_plus1[idx] - 1u];
                    if (prev_h != h) {
                        cache.mru_idx_collision = true;
                    }
                } else {
                    cache.mru_pos_plus1[idx] = static_cast<uint16_t>(i + 1);
                }
            }
        }
        cache.mru_ti    = ti;
        cache.mru_data  = arr;
        cache.mru_count = cnt;
        cache.mru_epoch = cur_epoch;
    } else {
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t idx = arr[i] & 0x00FFFFFFu;
            if (idx < kInlineMaxStars) {
                s.inline_bits[idx >> 6] |= (1ULL << (idx & 63u));
            } else if (idx < kMaxDirectBitStars) {
                s.ext_bits[idx >> 6] |= (1ULL << (idx & 63u));
            }
        }
        if (cache.mru_ti == ti) {
            cache.mru_ti = nullptr;
        }
    }

    s.ti_ptr       = ti;
    s.data_ptr     = arr;
    s.count        = cnt;
    s.max_idx      = max_idx;
    s.epoch        = cur_epoch;
    s.content_hash = hash_ready ? hash_val : mac_neon_hash_u32_array(arr, cnt);
    s.sample0      = arr[0];
    s.sample_q1    = arr[cnt >> 2];
    s.sample_mid   = arr[cnt >> 1];
    s.sample_last  = arr[cnt - 1];
    s.all_gen_zero = all_gen0;
    s.has_huge_idx = huge;
    s.last_use     = ++cache.use_clock;
}

struct SensorPassGuard {
    SensorPassGuard() noexcept  { ++t_explored_cache.pass_depth; }
    ~SensorPassGuard() noexcept { --t_explored_cache.pass_depth; }
};

// ============================================================================
// S4D3 Detour Implementations
// ============================================================================
uint32_t hk_has_explored_system(const void* ti, const void* sys) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->explored_calls;

    if (!ti || !sys) {
        return g_dm.orig_has_explored ? g_dm.orig_has_explored(ti, sys) : 0u;
    }

    // Exact rules global check matching 0x100dd4360..0x100dd4368:
    // if (*(exe_base + 0x035ea7da) == 0) return 1;
    if (g_dm.exe_base != 0) {
        const uint8_t explore_on = *reinterpret_cast<const uint8_t*>(
            g_dm.exe_base + mac_dm_off::kExploreEnabledByte);
        if (explore_on == 0u) {
            return 1u;
        }
    }

    const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff);
    const uint32_t fast_res = mac_explored_cache_lookup(ti, sys_handle);

    if (g_dm.daily_verify && g_dm.orig_has_explored) {
        const uint32_t van_res = g_dm.orig_has_explored(ti, sys);
        g_dm.daily_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (fast_res != van_res) {
            g_dm.daily_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_dm.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                dm_logf("[opt_mac_daily_micro] VERIFY MISMATCH S4D3a HasExplored: sys=0x%x fast=%u van=%u",
                        sys_handle, fast_res, van_res);
            }
            return van_res;
        }
    }

    return fast_res;
}

void hk_add_explored_system(void* ti, const void* sys, uint32_t flag) {
    g_dm.orig_add_explored(ti, sys, flag);
    mac_explored_cache_notify_mutated();
}

void hk_sensor_vis_outer(void* country) {
    SensorPassGuard guard;
    g_dm.orig_sensor_vis(country);
}

// S4D3c: CCountry::CanSeeFleet (0x002889cc)
uint32_t hk_country_can_see_fleet(void* country, void* fleet, uint32_t ignore_cloak) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->cansee_calls;

    if (!country || !fleet || g_dm.exe_base == 0) {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }

    auto* const cb = static_cast<uint8_t*>(country);
    auto* const fb = static_cast<uint8_t*>(fleet);

    // 1. fleet->vfn[12]() (+0x60, IsValid)
    void** const fvt = *reinterpret_cast<void***>(fb);
    if (!fvt || reinterpret_cast<VtableBoolFn>(fvt[12])(fleet) == 0u) {
        ++ts->cansee_fast_hits;
        return 0u;
    }

    // 2. disabled < ship_count && ((fleet_flags_0x11c8 & 0x20) == 0)
    const int32_t disabled = *reinterpret_cast<const int32_t*>(fb + mac_dm_off::kFleetDisabledCountOff);
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + mac_dm_off::kFleetShipCountOff);
    if (disabled >= ship_cnt || ((fb[mac_dm_off::kFleetFlagsOff] & 0x20u) != 0u)) {
        ++ts->cansee_fast_hits;
        return 0u;
    }

    // 3. Own fleet instant accept (0x100288a18..0x100288a28)
    const uint32_t fowner_h = *reinterpret_cast<const uint32_t*>(fb + mac_dm_off::kFleetOwnerHandleOff);
    const uint32_t my_h     = *reinterpret_cast<const uint32_t*>(cb + mac_dm_off::kCountryHandleOff);
    if (fowner_h == my_h) {
        ++ts->cansee_fast_hits;
        return 1u;
    }

    // 4. Delegate rare edge cases cleanly (reveal_systems non-empty, hyperjump state==4,
    //    global FOW override byte != 0, or actually-cloaked fleet with ignore_cloak==0)
    if (*reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryRevealCountOff) != 0 ||
        *reinterpret_cast<const int32_t*>(fb + mac_dm_off::kFleetStateEnumOff) == 4 ||
        *reinterpret_cast<const uint8_t*>(g_dm.exe_base + mac_dm_off::kFowOverrideByte) != 0u ||
        (((ignore_cloak & 1u) == 0u) && ((fb[mac_dm_off::kFleetCloakByteOff] & 0x20u) != 0u)))
    {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }

    // 5. Allied sensor sharing check (0x100288a34..0x100288b04)
    const uint8_t* cpool = read_global_ptr(mac_dm_off::kCountryPoolPtr);
    void*          nullc = read_global_voidp(mac_dm_off::kNullCountryPtr);
    auto* const fowner = static_cast<const uint8_t*>(
        resolve_pool_obj<mac_dm_off::kCountryHandleOff>(cpool, nullc, fowner_h));
    if (!fowner) {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }

    bool shared_sensors = (fowner == cb);
    if (!shared_sensors) {
        const uint32_t my_idx    = my_h & 0x00FFFFFFu;
        const int32_t  rel_count = *reinterpret_cast<const int32_t*>(fowner + mac_dm_off::kCountryRelFlagsCountOff);
        if (rel_count <= 0 || my_idx >= static_cast<uint32_t>(rel_count)) {
            ++ts->cansee_fallbacks;
            return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
        }
        const uint8_t* rel_arr = *reinterpret_cast<const uint8_t* const*>(fowner + mac_dm_off::kCountryRelFlagsDataOff);
        if (!rel_arr) {
            ++ts->cansee_fallbacks;
            return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
        }
        shared_sensors = ((rel_arr[static_cast<size_t>(my_idx) * 4u] & 0x08u) != 0u);
    }
    if (shared_sensors) {
        const uint8_t* ftype = *reinterpret_cast<const uint8_t* const*>(fowner + mac_dm_off::kCountryTypePtrOff);
        if (ftype && ((ftype[0x71u] & 0x02u) != 0u)) {
            ++ts->cansee_fast_hits;
            if (g_dm.daily_verify) {
                const uint32_t van = g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
                g_dm.daily_verify_checks.fetch_add(1u, std::memory_order_relaxed);
                if (van != 1u) g_dm.daily_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            }
            return 1u;
        }
    }

    // 6. Direct system visibility check without GetCloakDetection (0x100288be8..0x100288d50)
    void** const cvt = *reinterpret_cast<void***>(cb);
    if (!cvt || reinterpret_cast<VtableBoolFn>(cvt[11])(country) == 0u) {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }
    const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(cb + mac_dm_off::kCountryTypePtrOff);
    if (!ctype || ((ctype[0x72u] & 0x40u) != 0u)) {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }

    const uint32_t sys_h    = *reinterpret_cast<const uint32_t*>(fb + mac_dm_off::kFleetSysHandleOff);
    const uint8_t* gal_pool = read_global_ptr(mac_dm_off::kGalObjPoolPtr);
    void*          null_gal = read_global_voidp(mac_dm_off::kNullGalObjPtr);
    void* const    sys      = resolve_pool_obj<mac_dm_off::kGalObjHandleOff>(gal_pool, null_gal, sys_h);
    if (!sys) {
        ++ts->cansee_fallbacks;
        return g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
    }

    void** const svt = *reinterpret_cast<void***>(sys);
    const bool sys_valid = (svt != nullptr) && (reinterpret_cast<VtableBoolFn>(svt[2])(sys) != 0u);

    uint32_t vis = 0u;
    if (sys_valid) {
        const uint32_t sys_idx = (*reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff)) & 0x00FFFFFFu;
        const int32_t vis_cnt = *reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryVisCountOff);
        if (vis_cnt > 0 && sys_idx < static_cast<uint32_t>(vis_cnt)) {
            const uint8_t* vis_arr = *reinterpret_cast<const uint8_t* const*>(cb + mac_dm_off::kCountryVisDataOff);
            if (vis_arr) {
                vis = vis_arr[sys_idx];
            }
        }
    }

    if ((ctype[0x72u] & 0x20u) == 0u) {
        if (vis < 2u) vis = 2u;
    } else if (vis == 0u) {
        // Preserve exact side effect at 0x100288d40..0x100288d4c
        if (g_dm.fn_record_unseen) {
            g_dm.fn_record_unseen(cb + mac_dm_off::kCountryUnseenSysArrOff, sys);
        }
        ++ts->cansee_fast_hits;
        return 0u;
    }

    const uint32_t fast_res = (vis >= 3u && sys_valid) ? 1u : 0u;
    ++ts->cansee_fast_hits;

    if (g_dm.daily_verify) {
        const uint32_t van_res = g_dm.orig_can_see_fleet(country, fleet, ignore_cloak);
        g_dm.daily_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (fast_res != van_res) {
            g_dm.daily_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_dm.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                dm_logf("[opt_mac_daily_micro] VERIFY MISMATCH S4D3c CanSeeFleet: fast=%u van=%u",
                        fast_res, van_res);
            }
            return van_res;
        }
    }

    return fast_res;
}

// ============================================================================
// D4: CCountry::UpdateSystemAccessCache (0x002619b4) Memoization & Bitsets
// ============================================================================
struct AccessOwnerCache {
    static constexpr size_t kCap  = 512u;
    static constexpr size_t kMask = kCap - 1u;

    void*   keys[kCap];
    uint8_t masks[kCap];
    uint8_t used[kCap];

    void clear() noexcept {
        std::memset(used, 0, sizeof(used));
    }

    bool lookup(void* owner, uint8_t* out_mask) const noexcept {
        const size_t slot = (reinterpret_cast<uintptr_t>(owner) * 11400714819323198485ULL) >> (64 - 9);
        for (size_t probe = 0; probe < 16u; ++probe) {
            const size_t idx = (slot + probe) & kMask;
            if (!used[idx]) return false;
            if (keys[idx] == owner) {
                *out_mask = masks[idx];
                return true;
            }
        }
        return false;
    }

    void insert(void* owner, uint8_t mask) noexcept {
        const size_t slot = (reinterpret_cast<uintptr_t>(owner) * 11400714819323198485ULL) >> (64 - 9);
        for (size_t probe = 0; probe < 16u; ++probe) {
            const size_t idx = (slot + probe) & kMask;
            if (!used[idx] || keys[idx] == owner) {
                keys[idx]  = owner;
                masks[idx] = mask;
                used[idx]  = 1u;
                return;
            }
        }
    }
};

struct AccessTlsScratch {
    std::vector<uint32_t> blocked_gen;
    std::vector<uint32_t> blocked_handle;
    std::vector<uint32_t> restrict_gen;
    std::vector<uint32_t> restrict_handle;
    uint32_t              cur_gen = 0;

    void prepare(int32_t dim) {
        const size_t need = static_cast<size_t>(dim > 0 ? dim : 1);
        if (blocked_gen.size() < need) {
            blocked_gen.assign(need, 0u);
            blocked_handle.assign(need, 0u);
            restrict_gen.assign(need, 0u);
            restrict_handle.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(blocked_gen.begin(), blocked_gen.end(), 0u);
                std::fill(restrict_gen.begin(), restrict_gen.end(), 0u);
                cur_gen = 1u;
            }
        }
    }
};

thread_local AccessTlsScratch t_access_scratch;

void hk_update_system_access_cache(void* country) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->access_calls;

    if (!country || g_dm.exe_base == 0 || !g_dm.fn_country_access ||
        !g_dm.fn_sys_has_hostile || !g_dm.fn_country_sys_vis)
    {
        g_dm.orig_sys_access(country);
        return;
    }

    const uint8_t* gamestate = read_global_ptr(mac_dm_off::kGameStatePtr);
    if (!gamestate) {
        g_dm.orig_sys_access(country);
        return;
    }
    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(
        gamestate + mac_dm_off::kGameStateGalMgrPtrOff);
    if (!gal_mgr) {
        g_dm.orig_sys_access(country);
        return;
    }

    auto* const cb      = static_cast<uint8_t*>(country);
    auto* const out_arr = reinterpret_cast<PdxUint16ArrayArm64*>(
        cb + mac_dm_off::kCountrySysAccessArrOff);

    const int32_t max_sys_id = *reinterpret_cast<const int32_t*>(
        gal_mgr + mac_dm_off::kGalMgrMaxSysIdOff);
    const int32_t dim = max_sys_id + 1;

    // Exact resize + zeroing matching 0x1002619ec..0x100261a74
    if (max_sys_id < 0) {
        out_arr->size = dim;
        return;
    }
    if (out_arr->capacity <= max_sys_id) {
        if (!g_dm.fn_pdx_malloc) {
            g_dm.orig_sys_access(country);
            return;
        }
        const int32_t grown   = static_cast<int32_t>(static_cast<float>(out_arr->capacity) * 1.5f);
        const int32_t new_cap = (grown > dim) ? grown : dim;
        auto* new_buf = static_cast<uint16_t*>(
            g_dm.fn_pdx_malloc(static_cast<size_t>(static_cast<uint32_t>(new_cap)) * sizeof(uint16_t)));
        if (!new_buf) {
            g_dm.orig_sys_access(country);
            return;
        }
        out_arr->size = 0;
        if (out_arr->vtable) {
            void** vt = static_cast<void**>(out_arr->vtable);
            if (vt[4]) {
                reinterpret_cast<VtableVoidFn>(vt[4])(out_arr);
            }
        }
        out_arr->data     = new_buf;
        out_arr->capacity = new_cap;
    }
    out_arr->size = 0;
    if (dim > 0 && out_arr->data) {
        std::memset(out_arr->data, 0, static_cast<size_t>(dim) * sizeof(uint16_t));
    }
    out_arr->size = dim;

    const int32_t   sys_count   = *reinterpret_cast<const int32_t*>(gamestate + mac_dm_off::kGameStateSysCountOff);
    const uint32_t* sys_handles = *reinterpret_cast<const uint32_t* const*>(gamestate + mac_dm_off::kGameStateSysDataOff);
    if (sys_count <= 0 || !sys_handles || dim <= 0 || !out_arr->data) {
        return;
    }

    const uint8_t* gal_pool     = read_global_ptr(mac_dm_off::kGalObjPoolPtr);
    void*          null_gal     = read_global_voidp(mac_dm_off::kNullGalObjPtr);
    const uint8_t* country_pool = read_global_ptr(mac_dm_off::kCountryPoolPtr);
    void*          null_country = read_global_voidp(mac_dm_off::kNullCountryPtr);
    const uint8_t* sb_pool      = read_global_ptr(mac_dm_off::kStarbasePoolPtr);
    void*          null_sb      = read_global_voidp(mac_dm_off::kNullStarbasePtr);

    // Pre-index blocked ([country+0x2b48/+0x2b54]) and restricted ([country+0xe0/+0xec]) systems in O(1)
    t_access_scratch.prepare(dim);
    const uint32_t gen = t_access_scratch.cur_gen;
    bool blocked_collision  = false;
    bool restrict_collision = false;

    const int32_t blocked_cnt = *reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryBlockedCountOff);
    const uint32_t* blocked_ptr = (blocked_cnt > 0)
        ? *reinterpret_cast<const uint32_t* const*>(cb + mac_dm_off::kCountryBlockedDataOff)
        : nullptr;
    if (blocked_ptr) {
        for (int32_t i = 0; i < blocked_cnt; ++i) {
            const uint32_t h   = blocked_ptr[i];
            const uint32_t idx = h & 0x00FFFFFFu;
            if (idx < static_cast<uint32_t>(dim)) {
                if (t_access_scratch.blocked_gen[idx] == gen &&
                    t_access_scratch.blocked_handle[idx] != h) {
                    blocked_collision = true;
                }
                t_access_scratch.blocked_gen[idx]    = gen;
                t_access_scratch.blocked_handle[idx] = h;
            }
        }
    }

    const int32_t restrict_cnt = *reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryRestrictCountOff);
    const uint32_t* restrict_ptr = (restrict_cnt > 0)
        ? *reinterpret_cast<const uint32_t* const*>(cb + mac_dm_off::kCountryRestrictDataOff)
        : nullptr;
    if (restrict_ptr) {
        for (int32_t i = 0; i < restrict_cnt; ++i) {
            const uint32_t h   = restrict_ptr[i];
            const uint32_t idx = h & 0x00FFFFFFu;
            if (idx < static_cast<uint32_t>(dim)) {
                if (t_access_scratch.restrict_gen[idx] == gen &&
                    t_access_scratch.restrict_handle[idx] != h) {
                    restrict_collision = true;
                }
                t_access_scratch.restrict_gen[idx]    = gen;
                t_access_scratch.restrict_handle[idx] = h;
            }
        }
    }

    AccessOwnerCache owner_cache;
    owner_cache.clear();
    uint64_t local_hits   = 0;
    uint64_t local_misses = 0;

    const bool has_sensors = (*reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryVisCountOff) != 0);
    const bool fow_active  = (*reinterpret_cast<const int32_t*>(g_dm.exe_base + mac_dm_off::kGlobalFowModeInt) == 1);

    uint16_t* const out_data = out_arr->data;

    for (int32_t i = 0; i < sys_count; ++i) {
        if (i + 4 < sys_count) {
            void* pf = resolve_pool_obj<mac_dm_off::kGalObjHandleOff>(gal_pool, null_gal, sys_handles[i + 4]);
            if (pf) {
                const auto* p = static_cast<const char*>(pf);
                __builtin_prefetch(p, 0, 3);
                __builtin_prefetch(p + mac_dm_off::kGalObjStarbaseHandleOff, 0, 3);
                __builtin_prefetch(p + mac_dm_off::kGalObjOwnerHandleOff, 0, 3);
            }
        }

        void* const sys = resolve_pool_obj<mac_dm_off::kGalObjHandleOff>(gal_pool, null_gal, sys_handles[i]);
        if (!sys) continue;
        void** const svt = *reinterpret_cast<void***>(sys);
        if (!svt || reinterpret_cast<VtableBoolFn>(svt[2])(sys) == 0u) continue;

        auto* const sb_sys     = static_cast<uint8_t*>(sys);
        const uint32_t sys_h   = *reinterpret_cast<const uint32_t*>(sb_sys + mac_dm_off::kGalObjHandleOff);
        const uint32_t sys_idx = sys_h & 0x00FFFFFFu;
        if (sys_idx >= static_cast<uint32_t>(dim)) continue;

        // Resolve owner once (vanilla called 0x1005cc14c twice per system!)
        const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(sb_sys + mac_dm_off::kGalObjOwnerHandleOff);
        void* const owner = resolve_pool_obj<mac_dm_off::kCountryHandleOff>(country_pool, null_country, owner_h);

        uint16_t flags = 0u;

        // Bit 0 (0x0001): blocked system check (0x100261c1c..0x100261c50)
        if (owner != country && blocked_ptr) {
            bool is_blocked = false;
            if (!blocked_collision) {
                is_blocked = (t_access_scratch.blocked_gen[sys_idx] == gen &&
                              t_access_scratch.blocked_handle[sys_idx] == sys_h);
            } else {
                is_blocked = (mac_neon_contains_u32(blocked_ptr, blocked_cnt, sys_h) != 0u);
            }
            if (is_blocked) flags |= 0x0001u;
        }

        // Bit 1 (0x0002): hostile fleet presence (0x1005e23b8 returns 0 immediately if !has_sensors)
        if (has_sensors && g_dm.fn_sys_has_hostile(sys, country, 1u, 0u) != 0u) {
            flags |= 0x0002u;
        }

        // Bit 2 (0x0004): unseen under FOW (0x1005d8e38)
        if (fow_active && g_dm.fn_country_sys_vis(country, sys) == 0) {
            flags |= 0x0004u;
        }

        // Bit 3 (0x0008): restricted system check (0x100261c90..0x100261cc0)
        if (restrict_ptr) {
            bool is_restricted = false;
            if (!restrict_collision) {
                is_restricted = (t_access_scratch.restrict_gen[sys_idx] == gen &&
                                 t_access_scratch.restrict_handle[sys_idx] == sys_h);
            } else {
                is_restricted = (mac_neon_contains_u32(restrict_ptr, restrict_cnt, sys_h) != 0u);
            }
            if (is_restricted) flags |= 0x0008u;
        }

        // Bit 4 (0x0010): starbase type flag bit 3 (exact inline of 0x1005e0bd4)
        const uint32_t starbase_h = *reinterpret_cast<const uint32_t*>(
            sb_sys + mac_dm_off::kGalObjStarbaseHandleOff);
        const auto* sb_obj = static_cast<const uint8_t*>(
            resolve_pool_obj<mac_dm_off::kStarbaseHandleOff>(sb_pool, null_sb, starbase_h));
        if (sb_obj) {
            const uint8_t* sb_type = *reinterpret_cast<const uint8_t* const*>(
                sb_obj + mac_dm_off::kStarbaseTypePtrOff);
            if (sb_type && ((sb_type[mac_dm_off::kStarbaseTypeFlagsOff] >> 3) & 1u) != 0u) {
                flags |= 0x0010u;
            }
        }

        // Bits 8..13 (0x0100..0x2000): memoized 6x HasAccessTo(country, 0..5, owner, nullptr)
        uint8_t access_mask = 0u;
        if (owner_cache.lookup(owner, &access_mask)) {
            ++local_hits;
        } else {
            ++local_misses;
            for (int32_t b = 0; b < 6; ++b) {
                if (g_dm.fn_country_access(country, b, owner, nullptr) != 0u) {
                    access_mask |= static_cast<uint8_t>(1u << b);
                }
            }
            owner_cache.insert(owner, access_mask);
        }
        flags |= static_cast<uint16_t>(static_cast<uint16_t>(access_mask) << 8);

        out_data[sys_idx] = flags;
    }

    ts->access_owner_hits   += local_hits;
    ts->access_owner_misses += local_misses;

    if (g_dm.daily_verify) {
        std::vector<uint16_t> fast_snap(out_data, out_data + dim);
        g_dm.orig_sys_access(country);
        g_dm.daily_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        uint64_t diffs = 0;
        if (out_arr->size != dim || !out_arr->data) {
            diffs = 1u;
        } else {
            for (int32_t k = 0; k < dim; ++k) {
                if (fast_snap[static_cast<size_t>(k)] != out_arr->data[k]) {
                    ++diffs;
                    if (g_dm.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        dm_logf("[opt_mac_daily_micro] VERIFY MISMATCH D4 AccessCache: sys=%d fast=0x%04x van=0x%04x",
                                k, fast_snap[static_cast<size_t>(k)], out_arr->data[k]);
                    }
                    break;
                }
            }
        }
        if (diffs > 0u) {
            g_dm.daily_verify_mismatches.fetch_add(diffs, std::memory_order_relaxed);
        }
    }
}

// ============================================================================
// D1: SectorHopBFS (StrictSector 0x00c4a104 & AllowUnassigned 0x00c4a858)
// ============================================================================
struct SectorBfsTlsScratch {
    std::vector<uint32_t> visit_gen;
    uint32_t              cur_gen = 0;

    struct QueueItem {
        const void* sys;
        uint16_t    dist;
    };
    std::vector<QueueItem> queue;

    void prepare(int32_t num_systems) {
        const size_t need = static_cast<size_t>(num_systems > 0 ? num_systems : 1);
        if (visit_gen.size() < need) {
            visit_gen.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(visit_gen.begin(), visit_gen.end(), 0u);
                cur_gen = 1u;
            }
        }
        queue.clear();
        if (queue.capacity() < 256u) {
            queue.reserve(256u);
        }
    }
};

thread_local SectorBfsTlsScratch t_sector_bfs;

inline bool system_passes_sector_pred_arm64(
    const uint8_t* sys,
    uint32_t       country_id,
    uint32_t       allowed_sector_id,
    bool           allow_unassigned) noexcept
{
    const uint32_t owner = *reinterpret_cast<const uint32_t*>(sys + mac_dm_off::kGalObjOwnerHandleOff);
    if (owner != country_id) return false;
    const uint32_t sec = *reinterpret_cast<const uint32_t*>(sys + mac_dm_off::kGalObjSectorOff);
    if (allow_unassigned && sec == 0xFFFFFFFFu) return true;
    return sec == allowed_sector_id;
}

template <bool AllowUnassigned>
uint16_t hk_sector_hop_bfs(
    void*           src,
    void*           dst,
    uint16_t*       out_err,
    const uint32_t* p_country_id,
    void* const*    pp_sector,
    const uint16_t* p_max_jumps)
{
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->sector_calls;

    const SectorHopBfsFn orig = AllowUnassigned ? g_dm.orig_sector_allow : g_dm.orig_sector_strict;
    const uint8_t* gal_pool   = read_global_ptr(mac_dm_off::kGalObjPoolPtr);
    const void*    null_gal   = read_global_voidp(mac_dm_off::kNullGalObjPtr);

    if (!gal_pool || !src || !dst || !out_err || !p_country_id || !pp_sector || !p_max_jumps) {
        return orig(src, dst, out_err, p_country_id, pp_sector, p_max_jumps);
    }

    const int32_t max_id  = *reinterpret_cast<const int32_t*>(gal_pool + mac_dm_off::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;
    // Vanilla uses signed int16_t node indices (0..32767)
    if (num_sys <= 0 || num_sys > 32767) {
        return orig(src, dst, out_err, p_country_id, pp_sector, p_max_jumps);
    }

    const void* sector_obj = *pp_sector;
    const uint32_t allowed_sector_id = sector_obj
        ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sector_obj) + 0x08u)
        : 0xFFFFFFFFu;
    const uint32_t country_id = *p_country_id;
    const uint16_t max_jumps  = *p_max_jumps;

    MacSectorBfsEnv env{};
    env.gal_pool        = gal_pool;
    env.null_gal        = null_gal;
    env.hop_values      = *reinterpret_cast<const uint16_t* const*>(g_dm.exe_base + mac_dm_off::kGlobalHopValuesPtr);
    env.hop_row_offsets = *reinterpret_cast<const uint32_t* const*>(g_dm.exe_base + mac_dm_off::kGlobalHopRowOffPtr);
    env.hop_row_offsets_size = *reinterpret_cast<const int32_t*>(g_dm.exe_base + mac_dm_off::kGlobalHopRowOffSize);

    uint64_t s_self = 0, s_pred = 0, s_lb = 0, s_bfs = 0, s_nodes = 0;
    uint16_t out_err_fast = *out_err;
    const uint16_t fast_res = mac_sector_hop_bfs_core(
        env, src, dst, &out_err_fast, country_id, allowed_sector_id, max_jumps, AllowUnassigned,
        &s_self, &s_pred, &s_lb, &s_bfs, &s_nodes);

    ts->sector_self_hits      += s_self;
    ts->sector_pred_rejects   += s_pred;
    ts->sector_hop_lb_rejects += s_lb;
    ts->sector_bfs_runs       += s_bfs;
    ts->sector_bfs_nodes      += s_nodes;

    if (g_dm.daily_verify && orig) {
        uint16_t out_err_van = *out_err;
        const uint16_t van_res = orig(src, dst, &out_err_van, p_country_id, pp_sector, p_max_jumps);
        g_dm.daily_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (fast_res != van_res || out_err_fast != out_err_van) {
            g_dm.daily_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_dm.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                dm_logf("[opt_mac_daily_micro] VERIFY MISMATCH D1 %s: fast=(%u,%u) van=(%u,%u)",
                        AllowUnassigned ? "Allow" : "Strict",
                        fast_res, out_err_fast, van_res, out_err_van);
            }
            *out_err = out_err_van;
            return van_res;
        }
    }

    *out_err = out_err_fast;
    return fast_res;
}

// ============================================================================
// M2a: CFixedPoint::Sin_QuarterTurn (0x0272efa4) — AAPCS64 Returns in X0!
// ============================================================================
int64_t hk_sin_quarter_turn(const int64_t* in) {
    MacDmThreadStats* const ts = get_tls_stats();
    if (!in) {
        ++ts->sin_fallbacks;
        return g_dm.orig_sin_quarter(in);
    }

    const int64_t x = *in;
    if (static_cast<uint64_t>(x) <= static_cast<uint64_t>(kMacFixedPiHalfMax)) {
        ++ts->sin_lut_hits;
        const int64_t fast_val = static_cast<int64_t>(g_sin_lut[static_cast<size_t>(x)]);
        if (g_dm.micro_verify && g_dm.orig_sin_quarter) {
            const int64_t van_val = g_dm.orig_sin_quarter(in);
            g_dm.micro_verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (fast_val != van_val) {
                g_dm.micro_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                return van_val;
            }
        }
        return fast_val;
    }

    ++ts->sin_fallbacks;
    return g_dm.orig_sin_quarter(in);
}

// ============================================================================
// M2b & M2c: CShip::UpdateMove (0x012d8960) & CShip::CopyBackShadow (0x012d3434)
// ============================================================================
inline void copy_ship_live_to_shadow_arm64(uint8_t* ship) noexcept {
    std::memcpy(ship + mac_dm_off::kShipShadowXOff, ship + mac_dm_off::kShipCurXOff, 24u);
    std::memcpy(ship + mac_dm_off::kShipShadowXOff + 0x16u, ship + mac_dm_off::kShipCurXOff + 0x16u, 8u);
    *reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowSpeedOff) =
        *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurSpeedOff);
    *reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowAngleOff) =
        *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurAngleOff);
    std::memcpy(ship + mac_dm_off::kShipShadowDirOff, ship + mac_dm_off::kShipCurDirXOff, 16u);
    *reinterpret_cast<uint32_t*>(ship + mac_dm_off::kShipShadowExtraU32Off) =
        *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipCurExtraU32Off);
    ship[mac_dm_off::kShipShadowDirtyByteOff] = 1u;
}

void hk_ship_update_move(uint8_t* ship) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->move_calls;

    if (!ship || g_dm.exe_base == 0 || !g_dm.fn_move_formation) {
        g_dm.orig_ship_move(ship);
        return;
    }

    // Debug instant-snap flag (+0x87 of rules base): delegate to vanilla
    if (*reinterpret_cast<const uint8_t*>(g_dm.exe_base + mac_dm_off::kInstantSnapByte) != 0u) {
        g_dm.orig_ship_move(ship);
        return;
    }

    // 1. ship->vfn[17]() (+0x88, IsAlive)
    void** const svt = *reinterpret_cast<void***>(ship);
    if (!svt || reinterpret_cast<VtableBoolFn>(svt[17])(ship) == 0u) {
        return;
    }

    // 2. Skip-move flags (bits 5 or 8 of uint16_t [ship + 0x558])
    const uint16_t sflags = *reinterpret_cast<const uint16_t*>(ship + mac_dm_off::kShipFlagsU16Off);
    if ((sflags & 0x0120u) != 0u) {
        if (ship[mac_dm_off::kShipShadowDirtyByteOff] != 0u) {
            ship[mac_dm_off::kShipShadowDirtyByteOff] = 0u;
        }
        ++ts->move_stationary_zerowr;
        return;
    }

    // 3. Short-circuit combat check BEFORE 0x1011550bc / 0x101154ed8 fleet order scans!
    const uint8_t* behavior = *reinterpret_cast<const uint8_t* const*>(ship + mac_dm_off::kShipBehaviorPtrOff);
    if (behavior && behavior[0xe8u] != 0u) {
        const uint8_t* fpool      = read_global_ptr(mac_dm_off::kFleetPoolPtr);
        void*          null_fleet = read_global_voidp(mac_dm_off::kNullFleetPtr);
        const uint32_t fhandle    = *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipFleetHandleOff);
        const auto* fleet = static_cast<const uint8_t*>(
            resolve_pool_obj<mac_dm_off::kFleetHandleOff>(fpool, null_fleet, fhandle));
        if (is_fleet_in_combat_arm64(fleet) &&
            ((fleet[mac_dm_off::kFleetFlagsOff] & 0x02u) == 0u))
        {
            ++ts->move_combat_fallbacks;
            g_dm.orig_ship_move(ship);
            return;
        }
    }

    // 4. Zero-write stationary check directly on live coordinates (0 cache-line dirties!)
    if (mac_ship_is_stationary_exact(ship, g_sin_lut)) {
        if (g_dm.micro_verify && g_dm.orig_ship_move) {
            g_dm.orig_ship_move(ship);
            g_dm.micro_verify_checks.fetch_add(1u, std::memory_order_relaxed);
            const bool same =
                (std::memcmp(ship + mac_dm_off::kShipShadowXOff, ship + mac_dm_off::kShipCurXOff, 0x1Eu) == 0) &&
                (*reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipShadowSpeedOff) ==
                 *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurSpeedOff)) &&
                (*reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipShadowAngleOff) ==
                 *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurAngleOff)) &&
                (std::memcmp(ship + mac_dm_off::kShipShadowDirOff, ship + mac_dm_off::kShipCurDirXOff, 16u) == 0) &&
                (*reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipShadowExtraU32Off) ==
                 *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipCurExtraU32Off));
            if (!same) {
                g_dm.micro_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                return; // leave shadow dirty=1 so CopyBackShadow commits vanilla state
            }
        }
        if (ship[mac_dm_off::kShipShadowDirtyByteOff] != 0u) {
            ship[mac_dm_off::kShipShadowDirtyByteOff] = 0u;
        }
        ++ts->move_stationary_zerowr;
        return;
    }

    // 5. Moving non-combat ship: copy to shadow and invoke MoveTowardsFormationPosition directly
    ++ts->move_active_noncombat;
    copy_ship_live_to_shadow_arm64(ship);
    g_dm.fn_move_formation(
        ship,
        ship + mac_dm_off::kShipShadowPosOff,
        reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowAngleOff),
        reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowDirOff),
        reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowSpeedOff));
}

void hk_ship_copyback_shadow(uint8_t* ship) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->copyback_calls;

    if (!ship) return;

    // Fast pre-check BEFORE 2x virtual IsAlive dispatch: if shadow_dirty != 1,
    // 0x1012d3434 is guaranteed to be a no-op regardless of IsAlive()!
    if (ship[mac_dm_off::kShipShadowDirtyByteOff] != 1u) {
        ++ts->copyback_clean_skips;
        return;
    }

    g_dm.orig_ship_copyback(ship);
}

// ============================================================================
// S4M4a: CRandom::GenerateBatch (0x024d3e50) — 4x2 ARM NEON Counter-PRNG
// ============================================================================
void hk_crandom_generate_batch(const char* file, int32_t line, uint32_t* out_buf, uint32_t count) {
    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->rng_batch_calls;

    if (count == 0u) return;
    if (!out_buf || g_dm.exe_base == 0 || !g_dm.fn_is_main_thread) {
        ++ts->rng_batch_fallbacks;
        g_dm.orig_crandom_batch(file, line, out_buf, count);
        return;
    }

    const uintptr_t b = g_dm.exe_base;
    const uint8_t log_rng   = *reinterpret_cast<const uint8_t*>(b + mac_dm_off::kLogRngGlobal);
    const uint8_t rec_hist  = *reinterpret_cast<const uint8_t*>(b + mac_dm_off::kRecordRngHistoryGlobal);
    const uint8_t forbidden = *reinterpret_cast<const uint8_t*>(b + mac_dm_off::kRandomForbiddenGlobal);
    const uint8_t supp_warn = *reinterpret_cast<const uint8_t*>(b + mac_dm_off::kSuppressMainWarnGlobal);

    if (log_rng != 0u || rec_hist != 0u || forbidden != 0u ||
        (supp_warn == 0u && g_dm.fn_is_main_thread() == 0u))
    {
        ++ts->rng_batch_fallbacks;
        g_dm.orig_crandom_batch(file, line, out_buf, count);
        return;
    }

    auto* const cnt_ptr = reinterpret_cast<uint32_t*>(b + mac_dm_off::kRngCounterGlobal);
    auto* const shd_ptr = reinterpret_cast<uint32_t*>(b + mac_dm_off::kRngCounterShadowGlobal);
    const uint32_t counter0 = *cnt_ptr;
    const uint32_t seed     = *reinterpret_cast<const uint32_t*>(b + mac_dm_off::kRngSeedGlobal);
    const uint32_t counter1 = counter0 + count;

    mac_crandom_generate_batch_neon(seed, counter0, out_buf, count);
    *cnt_ptr = counter1;
    *shd_ptr = counter1;
    ts->rng_batch_neon_generated += count;

    if (g_dm.micro_verify && g_dm.orig_crandom_batch) {
        std::vector<uint32_t> fast_copy(out_buf, out_buf + count);
        *cnt_ptr = counter0;
        *shd_ptr = counter0;
        g_dm.orig_crandom_batch(file, line, out_buf, count);
        g_dm.micro_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        uint64_t mm = (*cnt_ptr != counter1 || *shd_ptr != counter1) ? 1u : 0u;
        for (uint32_t k = 0; k < count; ++k) {
            if (fast_copy[k] != out_buf[k]) {
                ++mm;
                break;
            }
        }
        if (mm > 0u) {
            g_dm.micro_verify_mismatches.fetch_add(mm, std::memory_order_relaxed);
        }
    }
}

// ============================================================================
// S4M4b: CGameState::UpdateShipParallel_Range (0x00844a80)
// ============================================================================
void hk_update_ship_parallel_range(void* ctx, int32_t begin, int32_t end) {
    if (begin >= end || !ctx) return;

    if (g_dm.exe_base == 0 || !g_dm.fn_ship_par_body || !g_dm.fn_set_dbg_idx) {
        g_dm.orig_shippar_range(ctx, begin, end);
        return;
    }

    MacDmThreadStats* const ts = get_tls_stats();
    ++ts->shippar_ranges;

    // Initialize and resolve Mach-O TLV debug slot ONCE per range instead of 2x _tlv_get_addr per ship!
    g_dm.fn_set_dbg_idx(static_cast<int64_t>(begin));
    uint8_t* dbg_slot = nullptr;
    auto* tlv = reinterpret_cast<MachOTlvDescriptor*>(g_dm.exe_base + mac_dm_off::kDebugThreadSlotTlv);
    if (tlv->thunk) {
        void** pp_slot = static_cast<void**>(tlv->thunk(tlv));
        if (pp_slot) {
            dbg_slot = static_cast<uint8_t*>(*pp_slot);
        }
    }

    const auto* ctx_b        = static_cast<const uint8_t*>(ctx);
    const uint8_t* ship_hdr  = *reinterpret_cast<const uint8_t* const*>(ctx_b + 0x00u);
    const uint8_t* rand_hdr  = *reinterpret_cast<const uint8_t* const*>(ctx_b + 0x08u);
    const uint8_t* map_hdr   = *reinterpret_cast<const uint8_t* const*>(ctx_b + 0x10u);
    if (!ship_hdr || !rand_hdr) {
        g_dm.orig_shippar_range(ctx, begin, end);
        return;
    }

    uint8_t* const* ships     = *reinterpret_cast<uint8_t* const* const*>(ship_hdr + 0x08u);
    const uint32_t* rand_vals = *reinterpret_cast<const uint32_t* const*>(rand_hdr + 0x08u);
    if (!ships || !rand_vals) return;

    const uint8_t* fleet_pool = read_global_ptr(mac_dm_off::kFleetPoolPtr);
    void*          null_fleet = read_global_voidp(mac_dm_off::kNullFleetPtr);

    uint64_t skipped_ooc = 0;
    uint64_t combat_ran  = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = ships[i + 4];
            if (pf) {
                __builtin_prefetch(pf + mac_dm_off::kShipFleetHandleOff, 0, 3);
            }
        }
        if (dbg_slot) {
            *reinterpret_cast<int32_t*>(dbg_slot + 0x10u) = i;
        } else {
            g_dm.fn_set_dbg_idx(static_cast<int64_t>(i));
        }

        uint8_t* const ship = ships[i];
        if (!ship) continue;

        const uint32_t fhandle = *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipFleetHandleOff);
        const auto* fleet = static_cast<const uint8_t*>(
            resolve_pool_obj<mac_dm_off::kFleetHandleOff>(fleet_pool, null_fleet, fhandle));

        // Skip 99.4% out-of-combat ships BEFORE FNV-1a probe & 7x CPdxArray deep-copy/free!
        if (!is_fleet_in_combat_arm64(fleet)) {
            ++skipped_ooc;
            continue;
        }

        const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(fleet + mac_dm_off::kFleetHandleOff);
        const uint8_t* hit_val  = mac_probe_fleet_combat_map(map_hdr, fleet_id);
        const void*    cache_p  = hit_val
            ? static_cast<const void*>(hit_val)
            : static_cast<const void*>(&g_dm.empty_combat_cache);

        g_dm.fn_ship_par_body(ship, rand_vals[i], cache_p);
        ++combat_ran;
    }

    ts->shippar_skipped_ooc     += skipped_ooc;
    ts->shippar_combat_zerocopy += combat_ran;
}

} // namespace

// ============================================================================
// Exported Hook Spec Introspection & Pure Testable Kernels
// ============================================================================

size_t get_mac_daily_micro_hook_specs(const MacDailyMicroHookSpec** out_specs) noexcept {
    if (out_specs) {
        *out_specs = kMacDailyMicroHookSpecs;
    }
    return sizeof(kMacDailyMicroHookSpecs) / sizeof(kMacDailyMicroHookSpecs[0]);
}

uint32_t mac_neon_contains_u32(const uint32_t* arr, int32_t count, uint32_t target) noexcept {
    if (!arr || count <= 0) return 0u;
    int32_t i = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
    if (count >= 8) {
        const uint32x4_t vt = vdupq_n_u32(target);
        for (; i + 8 <= count; i += 8) {
            const uint32x4_t v0 = vld1q_u32(arr + i);
            const uint32x4_t v1 = vld1q_u32(arr + i + 4);
            const uint32x4_t m  = vorrq_u32(vceqq_u32(v0, vt), vceqq_u32(v1, vt));
            if (vmaxvq_u32(m) != 0u) return 1u;
        }
    }
    if (i + 4 <= count) {
        const uint32x4_t vt = vdupq_n_u32(target);
        const uint32x4_t v0 = vld1q_u32(arr + i);
        if (vmaxvq_u32(vceqq_u32(v0, vt)) != 0u) return 1u;
        i += 4;
    }
#endif
    for (; i < count; ++i) {
        if (arr[i] == target) return 1u;
    }
    return 0u;
}

uint64_t mac_neon_hash_u32_array(const uint32_t* arr, int32_t count) noexcept {
    if (!arr || count <= 0) return 0ULL;
    int32_t i = 0;
    uint64_t h0 = 0x9e3779b97f4a7c15ULL ^ static_cast<uint64_t>(static_cast<uint32_t>(count));
    uint64_t h1 = 0xbf58476d1ce4e5b9ULL;

#if defined(__ARM_NEON) || defined(__aarch64__)
    if (count >= 16) {
        static constexpr uint32_t kSeed0[4] = { 0x243f6a88u, 0x85a308d3u, 0x13198a2eu, 0x03707344u };
        static constexpr uint32_t kSeed1[4] = { 0xa4093822u, 0x299f31d0u, 0x082efa98u, 0xec4e6c89u };
        uint32x4_t acc0 = vld1q_u32(kSeed0);
        uint32x4_t acc1 = vld1q_u32(kSeed1);
        uint32x4_t acc2 = veorq_u32(acc0, vdupq_n_u32(static_cast<uint32_t>(count)));
        uint32x4_t acc3 = veorq_u32(acc1, vdupq_n_u32(0x9e3779b9u));
        const uint32x4_t kMulA = vdupq_n_u32(0x85ebca6bu);
        const uint32x4_t kMulB = vdupq_n_u32(0xc2b2ae35u);
        uint32x4_t idx_vec = { 1u, 2u, 3u, 4u };
        const uint32x4_t idx_step = vdupq_n_u32(16u);

        for (; i + 16 <= count; i += 16) {
            const uint32x4_t v0 = vld1q_u32(arr + i);
            const uint32x4_t v1 = vld1q_u32(arr + i + 4);
            const uint32x4_t v2 = vld1q_u32(arr + i + 8);
            const uint32x4_t v3 = vld1q_u32(arr + i + 12);

            acc0 = vmlaq_u32(veorq_u32(acc0, idx_vec), v0, kMulA);
            acc1 = vmlaq_u32(veorq_u32(acc1, idx_vec), v1, kMulB);
            acc2 = vmlaq_u32(veorq_u32(acc2, idx_vec), v2, kMulA);
            acc3 = vmlaq_u32(veorq_u32(acc3, idx_vec), v3, kMulB);

            acc0 = veorq_u32(acc0, vshrq_n_u32(acc0, 15));
            acc1 = veorq_u32(acc1, vshrq_n_u32(acc1, 13));
            acc2 = veorq_u32(acc2, vshrq_n_u32(acc2, 15));
            acc3 = veorq_u32(acc3, vshrq_n_u32(acc3, 13));
            idx_vec = vaddq_u32(idx_vec, idx_step);
        }

        const uint64x2_t m01 = veorq_u64(vreinterpretq_u64_u32(acc0),
                                         vreinterpretq_u64_u32(vmulq_u32(acc1, kMulA)));
        const uint64x2_t m23 = veorq_u64(vreinterpretq_u64_u32(acc2),
                                         vreinterpretq_u64_u32(vmulq_u32(acc3, kMulB)));
        h0 ^= vgetq_lane_u64(m01, 0) + (vgetq_lane_u64(m23, 1) * 0x9e3779b97f4a7c15ULL);
        h1 ^= vgetq_lane_u64(m01, 1) + (vgetq_lane_u64(m23, 0) * 0xbf58476d1ce4e5b9ULL);
    }
#endif

    for (; i < count; ++i) {
        uint64_t k = (static_cast<uint64_t>(arr[i]) + 0x9e3779b9ULL) *
                     (static_cast<uint64_t>(static_cast<uint32_t>(i) + 1u) * 0x85ebca6bULL);
        k ^= (k >> 29);
        h0 = (h0 ^ k) * 0x94d049bb133111ebULL;
    }

    uint64_t mix = h0 ^ (h1 * 0x94d049bb133111ebULL);
    mix ^= (mix >> 30);
    mix *= 0xbf58476d1ce4e5b9ULL;
    mix ^= (mix >> 27);
    mix *= 0x94d049bb133111ebULL;
    mix ^= (mix >> 31);
    return mix;
}

uint32_t mac_explored_cache_lookup(const void* terra_incognita, uint32_t sys_handle) noexcept {
    if (!terra_incognita) return 0u;
    MacDmThreadStats* const ts = get_tls_stats();

    const auto* ti_b = static_cast<const uint8_t*>(terra_incognita);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(ti_b + mac_dm_off::kTerraExploredCountOff);
    if (cnt < 1) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(ti_b + mac_dm_off::kTerraExploredDataOff);
    if (!arr) return 0u;

    // Small arrays (<= 32 handles = 128 B = 1 Apple Silicon cache line): scan live via 8-wide NEON
    if (cnt <= 32) {
        ++ts->explored_neon_scans;
        return mac_neon_contains_u32(arr, cnt, sys_handle);
    }

    ExploredTlsCache& cache = t_explored_cache;
    const uint64_t cur_epoch = g_explored_epoch.epoch.load(std::memory_order_acquire);

    ExploredCountrySlot* hit_slot = nullptr;
    ExploredCountrySlot* lru_slot = &cache.slots[0];

    for (size_t k = 0; k < kExploredCacheSlots; ++k) {
        ExploredCountrySlot& s = cache.slots[k];
        if (s.ti_ptr == terra_incognita) {
            hit_slot = &s;
            break;
        }
        if (s.ti_ptr == nullptr) {
            lru_slot = &s;
        } else if (lru_slot->ti_ptr != nullptr && s.last_use < lru_slot->last_use) {
            lru_slot = &s;
        }
    }

    uint64_t computed_hash = 0;
    bool     hash_computed = false;
    bool     valid_hit     = false;

    if (hit_slot &&
        hit_slot->data_ptr    == arr &&
        hit_slot->count       == cnt &&
        hit_slot->epoch       == cur_epoch &&
        hit_slot->sample0     == arr[0] &&
        hit_slot->sample_q1   == arr[cnt >> 2] &&
        hit_slot->sample_mid  == arr[cnt >> 1] &&
        hit_slot->sample_last == arr[cnt - 1])
    {
        if (cache.pass_depth > 0u) {
            valid_hit = true;
        } else {
            computed_hash = mac_neon_hash_u32_array(arr, cnt);
            hash_computed = true;
            valid_hit     = (computed_hash == hit_slot->content_hash);
        }
    }

    if (!valid_hit) {
        ExploredCountrySlot* dst = hit_slot ? hit_slot : lru_slot;
        slot_build(cache, *dst, terra_incognita, arr, cnt, cur_epoch, computed_hash, hash_computed);
        hit_slot = dst;
        ++ts->explored_builds;
    } else {
        hit_slot->last_use = ++cache.use_clock;
        ++ts->explored_o1_hits;
    }

    const uint32_t idx = sys_handle & 0x00FFFFFFu;
    if (idx > hit_slot->max_idx) {
        return 0u;
    }
    if (idx >= kMaxDirectBitStars) {
        if (!hit_slot->has_huge_idx) return 0u;
        ++ts->explored_neon_scans;
        return mac_neon_contains_u32(arr, cnt, sys_handle);
    }

    if (!slot_get_bit(*hit_slot, idx)) {
        return 0u;
    }

    // Bit is 1: if all handles in arr[] have generation 0, exact 32-bit match holds iff sys_handle gen == 0!
    if (hit_slot->all_gen_zero) {
        return ((sys_handle & 0xFF000000u) == 0u) ? 1u : 0u;
    }

    // Non-zero handle generation present: check O(1) MRU position map or 8-wide NEON scan
    if (cache.mru_ti == terra_incognita &&
        cache.mru_data == arr &&
        cache.mru_count == cnt &&
        cache.mru_epoch == cur_epoch &&
        !cache.mru_idx_collision &&
        idx < cache.mru_pos_plus1.size())
    {
        const uint16_t p1 = cache.mru_pos_plus1[idx];
        if (p1 == 0u) return 0u;
        const uint32_t pos = static_cast<uint32_t>(p1) - 1u;
        if (pos < static_cast<uint32_t>(cnt)) {
            return (arr[pos] == sys_handle) ? 1u : 0u;
        }
    }

    ++ts->explored_neon_scans;
    return mac_neon_contains_u32(arr, cnt, sys_handle);
}

void mac_explored_cache_notify_mutated() noexcept {
    g_explored_epoch.mutations.fetch_add(1u, std::memory_order_relaxed);
    g_explored_epoch.epoch.fetch_add(1u, std::memory_order_acq_rel);
}

void mac_explored_cache_enter_pass() noexcept {
    ++t_explored_cache.pass_depth;
}

void mac_explored_cache_exit_pass() noexcept {
    if (t_explored_cache.pass_depth > 0u) {
        --t_explored_cache.pass_depth;
    }
}

void mac_explored_cache_reset_tls() noexcept {
    t_explored_cache.reset();
}

uint16_t mac_sector_hop_bfs_core(
    const MacSectorBfsEnv& env,
    const void*            src,
    const void*            dst,
    uint16_t*              out_err,
    uint32_t               country_id,
    uint32_t               allowed_sector_id,
    uint16_t               max_jumps,
    bool                   allow_unassigned,
    uint64_t*              stat_self_hit,
    uint64_t*              stat_pred_reject,
    uint64_t*              stat_lb_reject,
    uint64_t*              stat_bfs_run,
    uint64_t*              stat_nodes_vis) noexcept
{
    if (!env.gal_pool || !src || !dst) {
        if (out_err) *out_err = kMacUnreachableHops;
        return kMacUnreachableHops;
    }

    const int32_t max_id  = *reinterpret_cast<const int32_t*>(env.gal_pool + mac_dm_off::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;
    if (num_sys <= 0 || num_sys > 32767) {
        if (out_err) *out_err = kMacUnreachableHops;
        return kMacUnreachableHops;
    }

    const auto* src_b = static_cast<const uint8_t*>(src);
    const auto* dst_b = static_cast<const uint8_t*>(dst);

    const uint32_t src_handle = *reinterpret_cast<const uint32_t*>(src_b + mac_dm_off::kGalObjHandleOff);
    const uint32_t src_idx    = src_handle & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_idx) >= num_sys) {
        if (out_err) *out_err = kMacUnreachableHops;
        return kMacUnreachableHops;
    }

    // Exact match to 0x100c4a450: src == dst returns 0 without modifying *out_err
    if (src == dst) {
        if (stat_self_hit) ++(*stat_self_hit);
        return 0u;
    }

    // O(1) destination range & owner/sector predicate reject
    const uint32_t dst_handle = *reinterpret_cast<const uint32_t*>(dst_b + mac_dm_off::kGalObjHandleOff);
    const int16_t  dst_s16    = static_cast<int16_t>(dst_handle & 0xFFFFu);
    if (dst_s16 < 0 || static_cast<int32_t>(dst_s16) >= num_sys ||
        !system_passes_sector_pred_arm64(dst_b, country_id, allowed_sector_id, allow_unassigned))
    {
        if (stat_pred_reject) ++(*stat_pred_reject);
        if (out_err) *out_err = kMacUnreachableHops;
        return kMacUnreachableHops;
    }

    // O(1) admissible hop-matrix lower-bound & disconnected-component reject (0x1005bc2e0):
    // Since sector BFS traverses a subgraph of galaxy hyperlanes, shortest sector path >= galaxy hyperlane hops!
    const uint32_t dst_idx = dst_handle & 0x00FFFFFFu;
    if (env.hop_values && env.hop_row_offsets && env.hop_row_offsets_size > 0) {
        const uint32_t hop_dim = static_cast<uint32_t>(env.hop_row_offsets_size + 1);
        if (src_idx < hop_dim && dst_idx < hop_dim && src_idx != dst_idx) {
            const uint32_t u    = (src_idx < dst_idx) ? src_idx : dst_idx;
            const uint32_t v    = (src_idx < dst_idx) ? dst_idx : src_idx;
            const uint32_t flat = env.hop_row_offsets[u] + (v - u - 1u);
            const uint16_t lb   = env.hop_values[flat];
            // Vanilla expands edges only while cur_g <= max_jumps, so max reachable depth is max_jumps + 1
            if (lb == kMacUnreachableHops || static_cast<uint32_t>(lb) > static_cast<uint32_t>(max_jumps) + 1u) {
                if (stat_lb_reject) ++(*stat_lb_reject);
                if (out_err) *out_err = kMacUnreachableHops;
                return kMacUnreachableHops;
            }
        }
    }

    if (stat_bfs_run) ++(*stat_bfs_run);
    t_sector_bfs.prepare(num_sys);
    uint32_t* const vgen = t_sector_bfs.visit_gen.data();
    const uint32_t  gen  = t_sector_bfs.cur_gen;

    vgen[src_idx] = gen;
    t_sector_bfs.queue.push_back({src, 0u});

    const uint32_t pool_cap   = *reinterpret_cast<const uint32_t*>(env.gal_pool + mac_dm_off::kPoolCapOff);
    const uint8_t* pool_slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + mac_dm_off::kPoolSlotsOff);
    uint64_t visited_cnt = 1u;

    size_t head = 0;
    while (head < t_sector_bfs.queue.size()) {
        const auto cur     = t_sector_bfs.queue[head++];
        const uint16_t cur_g = cur.dist;
        if (cur_g > max_jumps) continue;

        const auto* cur_b = static_cast<const uint8_t*>(cur.sys);
        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(
            cur_b + mac_dm_off::kGalObjHyperlanesCountOff);
        if (edge_cnt <= 0) continue;
        const uint8_t* edge_base = *reinterpret_cast<const uint8_t* const*>(
            cur_b + mac_dm_off::kGalObjHyperlanesDataOff);
        if (!edge_base) continue;

        const uint16_t next_g = static_cast<uint16_t>(cur_g + 1u);

        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint32_t nb_handle = *reinterpret_cast<const uint32_t*>(
                edge_base + static_cast<size_t>(e) * mac_dm_off::kHyperlaneStride +
                mac_dm_off::kHyperlaneTargetOff);
            const int16_t nb_s16 = static_cast<int16_t>(nb_handle & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;

            const uint32_t nb_idx_s16 = static_cast<uint32_t>(static_cast<int32_t>(nb_s16));
            if (vgen[nb_idx_s16] == gen) continue;

            const void* nb_obj = env.null_gal;
            const uint32_t pool_idx = nb_handle & 0x00FFFFFFu;
            if (pool_idx < pool_cap && pool_slots) {
                const void* cand = *reinterpret_cast<const void* const*>(
                    pool_slots + static_cast<size_t>(pool_idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(cand) + mac_dm_off::kGalObjHandleOff) == nb_handle) {
                    nb_obj = cand;
                }
            }

            vgen[nb_idx_s16] = gen;
            ++visited_cnt;

            if (!nb_obj) continue;
            const auto* nb_b = static_cast<const uint8_t*>(nb_obj);
            if (!system_passes_sector_pred_arm64(nb_b, country_id, allowed_sector_id, allow_unassigned)) {
                continue;
            }

            if (nb_obj == dst) {
                if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
                return next_g;
            }

            if (next_g <= max_jumps) {
                t_sector_bfs.queue.push_back({nb_obj, next_g});
            }
        }
    }

    if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
    if (out_err) *out_err = kMacUnreachableHops;
    return kMacUnreachableHops;
}

int64_t mac_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kMulOff  = 0xb504f333ULL;
    constexpr uint64_t kMulSpan = 0x16a09e666ULL;
    if ((static_cast<uint64_t>(a) + kMulOff) <= kMulSpan &&
        (static_cast<uint64_t>(b) + kMulOff) <= kMulSpan) {
        return (a * b) / kMacFixedScale;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / kMacFixedScale;
    const int64_t r  = hi - q * kMacFixedScale;
    return (r * lo) / kMacFixedScale + q * lo;
}

int64_t mac_fixed_div_exact(int64_t num, int64_t den) noexcept {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL;
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * kMacFixedScale) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) {
        return num / (den / kMacFixedScale);
    }
    const int64_t n_hi = (num / kMacFixedScale) * kMacFixedScale;
    const int64_t n_lo = num - n_hi;
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    return (n_lo * kMacFixedScale) / den + (r1 * kMacFixedScale) / den + q1 * kMacFixedScale;
}

int64_t mac_sin_quarter_taylor_exact(int64_t x) noexcept {
    // Exact match to 0x10272efa4..0x10272f0f0:
    //   x2 = fixed_mul(x, x)
    //   x3 = fixed_mul(x2, x)
    //   x4 = fixed_mul(x3, x)
    //   x5 = fixed_mul(x4, x)
    //   return x + (-x3 / 6) + (x5 / 120)   [using C++ truncated integer division]
    int64_t term = x;
    int64_t sum  = 0;
    int32_t fact = 1;
    int32_t k    = 2;
    bool    add  = true;
    for (int iter = 0; iter < 3; ++iter) {
        const int64_t q = term / static_cast<int64_t>(fact);
        sum = add ? (sum + q) : (sum - q);
        const int64_t t1 = mac_fixed_mul_exact(term, x);
        term = mac_fixed_mul_exact(t1, x);
        add = !add;
        fact *= k * (k + 1);
        k += 2;
    }
    return sum;
}

void mac_build_sin_quarter_lut(int32_t* out_lut) noexcept {
    if (!out_lut) return;
    for (size_t i = 0; i < kMacSinLutSize; ++i) {
        out_lut[i] = static_cast<int32_t>(mac_sin_quarter_taylor_exact(static_cast<int64_t>(i)));
    }
}

int64_t mac_fixed_sin_lut(int64_t angle, const int32_t* lut) noexcept {
    // Exact match to CFixedPoint::Sin (0x10272f0f4..0x10272f198)
    int64_t r = angle % kMacFixedTwoPiMod;
    if (r < 0) r += kMacFixedTwoPiMod;
    bool neg = false;
    if (r > kMacFixedPiFold) {
        r -= kMacFixedPiFold;
        neg = true;
    }
    if (r > kMacFixedPiHalfMax) {
        r = 0x4cb30LL - r; // 314159 - r + 1 == 314160 - r
    }
    const int64_t val = static_cast<int64_t>(lut[static_cast<size_t>(r)]);
    return neg ? -val : val;
}

int64_t mac_fixed_cos_lut(int64_t angle, const int32_t* lut) noexcept {
    // Exact match to CFixedPoint::Cos (0x10272f244..0x10272f2f8)
    return mac_fixed_sin_lut(angle + kMacFixedPiHalfMax, lut);
}

int64_t mac_isqrt64_exact(int64_t n) noexcept {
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

int64_t mac_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle,
                                     int64_t max_turn, int64_t two_pi,
                                     int64_t turn_divisor) noexcept {
    int64_t diff = target_angle - cur_angle;
    if (diff == 0 && max_turn >= 0) {
        return 0;
    }
    if (two_pi > 0) {
        while (diff > kMacFixedPiWrap)  diff -= two_pi;
        while (diff < -kMacFixedPiWrap) diff += two_pi;
    }
    const int64_t abs_diff = (diff < 0) ? -diff : diff;
    int64_t ratio = mac_fixed_div_exact(abs_diff, turn_divisor);
    if (ratio > kMacFixedScale) ratio = kMacFixedScale;
    const int64_t step = mac_fixed_mul_exact(diff, ratio);
    const int64_t neg_max = -max_turn;
    if (step < neg_max) return neg_max;
    if (step > max_turn) return max_turn;
    return step;
}

void mac_normalize_angle_to_dir_exact(int64_t angle, const int32_t* lut,
                                      int64_t* out_dx, int64_t* out_dy) noexcept {
    // Exact match to 0x1012d81d8..0x1012d86ec:
    //   s = Sin(angle), c = Cos(angle)
    //   len = isqrt(s*s + c*c)
    //   dir_x = fixed_div(-s, len), dir_y = fixed_div(c, len)
    const int64_t s = mac_fixed_sin_lut(angle, lut);
    const int64_t c = mac_fixed_cos_lut(angle, lut);
    if (s == 0 && c == 0) {
        *out_dx = 0;
        *out_dy = 0;
        return;
    }
    const int64_t sq  = s * s + c * c;
    const int64_t len = mac_isqrt64_exact(sq);
    *out_dx = mac_fixed_div_exact(-s, len);
    *out_dy = mac_fixed_div_exact(c, len);
}

bool mac_ship_is_stationary_exact(const uint8_t* ship, const int32_t* sin_lut) noexcept {
    if (!ship || !sin_lut) return false;
    const int64_t cur_x = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurXOff);
    const int64_t cur_y = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurYOff);
    const int64_t tgt_x = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipTgtXOff);
    const int64_t tgt_y = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipTgtYOff);
    if (cur_x != tgt_x || cur_y != tgt_y) return false;

    if (*reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurSpeedOff) != 0) return false;

    const int64_t cur_ang  = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurAngleOff);
    const int64_t tgt_ang  = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipTgtAngleOff);
    const int64_t max_turn = *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipMaxTurnOff);
    if (cur_ang != tgt_ang || max_turn < 0) return false;
    if (cur_ang < -kMacFixedPiWrap || cur_ang > kMacFixedPiWrap) return false;

    if (*reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurZOff) !=
        *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipTgtZOff)) return false;
    if (*reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipCurSysOff) !=
        *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipTgtSysOff)) return false;
    if (ship[mac_dm_off::kShipCurF0Off] != ship[mac_dm_off::kShipTgtF0Off] ||
        ship[mac_dm_off::kShipCurF1Off] != ship[mac_dm_off::kShipTgtF1Off]) return false;

    int64_t nx = 0, ny = 0;
    mac_normalize_angle_to_dir_exact(cur_ang, sin_lut, &nx, &ny);
    return (nx == *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurDirXOff)) &&
           (ny == *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurDirYOff));
}

uint32_t mac_crandom_eval_exact(uint32_t seed, uint32_t counter) noexcept {
    // Exact bit-for-bit match of Stellaris arm64 0x102735370..0x1027353c0:
    //   0xb5297a4du == -0x4ad685b3u (mod 2^32)
    uint32_t x = seed + counter * 0xb5297a4du;
    x ^= (x >> 8);
    x += 0x68e31da4u;
    x ^= (x << 8);
    x *= 0x1b56c4e9u;
    x ^= (x >> 8);
    x *= 0x92d68ca2u;
    x ^= (x >> 8);
    return x & 0x7fffffffu;
}

void mac_crandom_generate_batch_neon(uint32_t seed, uint32_t counter0,
                                     uint32_t* out_buf, uint32_t count) noexcept {
    if (!out_buf || count == 0u) return;
    uint32_t i = 0u;

#if defined(__ARM_NEON) || defined(__aarch64__)
    if (count >= 8u) {
        const uint32x4_t v_seed = vdupq_n_u32(seed);
        const uint32x4_t v_mul0 = vdupq_n_u32(0xb5297a4du);
        const uint32x4_t v_add1 = vdupq_n_u32(0x68e31da4u);
        const uint32x4_t v_mul2 = vdupq_n_u32(0x1b56c4e9u);
        const uint32x4_t v_mul3 = vdupq_n_u32(0x92d68ca2u);
        const uint32x4_t v_mask = vdupq_n_u32(0x7fffffffu);
        const uint32x4_t v_step = vdupq_n_u32(8u);

        uint32x4_t c0 = { counter0 + 0u, counter0 + 1u, counter0 + 2u, counter0 + 3u };
        uint32x4_t c1 = { counter0 + 4u, counter0 + 5u, counter0 + 6u, counter0 + 7u };

        for (; i + 8u <= count; i += 8u) {
            uint32x4_t x0 = vmlaq_u32(v_seed, c0, v_mul0);
            uint32x4_t x1 = vmlaq_u32(v_seed, c1, v_mul0);

            x0 = veorq_u32(x0, vshrq_n_u32(x0, 8));
            x1 = veorq_u32(x1, vshrq_n_u32(x1, 8));

            x0 = vaddq_u32(x0, v_add1);
            x1 = vaddq_u32(x1, v_add1);

            x0 = veorq_u32(x0, vshlq_n_u32(x0, 8));
            x1 = veorq_u32(x1, vshlq_n_u32(x1, 8));

            x0 = vmulq_u32(x0, v_mul2);
            x1 = vmulq_u32(x1, v_mul2);

            x0 = veorq_u32(x0, vshrq_n_u32(x0, 8));
            x1 = veorq_u32(x1, vshrq_n_u32(x1, 8));

            x0 = vmulq_u32(x0, v_mul3);
            x1 = vmulq_u32(x1, v_mul3);

            x0 = vandq_u32(veorq_u32(x0, vshrq_n_u32(x0, 8)), v_mask);
            x1 = vandq_u32(veorq_u32(x1, vshrq_n_u32(x1, 8)), v_mask);

            vst1q_u32(out_buf + i,      x0);
            vst1q_u32(out_buf + i + 4u, x1);

            c0 = vaddq_u32(c0, v_step);
            c1 = vaddq_u32(c1, v_step);
        }
    }
#endif

    for (; i < count; ++i) {
        out_buf[i] = mac_crandom_eval_exact(seed, counter0 + i);
    }
}

uint32_t mac_fnv1a_u32(uint32_t key) noexcept {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x01000193u;
    return h;
}

const uint8_t* mac_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id) noexcept {
    // Exact arm64 g_FleetCombatBuffMap layout verified @ 0x100844ba0..0x100844c14:
    //   +0x00: uint8_t* buckets
    //   +0x08: int32_t  count
    //   +0x0c: uint32_t mask
    //   +0x10: uint8_t  max_psl
    //   bucket stride = 0xC0, psl @ +0x04, key @ +0x08, value @ +0x10
    if (!map_hdr) return nullptr;
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(map_hdr + 0x00u);
    const int32_t  count   = *reinterpret_cast<const int32_t*>(map_hdr + 0x08u);
    if (!buckets || count <= 0) return nullptr;
    const uint32_t mask    = *reinterpret_cast<const uint32_t*>(map_hdr + 0x0cu);
    const uint32_t idx     = mac_fnv1a_u32(fleet_id) & mask;
    const uint8_t* b       = buckets + static_cast<size_t>(idx) * 0xC0u;
    uint8_t psl = 1u;
    if (b[0x04u] < psl) return nullptr;
    for (;;) {
        if (*reinterpret_cast<const uint32_t*>(b + 0x08u) == fleet_id) {
            return (b[0x04u] == 0xFFu) ? nullptr : (b + 0x10u);
        }
        b += 0xC0u;
        ++psl;
        if (b[0x04u] < psl) return nullptr;
    }
}

MacDailyMicroStats get_mac_daily_micro_stats() noexcept {
    MacDailyMicroStats out{};
    out.enabled      = g_dm.enabled;
    out.installed    = g_dm.installed;
    out.hooks_ok     = g_dm.hooks_ok;
    out.hooks_failed = g_dm.hooks_failed;

    const uint32_t n = std::min<uint32_t>(
        g_stat_slot_count.load(std::memory_order_acquire), kMaxStatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        const MacDmThreadStats& s = g_stat_slots[i];
        out.explored_calls           += s.explored_calls;
        out.explored_o1_hits         += s.explored_o1_hits;
        out.explored_builds          += s.explored_builds;
        out.explored_neon_scans      += s.explored_neon_scans;
        out.cansee_calls             += s.cansee_calls;
        out.cansee_fast_hits         += s.cansee_fast_hits;
        out.cansee_fallbacks         += s.cansee_fallbacks;
        out.access_calls             += s.access_calls;
        out.access_owner_hits        += s.access_owner_hits;
        out.access_owner_misses      += s.access_owner_misses;
        out.sector_calls             += s.sector_calls;
        out.sector_self_hits         += s.sector_self_hits;
        out.sector_pred_rejects      += s.sector_pred_rejects;
        out.sector_hop_lb_rejects    += s.sector_hop_lb_rejects;
        out.sector_bfs_runs          += s.sector_bfs_runs;
        out.sector_bfs_nodes         += s.sector_bfs_nodes;
        out.sin_lut_hits             += s.sin_lut_hits;
        out.sin_fallbacks            += s.sin_fallbacks;
        out.move_calls               += s.move_calls;
        out.move_stationary_zerowr   += s.move_stationary_zerowr;
        out.move_active_noncombat    += s.move_active_noncombat;
        out.move_combat_fallbacks    += s.move_combat_fallbacks;
        out.copyback_calls           += s.copyback_calls;
        out.copyback_clean_skips     += s.copyback_clean_skips;
        out.rng_batch_calls          += s.rng_batch_calls;
        out.rng_batch_neon_generated += s.rng_batch_neon_generated;
        out.rng_batch_fallbacks      += s.rng_batch_fallbacks;
        out.shippar_ranges           += s.shippar_ranges;
        out.shippar_skipped_ooc      += s.shippar_skipped_ooc;
        out.shippar_combat_zerocopy  += s.shippar_combat_zerocopy;
    }

    out.explored_mutations      = g_explored_epoch.mutations.load(std::memory_order_acquire);
    out.daily_verify_checks     = g_dm.daily_verify_checks.load(std::memory_order_acquire);
    out.daily_verify_mismatches = g_dm.daily_verify_mismatches.load(std::memory_order_acquire);
    out.micro_verify_checks     = g_dm.micro_verify_checks.load(std::memory_order_acquire);
    out.micro_verify_mismatches = g_dm.micro_verify_mismatches.load(std::memory_order_acquire);
    return out;
}

// ============================================================================
// Module Initialization & Shutdown
// ============================================================================
MacModuleStatus init_opt_mac_daily_micro(const MacContext& ctx) {
    MacModuleStatus status{};
    status.name         = "opt_mac_daily_micro";
    status.enabled      = false;
    status.installed    = false;
    status.hooks_ok     = 0;
    status.hooks_failed = 0;
    std::snprintf(status.detail, sizeof(status.detail), "uninitialized");

    const bool master_on = mac_env_bool("MTS_OPT_DAILY_MICRO", true);
    const bool daily_on  = master_on && mac_env_bool("MTS_OPT_DAILY", true);
    const bool micro_on  = master_on && mac_env_bool("MTS_OPT_MICRO", true);

    status.enabled = (daily_on || micro_on);
    g_dm.enabled   = status.enabled;
    g_dm.exe_base  = ctx.exe_base;
    g_dm.log_fn    = ctx.log_fn;

    if (!status.enabled) {
        std::snprintf(status.detail, sizeof(status.detail), "disabled by MTS_OPT_DAILY_MICRO=0");
        return status;
    }

    if (ctx.exe_base == 0 || !ctx.install_detour) {
        std::snprintf(status.detail, sizeof(status.detail), "invalid MacContext (exe_base or install_detour null)");
        return status;
    }

    const bool en_sensor  = daily_on && mac_env_bool("MTS_OPT_DAILY_SENSOR", true);
    const bool en_access  = daily_on && mac_env_bool("MTS_OPT_DAILY_ACCESS", true);
    const bool en_sector  = daily_on && mac_env_bool("MTS_OPT_DAILY_SECTOR", true);
    const bool en_sin     = micro_on && mac_env_bool("MTS_OPT_MICRO_SIN", true);
    const bool en_move    = micro_on && mac_env_bool("MTS_OPT_MICRO_MOVE", true);
    const bool en_shippar = micro_on && mac_env_bool("MTS_OPT_MICRO_SHIPPAR", true);

    g_dm.daily_verify = mac_env_bool("MTS_DAILY_VERIFY", false);
    g_dm.micro_verify = mac_env_bool("MTS_MICRO_VERIFY", false) ||
                        (mac_env_int("MTS_MICRO_VERIFY", 0) > 0);

    // Precompute Sin_QuarterTurn LUT once (required by M2a and M2b stationary dir check)
    if (!g_sin_lut_ready && (en_sin || en_move)) {
        mac_build_sin_quarter_lut(g_sin_lut);
        g_sin_lut_ready = true;
    }

    // Resolve internal game helper pointers from unslid RVA + exe_base
    const uintptr_t b = ctx.exe_base;
    g_dm.fn_country_access  = reinterpret_cast<CountryHasAccessToFn>(b + mac_dm_off::kHelperCountryHasAccessTo);
    g_dm.fn_country_sys_vis = reinterpret_cast<CountryGetSysVisFn>(b + mac_dm_off::kHelperCountryGetSysVis);
    g_dm.fn_record_unseen   = reinterpret_cast<RecordUnseenSysFn>(b + mac_dm_off::kHelperRecordUnseenSys);
    g_dm.fn_sys_has_hostile = reinterpret_cast<SysHasHostileFn>(b + mac_dm_off::kHelperSysHasHostile);
    g_dm.fn_move_formation  = reinterpret_cast<ShipMoveFormationFn>(b + mac_dm_off::kHelperShipMoveFormation);
    g_dm.fn_ship_par_body   = reinterpret_cast<ShipMicroParBodyFn>(b + mac_dm_off::kHelperShipMicroParBody);
    g_dm.fn_set_dbg_idx     = reinterpret_cast<SetDebugLoopIdxFn>(b + mac_dm_off::kHelperSetDebugLoopIdx);
    g_dm.fn_is_main_thread  = reinterpret_cast<IsMainThreadFn>(b + mac_dm_off::kHelperIsMainThread);
    g_dm.fn_pdx_malloc      = reinterpret_cast<PdxMallocFn>(b + mac_dm_off::kHelperPdxMalloc);
    g_dm.empty_combat_cache.init_empty(b);

    uint32_t  ok                  = 0;
    uint32_t  fail                = 0;
    uintptr_t installed_addrs[24] = {};
    size_t    installed_cnt       = 0;

    auto try_hook = [&](size_t spec_idx, void* detour_fn, void** out_orig) -> bool {
        const MacDailyMicroHookSpec& spec = kMacDailyMicroHookSpecs[spec_idx];
        const uintptr_t target = b + spec.rva;
        if (ctx.install_detour(spec.name, target, spec.expected_sig, detour_fn, out_orig)) {
            ++ok;
            if (installed_cnt < 24u) {
                installed_addrs[installed_cnt++] = target;
            }
            return true;
        }
        ++fail;
        dm_logf("[opt_mac_daily_micro] hook failed: %s @ +0x%08lx",
                spec.name, static_cast<unsigned long>(spec.rva));
        return false;
    };

    if (en_sensor) {
        // Install AddExploredSystem invalidator before HasExploredSystem cache reader
        const bool add_ok = try_hook(1u, reinterpret_cast<void*>(&hk_add_explored_system),
                                     reinterpret_cast<void**>(&g_dm.orig_add_explored));
        if (add_ok) {
            try_hook(0u, reinterpret_cast<void*>(&hk_has_explored_system),
                     reinterpret_cast<void**>(&g_dm.orig_has_explored));
            try_hook(3u, reinterpret_cast<void*>(&hk_sensor_vis_outer),
                     reinterpret_cast<void**>(&g_dm.orig_sensor_vis));
        }
        try_hook(2u, reinterpret_cast<void*>(&hk_country_can_see_fleet),
                 reinterpret_cast<void**>(&g_dm.orig_can_see_fleet));
    }

    if (en_access) {
        try_hook(4u, reinterpret_cast<void*>(&hk_update_system_access_cache),
                 reinterpret_cast<void**>(&g_dm.orig_sys_access));
    }

    if (en_sector) {
        try_hook(5u, reinterpret_cast<void*>(&hk_sector_hop_bfs<false>),
                 reinterpret_cast<void**>(&g_dm.orig_sector_strict));
        try_hook(6u, reinterpret_cast<void*>(&hk_sector_hop_bfs<true>),
                 reinterpret_cast<void**>(&g_dm.orig_sector_allow));
    }

    if (en_sin) {
        try_hook(7u, reinterpret_cast<void*>(&hk_sin_quarter_turn),
                 reinterpret_cast<void**>(&g_dm.orig_sin_quarter));
    }

    if (en_move) {
        // Install CopyBackShadow before ShipUpdateMove so shadow_dirty=0 skips cleanly
        const bool cb_ok = try_hook(9u, reinterpret_cast<void*>(&hk_ship_copyback_shadow),
                                    reinterpret_cast<void**>(&g_dm.orig_ship_copyback));
        if (cb_ok) {
            try_hook(8u, reinterpret_cast<void*>(&hk_ship_update_move),
                     reinterpret_cast<void**>(&g_dm.orig_ship_move));
        }
    }

    if (en_shippar) {
        try_hook(10u, reinterpret_cast<void*>(&hk_crandom_generate_batch),
                 reinterpret_cast<void**>(&g_dm.orig_crandom_batch));
        try_hook(11u, reinterpret_cast<void*>(&hk_update_ship_parallel_range),
                 reinterpret_cast<void**>(&g_dm.orig_shippar_range));
    }

    if (fail > 0u) {
        for (size_t i = installed_cnt; i > 0u; --i) {
            if (ctx.uninstall_hook) {
                ctx.uninstall_hook(installed_addrs[i - 1u]);
            }
        }
        g_dm.orig_has_explored  = nullptr;
        g_dm.orig_add_explored  = nullptr;
        g_dm.orig_can_see_fleet = nullptr;
        g_dm.orig_sensor_vis    = nullptr;
        g_dm.orig_sys_access    = nullptr;
        g_dm.orig_sector_strict = nullptr;
        g_dm.orig_sector_allow  = nullptr;
        g_dm.orig_sin_quarter   = nullptr;
        g_dm.orig_ship_move     = nullptr;
        g_dm.orig_ship_copyback = nullptr;
        g_dm.orig_crandom_batch = nullptr;
        g_dm.orig_shippar_range = nullptr;
        ok                      = 0u;
    }

    g_dm.hooks_ok     = ok;
    g_dm.hooks_failed = fail;
    g_dm.installed    = (ok > 0u && fail == 0u);
    g_dm.active.store(g_dm.installed, std::memory_order_release);

    status.installed    = g_dm.installed;
    status.hooks_ok     = ok;
    status.hooks_failed = fail;
    std::snprintf(status.detail, sizeof(status.detail),
                  "S4D3/D4/D1/M2/S4M4 arm64 hooks=%u/%u daily_verify=%d micro_verify=%d",
                  ok, ok + fail, g_dm.daily_verify ? 1 : 0, g_dm.micro_verify ? 1 : 0);

    dm_logf("[opt_mac_daily_micro] initialized: %s", status.detail);
    return status;
}

void shutdown_opt_mac_daily_micro() {
    g_dm.active.store(false, std::memory_order_release);
    g_dm.installed = false;
    mac_explored_cache_notify_mutated();
    mac_explored_cache_reset_tls();
}

} // namespace mts::mac
