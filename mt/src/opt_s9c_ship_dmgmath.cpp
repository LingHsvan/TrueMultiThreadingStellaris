#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s9c_ship_dmgmath.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <new>
#include <windows.h>

namespace mts::s9 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 9281, TS=0x6b12a621)
// ============================================================================

constexpr uint8_t kSigS9cShipApplyWeaponMods[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56
};
constexpr uint8_t kSigS9cCombatCalcWeaponDamage[12] = {
    0x40, 0x53, 0x55, 0x56, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
};
constexpr uint8_t kSigS9cCompIsTargetInRangeArc[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48
};
constexpr uint8_t kSigS9cCompHasTag440bOrFlag[12] = {
    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x8b, 0x89
};
constexpr uint8_t kSigS9cCompGetAvgDamage[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x7c, 0x24, 0x10, 0x4c, 0x8b
};
constexpr uint8_t kSigS9cShipCalcDefenseStats[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigS9cCombatBuildTargetProf[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigS9cShipIsTargetAlive[12] = {
    0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0xb9, 0xe0, 0x0a, 0x00, 0x00, 0x00
};
constexpr uint8_t kSigS9cSecTmplApplyModMult[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x57, 0x48, 0x83, 0xec, 0x30, 0x4d, 0x8b
};

constexpr S9cShipDmgMathVerifyEntry kS9cVerifyTable[] = {
    {
        "S9C1_ShipApplyWeaponMods",
        s9c_rva::kS9cShipApplyWeaponMods,
        kSigS9cShipApplyWeaponMods,
        sizeof(kSigS9cShipApplyWeaponMods),
        false
    },
    {
        "S9C2_CombatCalcWeaponDamage",
        s9c_rva::kS9cCombatCalcWeaponDamage,
        kSigS9cCombatCalcWeaponDamage,
        sizeof(kSigS9cCombatCalcWeaponDamage),
        false
    },
    {
        "S9C3_CompIsTargetInRangeArc",
        s9c_rva::kS9cCompIsTargetInRangeArc,
        kSigS9cCompIsTargetInRangeArc,
        sizeof(kSigS9cCompIsTargetInRangeArc),
        false
    },
    {
        "S9C4_CompHasTag440bOrFlag",
        s9c_rva::kS9cCompHasTag440bOrFlag,
        kSigS9cCompHasTag440bOrFlag,
        sizeof(kSigS9cCompHasTag440bOrFlag),
        false
    },
    {
        "S9C5_CompGetAvgDamage",
        s9c_rva::kS9cCompGetAvgDamage,
        kSigS9cCompGetAvgDamage,
        sizeof(kSigS9cCompGetAvgDamage),
        false
    },
    {
        "S9C6_ShipCalcDefenseStats",
        s9c_rva::kS9cShipCalcDefenseStats,
        kSigS9cShipCalcDefenseStats,
        sizeof(kSigS9cShipCalcDefenseStats),
        false
    },
    {
        "S9C7_CombatBuildTargetProf",
        s9c_rva::kS9cCombatBuildTargetProf,
        kSigS9cCombatBuildTargetProf,
        sizeof(kSigS9cCombatBuildTargetProf),
        false
    },
    {
        "S9C8_ShipIsTargetAlive",
        s9c_rva::kS9cShipIsTargetAlive,
        kSigS9cShipIsTargetAlive,
        sizeof(kSigS9cShipIsTargetAlive),
        false
    },
    {
        "S9C9_SecTmplApplyModMult",
        s9c_rva::kS9cSecTmplApplyModMult,
        kSigS9cSecTmplApplyModMult,
        sizeof(kSigS9cSecTmplApplyModMult),
        false
    },
};

// Compile-time 32-bit FNV-1a hashes for fixed modifier IDs 0x2f, 0x39, 0x71
constexpr uint32_t fnv1a_u32_const(uint32_t key) noexcept {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x01000193u;
    return h;
}

constexpr uint32_t kFnvHashMod2f = fnv1a_u32_const(0x2fu);
constexpr uint32_t kFnvHashMod39 = fnv1a_u32_const(0x39u);
constexpr uint32_t kFnvHashMod71 = fnv1a_u32_const(0x71u);

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================

using ShipApplyWeaponModsFn = void (__fastcall*)(
    void*       ship,
    int64_t*    io_stats,
    const void* mults,
    uint64_t    packed_mod_flags,
    const void* weapon_comp);

using CombatCalcWeaponDamageFn = S9cDamageResult* (__fastcall*)(
    S9cDamageResult*               out_res,
    const S9cTargetDefenseState*   target_def,
    const S9cResolvedWeaponStats*  wpn,
    const S9cDamageReduction*      dmg_red,
    uint8_t                        use_random_roll);

using CompIsTargetInRangeArcFn = uint8_t (__fastcall*)(
    void*          weapon_comp,
    const int64_t* range_sq_minmax,
    const void*    target_coord);

using CompHasTag440bOrFlagFn = uint8_t (__fastcall*)(
    void* weapon_comp);

using CompGetAvgDamageFn = int64_t* (__fastcall*)(
    const int64_t* dmg_range,
    int64_t*       out_val);

using ShipCalcDefenseStatsFn = int64_t* (__fastcall*)(
    void*    ship,
    int64_t* out_def5);

using CombatBuildTargetProfFn = void* (__fastcall*)(
    void*    out_prof,
    void*    ship,
    uint16_t arg2_u16,
    uint32_t arg3_u32);

using ShipIsTargetAliveFn = uint8_t (__fastcall*)(
    void* ship_iface20);

using SecTmplApplyModMultFn = int64_t* (__fastcall*)(
    const void* section_tmpl,
    int64_t*    out_mult,
    int64_t*    io_val,
    const void* ship_mods,
    int32_t     base_mod_id,
    uint8_t     negate_mod);

using PtrVfn0Fn          = const uint8_t* (__fastcall*)(void* subobj);
using BoolVfn0Fn         = uint8_t        (__fastcall*)(void* subobj);
using ShipCalcEvasionVfn = void*          (__fastcall*)(void* ship_iface20, void* out_evasion, void* arg2);
using CompCheckArcFn     = uint8_t        (__fastcall*)(void* weapon_comp, const void* target_coord);
using CRandomDrawIntFn   = int32_t        (__fastcall*)(const char* file, int32_t line);

// ============================================================================
// Fast TEB TLS Per-Thread Telemetry (Zero Static .tls, Zero LOCK XADD)
// ============================================================================

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxS9cThreads     = 256u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S9cThreadState {
    bool     in_verify                = false;

    uint64_t s9c1_calls               = 0;
    uint64_t s9c1_devirt_hits         = 0;
    uint64_t s9c1_avx2_batches        = 0;

    uint64_t s9c2_calls               = 0;
    uint64_t s9c2_immune_skips        = 0;
    uint64_t s9c2_zero_rem_shortckts  = 0;
    uint64_t s9c2_rand_rolls          = 0;

    uint64_t s9c3_calls               = 0;
    uint64_t s9c3_out_of_range        = 0;
    uint64_t s9c3_turret_fast_passes  = 0;
    uint64_t s9c3_spinal_arc_calls    = 0;

    uint64_t s9c4_calls               = 0;
    uint64_t s9c4_flag_shortckts      = 0;

    uint64_t s9c5_calls               = 0;

    uint64_t s9c6_calls               = 0;
    uint64_t s9c7_calls               = 0;
    uint64_t s9c9_calls               = 0;

    uint64_t s9c8_calls               = 0;
    uint64_t s9c8_devirt_hits         = 0;

    uint64_t verify_checks_unlimited  = 0;
};

struct S9cGlobalState {
    bool                     enabled                = false;
    bool                     installed              = false;
    bool                     has_avx2               = false;
    bool                     opt_weapon_mods        = false;
    bool                     opt_combat_rules       = false;
    bool                     opt_range_check        = false;
    bool                     opt_comp_tag           = false;
    bool                     opt_avg_dmg            = false;
    bool                     opt_ship_defense       = false;
    bool                     opt_target_alive       = false;
    uint32_t                 hooks_ok               = 0;
    uint32_t                 hooks_failed           = 0;
    uintptr_t                exe_base               = 0;
    MtLogFn                  log_fn                 = nullptr;

    // Fast TEB TLS (lazy heap array; 0 bytes static thread_local!)
    DWORD                    tls_idx                = TLS_OUT_OF_INDEXES;
    bool                     fast_teb_tls           = false;
    S9cThreadState*          threads                = nullptr;
    volatile LONG            thread_count           = 0;
    S9cThreadState           fallback_tls{};

    // Original trampolines
    ShipApplyWeaponModsFn    orig_s9c1_weapon_mods  = nullptr;
    CombatCalcWeaponDamageFn orig_s9c2_calc_dmg     = nullptr;
    CompIsTargetInRangeArcFn orig_s9c3_range_arc    = nullptr;
    CompHasTag440bOrFlagFn   orig_s9c4_comp_tag     = nullptr;
    CompGetAvgDamageFn       orig_s9c5_avg_dmg      = nullptr;
    ShipCalcDefenseStatsFn   orig_s9c6_ship_def     = nullptr;
    CombatBuildTargetProfFn  orig_s9c7_target_prof  = nullptr;
    ShipIsTargetAliveFn      orig_s9c8_target_alive = nullptr;
    SecTmplApplyModMultFn    orig_s9c9_sec_mod_mult = nullptr;

    // Pre-resolved runtime pointers (exe_base + RVA in production; mockable in tests)
    const uint8_t* const*    p_modifier_db          = nullptr;
    const uint8_t*           p_ship_class_mod_tbl   = nullptr;
    const uint8_t* const*    p_ship_pool            = nullptr;
    void* const*             p_null_ship            = nullptr;
    const int64_t*           p_max_size_dmg_factor  = nullptr;

    uintptr_t                va_ret_false           = 0;
    uintptr_t                va_ret_true            = 0;
    uintptr_t                va_ship_get_coord      = 0;
    uintptr_t                va_ship_get_mod_node   = 0;
    uintptr_t                va_ship_is_destroyed   = 0;
    const char*              va_combat_rules_str    = nullptr;

    CompCheckArcFn           fn_check_firing_arc    = nullptr;
    CRandomDrawIntFn         fn_crandom_draw_int    = nullptr;

    // Shadow verification (MTS_S9_COMBAT_VERIFY)
    uint64_t                 verify_limit           = 0;
    std::atomic<uint64_t>    verify_checks{0};
    std::atomic<uint64_t>    verify_mismatches{0};
    std::atomic<uint32_t>    verify_logs_emitted{0};
};
#pragma warning(pop)

S9cGlobalState g_s9c{};

bool detect_cpu_avx2() noexcept {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) {
        return false;
    }
    __cpuid(info, 1);
    const bool osxsave = ((info[2] & (1 << 27)) != 0);
    const bool avx     = ((info[2] & (1 << 28)) != 0);
    if (!osxsave || !avx) {
        return false;
    }
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) {
        return false;
    }
    __cpuidex(info, 7, 0);
    return ((info[1] & (1 << 5)) != 0);
}

void s9c_logf(const char* fmt, ...) {
    if (!g_s9c.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s9c.log_fn("%s", buf);
}

bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x59C09C592468ACE0ULL;
    void* const prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

inline S9cThreadState* get_s9c_thread_state() noexcept {
    if (g_s9c.tls_idx == TLS_OUT_OF_INDEXES || g_s9c.threads == nullptr) {
        return &g_s9c.fallback_tls;
    }
    void* const raw = g_s9c.fast_teb_tls
        ? reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_s9c.tls_idx * 8u)))
        : TlsGetValue(g_s9c.tls_idx);
    if (raw != nullptr) {
        return static_cast<S9cThreadState*>(raw);
    }
    const LONG slot = InterlockedIncrement(&g_s9c.thread_count) - 1;
    if (slot < 0 || static_cast<uint32_t>(slot) >= kMaxS9cThreads) {
        return &g_s9c.fallback_tls;
    }
    S9cThreadState* const ts = new (&g_s9c.threads[slot]) S9cThreadState();
    TlsSetValue(g_s9c.tls_idx, ts);
    return ts;
}

inline bool claim_verify_ticket(S9cThreadState* ts) noexcept {
    const uint64_t lim = g_s9c.verify_limit;
    if (lim == 0u || ts->in_verify) {
        return false;
    }
    if (lim == UINT64_MAX) {
        ++ts->verify_checks_unlimited;
        return true;
    }
    if (g_s9c.verify_checks.load(std::memory_order_relaxed) >= lim) {
        return false;
    }
    const uint64_t prev = g_s9c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
    return prev < lim;
}

void report_verify_mismatch(const char* site, const void* obj, int64_t fast_v, int64_t orig_v) {
    g_s9c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
    if (g_s9c.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 32u) {
        s9c_logf(
            "[S9C VERIFY MISMATCH] site=%s obj=%p fast=%lld orig=%lld\n",
            site,
            obj,
            static_cast<long long>(fast_v),
            static_cast<long long>(orig_v));
    }
}

void bind_default_exe_pointers(uintptr_t base) noexcept {
    if (base == 0u) {
        g_s9c.p_modifier_db         = nullptr;
        g_s9c.p_ship_class_mod_tbl  = nullptr;
        g_s9c.p_ship_pool           = nullptr;
        g_s9c.p_null_ship           = nullptr;
        g_s9c.p_max_size_dmg_factor = nullptr;
        g_s9c.va_ret_false          = 0;
        g_s9c.va_ret_true           = 0;
        g_s9c.va_ship_get_coord     = 0;
        g_s9c.va_ship_get_mod_node  = 0;
        g_s9c.va_ship_is_destroyed  = 0;
        g_s9c.va_combat_rules_str   = nullptr;
        g_s9c.fn_check_firing_arc   = nullptr;
        g_s9c.fn_crandom_draw_int   = nullptr;
        return;
    }

    g_s9c.p_modifier_db         = reinterpret_cast<const uint8_t* const*>(base + s9c_rva::kS9cGblModifierDb);
    g_s9c.p_ship_class_mod_tbl  = reinterpret_cast<const uint8_t*>(base + s9c_rva::kS9cGblShipClassModTable);
    g_s9c.p_ship_pool           = reinterpret_cast<const uint8_t* const*>(base + s9c_rva::kS9cGblShipPool);
    g_s9c.p_null_ship           = reinterpret_cast<void* const*>(base + s9c_rva::kS9cGblNullShip);
    g_s9c.p_max_size_dmg_factor = reinterpret_cast<const int64_t*>(base + s9c_rva::kS9cGblMaxSizeDmgFactor);

    g_s9c.va_ret_false          = base + s9c_rva::kS9cStubRetFalse;
    g_s9c.va_ret_true           = base + s9c_rva::kS9cStubRetTrue;
    g_s9c.va_ship_get_coord     = base + s9c_rva::kS9cStubShipGetCoord;
    g_s9c.va_ship_get_mod_node  = base + s9c_rva::kS9cStubShipGetModNode;
    g_s9c.va_ship_is_destroyed  = base + s9c_rva::kS9cFnShipIsDestroyed;
    g_s9c.va_combat_rules_str   = reinterpret_cast<const char*>(base + s9c_rva::kS9cStrCombatRulesFile);

    g_s9c.fn_check_firing_arc   = reinterpret_cast<CompCheckArcFn>(base + s9c_rva::kS9cFnCompCheckFiringArc);
    g_s9c.fn_crandom_draw_int   = reinterpret_cast<CRandomDrawIntFn>(base + s9c_rva::kS9cFnCRandomDrawInt);
}

// ============================================================================
// Internal Shared Helpers (Wrapping Add/Sub, Modifier Clamp, Devirtualization)
// ============================================================================

__forceinline int64_t wrap_add_i64(int64_t a, int64_t b) noexcept {
    return static_cast<int64_t>(static_cast<uint64_t>(a) + static_cast<uint64_t>(b));
}

__forceinline int64_t wrap_sub_i64(int64_t a, int64_t b) noexcept {
    return static_cast<int64_t>(static_cast<uint64_t>(a) - static_cast<uint64_t>(b));
}

__forceinline int64_t eval_matched_mod_value(
    const uint8_t* vals_stride16,
    int32_t        matched_idx,
    int32_t        mod_id,
    const uint8_t* mod_db) noexcept
{
    if (matched_idx < 0 || vals_stride16 == nullptr) {
        return 0;
    }
    const int64_t val = *reinterpret_cast<const int64_t*>(
        vals_stride16 + static_cast<size_t>(matched_idx) * 16u);
    if (mod_db != nullptr && mod_id >= 0) {
        const uint32_t db_flags = *reinterpret_cast<const uint32_t*>(
            mod_db + static_cast<int64_t>(mod_id) * 0xb0LL + 0xa8LL);
        if (((db_flags >> 5) & 1u) != 0u) {
            if (val < 0) {
                return 0;
            }
            if (val > s9c_rva::kS9cFixedScale) {
                return s9c_rva::kS9cFixedScale;
            }
        }
    }
    return val;
}

__forceinline void lookup_mods_batch_dispatch(
    const int32_t* ids,
    int32_t        mod_count,
    const int32_t* query_ids,
    uint32_t       query_count,
    int32_t*       out_indices) noexcept
{
    if (g_s9c.has_avx2 && mod_count >= 8) {
        s9c_lookup_mods_batch_avx2(ids, mod_count, query_ids, query_count, out_indices);
    } else {
        s9c_lookup_mods_batch_scalar(ids, mod_count, query_ids, query_count, out_indices);
    }
}

__forceinline const uint8_t* resolve_ship_mod_node(void* ship, bool* out_devirt) noexcept {
    uint8_t* const sub40 = static_cast<uint8_t*>(ship) + 0x40;
    const uintptr_t* const vt40 = *reinterpret_cast<const uintptr_t* const*>(sub40);
    const uintptr_t fn = vt40[0x90u / sizeof(uintptr_t)];
    if (fn == g_s9c.va_ship_get_mod_node && fn != 0u) [[likely]] {
        if (out_devirt) *out_devirt = true;
        return sub40 + 0xb48;
    }
    if (out_devirt) *out_devirt = false;
    return reinterpret_cast<PtrVfn0Fn>(fn)(sub40);
}

__forceinline const uint8_t* resolve_ship_section_template(void* ship) noexcept {
    uint8_t* const sub518 = static_cast<uint8_t*>(ship) + 0x518;
    const uintptr_t* const vt518 = *reinterpret_cast<const uintptr_t* const*>(sub518);
    const uint8_t* const design = reinterpret_cast<PtrVfn0Fn>(vt518[0x10u / sizeof(uintptr_t)])(sub518);
    const int32_t sec_idx = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(ship) + 0xa44);
    const uint8_t* const secs_base = *reinterpret_cast<const uint8_t* const*>(design + 0x20);
    const int32_t secs_cnt = *reinterpret_cast<const int32_t*>(design + 0x2c);
    const uint8_t* const sec_entry = (sec_idx >= 0 && sec_idx < secs_cnt)
        ? (secs_base + static_cast<int64_t>(sec_idx) * 0x110LL)
        : secs_base;
    return *reinterpret_cast<const uint8_t* const*>(sec_entry + 0x08);
}

__forceinline void* resolve_ship_from_pool_handle(uint32_t handle) noexcept {
    const uint8_t* const pool = g_s9c.p_ship_pool ? *g_s9c.p_ship_pool : nullptr;
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + 0x20);
        if (idx < cap) {
            const uint8_t* const slots = *reinterpret_cast<const uint8_t* const*>(pool + 0x18);
            void* const ship = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
            if (ship != nullptr &&
                *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(ship) + 0x18) == handle) {
                return ship;
            }
        }
    }
    return g_s9c.p_null_ship ? *g_s9c.p_null_ship : nullptr;
}

// Shared S9C4 fast implementation (inlined into S9C1 and called by hk_s9c4)
__forceinline uint8_t s9c4_eval_comp_tag_440b_fast(const void* weapon_comp, bool* out_shortckt) noexcept {
    const uint8_t* const cb = static_cast<const uint8_t*>(weapon_comp);
    void* const sub7f0 = *reinterpret_cast<void* const*>(cb + 0x7f0);
    const uintptr_t* const vt = *reinterpret_cast<const uintptr_t* const*>(sub7f0);
    const uintptr_t fn = vt[1];

    bool v_ok = false;
    if (fn == g_s9c.va_ret_false && fn != 0u) {
        if (out_shortckt) *out_shortckt = true;
        return 0u;
    } else if (fn == g_s9c.va_ret_true && fn != 0u) {
        v_ok = true;
    } else {
        v_ok = (reinterpret_cast<BoolVfn0Fn>(fn)(sub7f0) != 0u);
    }
    if (!v_ok) {
        return 0u;
    }

    // Reload [comp + 0x7f0] after virtual call exactly as vanilla 0x0071e6ee does,
    // then check [p7f0 + 0xef] and [p7f0 + 0xee] BEFORE scanning [comp + 0x838]!
    const uint8_t* const p7f0 = *reinterpret_cast<const uint8_t* const*>(cb + 0x7f0);
    if (p7f0[0xef] != 0u) {
        if (out_shortckt) *out_shortckt = true;
        return 0u;
    }
    if (p7f0[0xee] != 0u) {
        if (out_shortckt) *out_shortckt = true;
        return 1u;
    }

    const int32_t cnt = *reinterpret_cast<const int32_t*>(cb + 0x844);
    if (cnt <= 0) {
        return 0u;
    }
    const uint8_t* cur = *reinterpret_cast<const uint8_t* const*>(cb + 0x838);
    int32_t i = 0;
    for (; i + 4 <= cnt; i += 4, cur += 0x48u * 4u) {
        if (*reinterpret_cast<const uint32_t*>(cur) == s9c_rva::kS9cTag440b ||
            *reinterpret_cast<const uint32_t*>(cur + 0x48u) == s9c_rva::kS9cTag440b ||
            *reinterpret_cast<const uint32_t*>(cur + 0x90u) == s9c_rva::kS9cTag440b ||
            *reinterpret_cast<const uint32_t*>(cur + 0xd8u) == s9c_rva::kS9cTag440b) {
            return 1u;
        }
    }
    for (; i < cnt; ++i, cur += 0x48u) {
        if (*reinterpret_cast<const uint32_t*>(cur) == s9c_rva::kS9cTag440b) {
            return 1u;
        }
    }
    return 0u;
}

// ============================================================================
// Detour 1 (S9C1): CShip::ApplyWeaponModifiers (0x00dc4f30..0x00dc54f0)
// ============================================================================

void s9c1_exec_fast(
    void*          ship,
    int64_t*       io_stats,
    const void*    mults,
    uint64_t       packed_mod_flags,
    const void*    weapon_comp,
    S9cThreadState* ts) noexcept
{
    const uint8_t* const mb = static_cast<const uint8_t*>(mults);
    const int64_t* const m  = reinterpret_cast<const int64_t*>(mb);

    // 1. Fixed-point updates on io_stats[2..6] (+0x10..+0x30) using _mul128
    io_stats[2] = s9c_fixed_mul_exact(io_stats[2], m[1]);
    io_stats[3] = s9c_fixed_mul_exact(io_stats[3], m[2]);
    io_stats[4] = s9c_fixed_mul_exact(io_stats[4], m[3]);
    io_stats[5] = s9c_fixed_mul_exact(wrap_add_i64(io_stats[5], m[4]), m[5]);
    io_stats[6] = s9c_fixed_mul_exact(wrap_add_i64(io_stats[6], m[6]), m[7]);

    // 2. Devirtualize (ship + 0x40)->vt[+0x90] -> CModifierNode*
    bool devirt_hit = false;
    const uint8_t* const mod_node = resolve_ship_mod_node(ship, &devirt_hit);
    if (devirt_hit) {
        ++ts->s9c1_devirt_hits;
    }

    int64_t dmg_mult = m[0];

    const uint8_t* const cb = static_cast<const uint8_t*>(weapon_comp);
    const int32_t  tag_cnt  = *reinterpret_cast<const int32_t*>(cb + 0x844);
    const int64_t* const p_arr58 = *reinterpret_cast<const int64_t* const*>(mb + 0x58);
    const int64_t* const p_arr60 = *reinterpret_cast<const int64_t* const*>(mb + 0x60);

    const int32_t  mod_cnt       = *reinterpret_cast<const int32_t*>(mod_node + 0x1c);
    const int32_t* mod_ids       = *reinterpret_cast<const int32_t* const*>(mod_node + 0x10);
    const uint8_t* vals_stride16 = *reinterpret_cast<const uint8_t* const*>(mod_node + 0x38);
    const uint8_t* mod_db        = g_s9c.p_modifier_db ? *g_s9c.p_modifier_db : nullptr;

    const int32_t extra_mod_id = static_cast<int32_t>(packed_mod_flags & 0xFFFFFFFFu);

    // 3. Fuse weapon-tag modifier lookups + optional extra_mod_id into single-pass AVX2 sweep(s)!
    int64_t extra_mod_val = 0;
    if (mod_cnt > 0 && mod_ids != nullptr) {
        if (tag_cnt > 0 && tag_cnt <= 7) {
            int32_t q_ids[8];
            int32_t q_idx[8];
            const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(cb + 0x838);
            for (int32_t k = 0; k < tag_cnt; ++k) {
                q_ids[k] = *reinterpret_cast<const int32_t*>(entries + static_cast<size_t>(k) * 0x48u + 0x38u);
            }
            uint32_t q_cnt = static_cast<uint32_t>(tag_cnt);
            if (p_arr58 != nullptr) {
                q_ids[q_cnt++] = extra_mod_id;
            }

            lookup_mods_batch_dispatch(mod_ids, mod_cnt, q_ids, q_cnt, q_idx);
            if (g_s9c.has_avx2 && mod_cnt >= 8) {
                ++ts->s9c1_avx2_batches;
            }

            int64_t tag_sum = 0;
            for (int32_t k = 0; k < tag_cnt; ++k) {
                tag_sum = wrap_add_i64(tag_sum, eval_matched_mod_value(vals_stride16, q_idx[k], q_ids[k], mod_db));
            }
            dmg_mult = wrap_add_i64(dmg_mult, tag_sum);

            if (p_arr58 != nullptr) {
                extra_mod_val = eval_matched_mod_value(vals_stride16, q_idx[tag_cnt], extra_mod_id, mod_db);
            }
        } else {
            // General chunked path for tag_cnt == 0 or modded tag_cnt >= 8
            if (tag_cnt > 0) {
                const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(cb + 0x838);
                int64_t tag_sum = 0;
                int32_t pos = 0;
                while (pos < tag_cnt) {
                    const uint32_t batch = static_cast<uint32_t>((std::min)(tag_cnt - pos, 8));
                    int32_t q_ids[8];
                    int32_t q_idx[8];
                    for (uint32_t b = 0; b < batch; ++b) {
                        q_ids[b] = *reinterpret_cast<const int32_t*>(
                            entries + static_cast<size_t>(pos + static_cast<int32_t>(b)) * 0x48u + 0x38u);
                    }
                    lookup_mods_batch_dispatch(mod_ids, mod_cnt, q_ids, batch, q_idx);
                    if (g_s9c.has_avx2 && mod_cnt >= 8) {
                        ++ts->s9c1_avx2_batches;
                    }
                    for (uint32_t b = 0; b < batch; ++b) {
                        tag_sum = wrap_add_i64(tag_sum, eval_matched_mod_value(vals_stride16, q_idx[b], q_ids[b], mod_db));
                    }
                    pos += static_cast<int32_t>(batch);
                }
                dmg_mult = wrap_add_i64(dmg_mult, tag_sum);
            }
            if (p_arr58 != nullptr) {
                int32_t q_idx = -1;
                lookup_mods_batch_dispatch(mod_ids, mod_cnt, &extra_mod_id, 1u, &q_idx);
                extra_mod_val = eval_matched_mod_value(vals_stride16, q_idx, extra_mod_id, mod_db);
            }
        }
    }

    // 4. Inlined S9C4 check (0x0071e6a0)
    if (s9c4_eval_comp_tag_440b_fast(weapon_comp, nullptr) != 0u) {
        dmg_mult = wrap_add_i64(dmg_mult, m[8]);
    }

    // 5. Target-flag bitmask bonuses from [mults + 0x58] and [mults + 0x60]
    const uint32_t flags = static_cast<uint32_t>((packed_mod_flags >> 32) & 0xFFFFu);
    if (p_arr58 != nullptr) {
        dmg_mult = wrap_add_i64(dmg_mult, extra_mod_val);
        if ((flags & 0x0387u) != 0u) {
            if ((flags & 0x0001u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[0]);
            if ((flags & 0x0002u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[1]);
            if ((flags & 0x0200u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[2]);
            if ((flags & 0x0004u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[3]);
            if ((flags & 0x0080u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[4]);
            if ((flags & 0x0100u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr58[5]);
        }
    }
    if (p_arr60 != nullptr && (flags & 0x0078u) != 0u) {
        if ((flags & 0x0010u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr60[0]);
        if ((flags & 0x0008u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr60[1]);
        if ((flags & 0x0020u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr60[2]);
        if ((flags & 0x0040u) != 0u) dmg_mult = wrap_add_i64(dmg_mult, p_arr60[3]);
    }

    // 6. Scale min/max weapon damage (io_stats[0], io_stats[1]) by final dmg_mult
    io_stats[0] = s9c_fixed_mul_exact(io_stats[0], dmg_mult);
    io_stats[1] = s9c_fixed_mul_exact(io_stats[1], dmg_mult);
}

void __fastcall hk_s9c1_ship_apply_weapon_mods(
    void*       ship,
    int64_t*    io_stats,
    const void* mults,
    uint64_t    packed_mod_flags,
    const void* weapon_comp)
{
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c1_calls;

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c1_weapon_mods != nullptr) {
        int64_t ref_stats[7];
        std::memcpy(ref_stats, io_stats, sizeof(ref_stats));

        s9c1_exec_fast(ship, io_stats, mults, packed_mod_flags, weapon_comp, ts);

        ts->in_verify = true;
        g_s9c.orig_s9c1_weapon_mods(ship, ref_stats, mults, packed_mod_flags, weapon_comp);
        ts->in_verify = false;

        if (std::memcmp(io_stats, ref_stats, sizeof(ref_stats)) != 0) {
            for (size_t i = 0; i < 7u; ++i) {
                if (io_stats[i] != ref_stats[i]) {
                    report_verify_mismatch("S9C1_ShipApplyWeaponMods", ship, io_stats[i], ref_stats[i]);
                    break;
                }
            }
            std::memcpy(io_stats, ref_stats, sizeof(ref_stats));
        }
        return;
    }

    s9c1_exec_fast(ship, io_stats, mults, packed_mod_flags, weapon_comp, ts);
}

// ============================================================================
// Detour 2 (S9C2): CombatRules::CalcWeaponDamage (0x00bb4ef0..0x00bb5596)
// ============================================================================

S9cDamageResult* s9c2_exec_fast(
    S9cDamageResult*               out,
    const S9cTargetDefenseState*   target_def,
    const S9cResolvedWeaponStats*  wpn,
    const S9cDamageReduction*      dmg_red,
    uint8_t                        use_random_roll,
    S9cThreadState*                ts) noexcept
{
    // Preserve padding bytes +0x02..+0x07 identically to `mov word ptr [rcx], 1`
    out->b0         = 1u;
    out->b1         = 0u;
    out->hull_dmg   = 0;
    out->armor_dmg  = 0;
    out->shield_dmg = 0;
    out->rem_dmg    = 0;
    out->armor_raw  = 0;
    out->shield_raw = 0;

    int64_t raw_dmg = 0;
    if (use_random_roll != 0u) {
        ++ts->s9c2_rand_rolls;
        const int32_t rand_val = g_s9c.fn_crandom_draw_int
            ? g_s9c.fn_crandom_draw_int(g_s9c.va_combat_rules_str, 0x1db)
            : 0;
        raw_dmg = s9c_weapon_roll_dmg_exact(wpn->min_dmg, wpn->dmg_spread, rand_val);
    }

    // Immune / phase-out target check (0x00bb4f6e..0x00bb4f8c)
    if (wpn->special_obj != nullptr &&
        wpn->special_obj[0x229] == 0u &&
        wpn->special_obj[0x12d8] == 4u) {
        ++ts->s9c2_immune_skips;
        out->b1 = 1u;
        return out;
    }

    if (use_random_roll == 0u) {
        raw_dmg = s9c_weapon_avg_dmg_exact(wpn->min_dmg, wpn->dmg_spread);
    }

    // Percentage + flat damage reduction (0x00bb4f9c..0x00bb5063)
    const int64_t red_mult = wrap_sub_i64(s9c_rva::kS9cFixedScale, dmg_red->pct_red);
    int64_t rem = wrap_sub_i64(s9c_fixed_mul_exact(raw_dmg, red_mult), dmg_red->flat_red);
    if (rem <= 0) {
        ++ts->s9c2_zero_rem_shortckts;
        return out;
    }

    // Ship-size damage scaling (0x00bb5066..0x00bb51aa)
    if (wpn->size_damage_mult > 0) {
        int64_t sz_fac = target_def->size_factor;
        if (sz_fac < s9c_rva::kS9cFixedScale) {
            sz_fac = s9c_rva::kS9cFixedScale;
        } else if (g_s9c.p_max_size_dmg_factor != nullptr) {
            const int64_t max_sz = *g_s9c.p_max_size_dmg_factor;
            if (sz_fac > max_sz) {
                sz_fac = max_sz;
            }
        }
        const int64_t bonus = s9c_fixed_mul_exact(wpn->size_damage_mult, sz_fac);
        rem = s9c_fixed_mul_exact(rem, wrap_add_i64(bonus, s9c_rva::kS9cFixedScale));
        if (rem <= 0) {
            // Note: if rem < 0 due to negative max_sz overflow, check whether shield/armor could
            // flip sign before clamping to 0. For rem == 0, all downstream products are identically 0.
            if (rem == 0) {
                ++ts->s9c2_zero_rem_shortckts;
                return out;
            }
        }
    }

    // Shield layer (0x00bb51b6..0x00bb5312)
    int64_t shield_raw = 0;
    int64_t shield_dmg = 0;
    if (target_def->cur_shields > 0) {
        int64_t eff_spen = wrap_sub_i64(wpn->shield_pen, target_def->shield_hardening);
        if (eff_spen < 0) {
            eff_spen = 0;
        } else if (eff_spen > s9c_rva::kS9cFixedScale) {
            eff_spen = s9c_rva::kS9cFixedScale;
        }
        shield_raw = s9c_fixed_mul_exact(rem, s9c_rva::kS9cFixedScale - eff_spen);
        const int64_t absorbed = (shield_raw < target_def->cur_shields) ? shield_raw : target_def->cur_shields;
        rem        = wrap_sub_i64(rem, absorbed);
        shield_dmg = s9c_fixed_mul_exact(shield_raw, wpn->shield_mult);

        if (rem == 0) {
            ++ts->s9c2_zero_rem_shortckts;
            out->shield_dmg = (shield_dmg > 0) ? shield_dmg : 0;
            out->shield_raw = (shield_raw > 0) ? shield_raw : 0;
            return out;
        }
    }

    // Armor layer (0x00bb531c..0x00bb5479)
    int64_t armor_raw = 0;
    int64_t armor_dmg = 0;
    if (target_def->cur_armor > 0) {
        int64_t eff_apen = wrap_sub_i64(wpn->armor_pen, target_def->armor_hardening);
        if (eff_apen < 0) {
            eff_apen = 0;
        } else if (eff_apen > s9c_rva::kS9cFixedScale) {
            eff_apen = s9c_rva::kS9cFixedScale;
        }
        armor_raw = s9c_fixed_mul_exact(rem, s9c_rva::kS9cFixedScale - eff_apen);
        const int64_t absorbed = (armor_raw < target_def->cur_armor) ? armor_raw : target_def->cur_armor;
        rem       = wrap_sub_i64(rem, absorbed);
        armor_dmg = s9c_fixed_mul_exact(armor_raw, wpn->armor_mult);

        if (rem == 0) {
            ++ts->s9c2_zero_rem_shortckts;
            out->armor_dmg  = (armor_dmg  > 0) ? armor_dmg  : 0;
            out->shield_dmg = (shield_dmg > 0) ? shield_dmg : 0;
            out->armor_raw  = (armor_raw  > 0) ? armor_raw  : 0;
            out->shield_raw = (shield_raw > 0) ? shield_raw : 0;
            return out;
        }
    }

    // Hull layer & non-negative clamps (0x00bb5489..0x00bb5583)
    const int64_t hull_dmg = s9c_fixed_mul_exact(rem, wpn->hull_mult);

    out->hull_dmg   = (hull_dmg   > 0) ? hull_dmg   : 0;
    out->armor_dmg  = (armor_dmg  > 0) ? armor_dmg  : 0;
    out->shield_dmg = (shield_dmg > 0) ? shield_dmg : 0;
    out->rem_dmg    = (rem        > 0) ? rem        : 0;
    out->armor_raw  = (armor_raw  > 0) ? armor_raw  : 0;
    out->shield_raw = (shield_raw > 0) ? shield_raw : 0;
    return out;
}

S9cDamageResult* __fastcall hk_s9c2_combat_calc_weapon_damage(
    S9cDamageResult*               out,
    const S9cTargetDefenseState*   target_def,
    const S9cResolvedWeaponStats*  wpn,
    const S9cDamageReduction*      dmg_red,
    uint8_t                        use_random_roll)
{
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c2_calls;

    // Only shadow-verify deterministic (`use_random_roll == 0`) calls so live CRandom counter is never double-stepped!
    if (use_random_roll == 0u && claim_verify_ticket(ts) && g_s9c.orig_s9c2_calc_dmg != nullptr) {
        alignas(16) S9cDamageResult ref_out;
        std::memcpy(&ref_out, out, sizeof(ref_out));

        s9c2_exec_fast(out, target_def, wpn, dmg_red, 0u, ts);

        ts->in_verify = true;
        g_s9c.orig_s9c2_calc_dmg(&ref_out, target_def, wpn, dmg_red, 0u);
        ts->in_verify = false;

        if (std::memcmp(out, &ref_out, sizeof(ref_out)) != 0) {
            report_verify_mismatch("S9C2_CombatCalcWeaponDamage", wpn, out->hull_dmg, ref_out.hull_dmg);
            std::memcpy(out, &ref_out, sizeof(ref_out));
        }
        return out;
    }

    return s9c2_exec_fast(out, target_def, wpn, dmg_red, use_random_roll, ts);
}

// ============================================================================
// Detour 3 (S9C3): CWeaponComponent::IsTargetInRangeAndArc (0x0072aa90)
// ============================================================================

uint8_t s9c3_exec_fast(
    void*          weapon_comp,
    const int64_t* range_sq_minmax,
    const void*    target_coord,
    S9cThreadState* ts) noexcept
{
    const uint8_t* const cb = static_cast<const uint8_t*>(weapon_comp);
    const int64_t min_rsq = range_sq_minmax[0];
    const int64_t max_rsq = range_sq_minmax[1];

    const uint8_t* const parent60 = *reinterpret_cast<const uint8_t* const*>(cb + 0x60);
    const uint32_t ship_handle = *reinterpret_cast<const uint32_t*>(parent60 + 0x80);
    void* const ship = resolve_ship_from_pool_handle(ship_handle);

    // Devirtualize (ship + 0x20)->vt[+0x08] (0x001cad60: lea rax, [rcx + 0xa88]; ret)
    uint8_t* const sub20 = static_cast<uint8_t*>(ship) + 0x20;
    const uintptr_t* const vt20 = *reinterpret_cast<const uintptr_t* const*>(sub20);
    const uintptr_t fn_coord = vt20[1];
    const uint8_t* const ship_coord = (fn_coord == g_s9c.va_ship_get_coord && fn_coord != 0u)
        ? (sub20 + 0xa88)
        : reinterpret_cast<PtrVfn0Fn>(fn_coord)(sub20);

    const uint8_t* const tc = static_cast<const uint8_t*>(target_coord);
    const int64_t dy = wrap_sub_i64(*reinterpret_cast<const int64_t*>(tc + 0x10),
                                    *reinterpret_cast<const int64_t*>(ship_coord + 0x10));
    const int64_t dx = wrap_sub_i64(*reinterpret_cast<const int64_t*>(tc + 0x08),
                                    *reinterpret_cast<const int64_t*>(ship_coord + 0x08));

    // Exact match of 0x0072ab20..0x0072ab6b (`sil` underflow guard -> dist_sq = 0 when |dx|<0x2710 && |dy|<0x2710)
    const int64_t abs_dx = (dx < 0) ? wrap_sub_i64(0, dx) : dx;
    const int64_t abs_dy = (dy < 0) ? wrap_sub_i64(0, dy) : dy;
    const int64_t dist_sq = (abs_dx < 0x2710LL && abs_dy < 0x2710LL)
        ? 0LL
        : s9c_vec2_len_sq_exact(dx, dy);

    if (dist_sq < min_rsq || dist_sq > max_rsq) {
        ++ts->s9c3_out_of_range;
        return 0u;
    }

    // Fast-pass 360-degree turret weapons without calling 0x0072abb0!
    if (cb[0xc0] == 0u) {
        ++ts->s9c3_turret_fast_passes;
        return 1u;
    }
    const uint8_t* const tmpl = *reinterpret_cast<const uint8_t* const*>(cb + 0x50);
    if (*reinterpret_cast<const int64_t*>(tmpl + 0x11b8) <= 0) {
        ++ts->s9c3_turret_fast_passes;
        return 1u;
    }

    ++ts->s9c3_spinal_arc_calls;
    if (g_s9c.fn_check_firing_arc != nullptr) {
        return (g_s9c.fn_check_firing_arc(weapon_comp, target_coord) != 0u) ? 1u : 0u;
    }
    return 1u;
}

uint8_t __fastcall hk_s9c3_comp_is_target_in_range_arc(
    void*          weapon_comp,
    const int64_t* range_sq_minmax,
    const void*    target_coord)
{
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c3_calls;

    const uint8_t fast_res = s9c3_exec_fast(weapon_comp, range_sq_minmax, target_coord, ts);

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c3_range_arc != nullptr) {
        alignas(16) const int64_t aligned_rsq[2] = { range_sq_minmax[0], range_sq_minmax[1] };
        ts->in_verify = true;
        const uint8_t orig_res = g_s9c.orig_s9c3_range_arc(weapon_comp, aligned_rsq, target_coord);
        ts->in_verify = false;

        if (fast_res != orig_res) {
            report_verify_mismatch("S9C3_CompIsTargetInRangeArc", weapon_comp, fast_res, orig_res);
            return orig_res;
        }
    }
    return fast_res;
}

// ============================================================================
// Detour 4 (S9C4): CWeaponComponent::HasTag440bOrFlag (0x0071e6a0)
// ============================================================================

uint8_t __fastcall hk_s9c4_comp_has_tag_440b_or_flag(void* weapon_comp) {
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c4_calls;

    bool shortckt = false;
    const uint8_t fast_res = s9c4_eval_comp_tag_440b_fast(weapon_comp, &shortckt);
    if (shortckt) {
        ++ts->s9c4_flag_shortckts;
    }

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c4_comp_tag != nullptr) {
        ts->in_verify = true;
        const uint8_t orig_res = g_s9c.orig_s9c4_comp_tag(weapon_comp);
        ts->in_verify = false;

        if (fast_res != orig_res) {
            report_verify_mismatch("S9C4_CompHasTag440bOrFlag", weapon_comp, fast_res, orig_res);
            return orig_res;
        }
    }
    return fast_res;
}

// ============================================================================
// Detour 5 (S9C5): SWeaponDamageRange::GetAverageDamage (0x00730500)
// ============================================================================

int64_t* __fastcall hk_s9c5_comp_get_avg_damage(const int64_t* dmg_range, int64_t* out_val) {
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c5_calls;

    const int64_t fast_v = s9c_weapon_avg_dmg_exact(dmg_range[0], dmg_range[1]);
    *out_val = fast_v;

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c5_avg_dmg != nullptr) {
        int64_t ref_v = 0;
        ts->in_verify = true;
        g_s9c.orig_s9c5_avg_dmg(dmg_range, &ref_v);
        ts->in_verify = false;

        if (fast_v != ref_v) {
            report_verify_mismatch("S9C5_CompGetAvgDamage", dmg_range, fast_v, ref_v);
            *out_val = ref_v;
        }
    }
    return out_val;
}

// ============================================================================
// Detour 6 & 7 (S9C6 0x00dc46a0 + S9C7 0x00bb5ef0): Ship Combat Defense Stats
// ============================================================================

void s9c6_fill_defense_and_opt_71(
    void*    ship,
    int64_t* out_def5,
    bool     also_eval_71,
    int64_t* out_mod71_val) noexcept
{
    const uint8_t* const sb = static_cast<const uint8_t*>(ship);
    const uint8_t* const sec_tmpl = resolve_ship_section_template(ship);

    out_def5[0] = *reinterpret_cast<const int64_t*>(sb + 0xb08);
    out_def5[1] = *reinterpret_cast<const int64_t*>(sb + 0xb10);
    out_def5[2] = *reinterpret_cast<const int64_t*>(sec_tmpl + 0x6a8);
    out_def5[3] = 0;
    out_def5[4] = 0;

    const uint8_t* const mod_node = resolve_ship_mod_node(ship, nullptr);
    const int32_t  mod_cnt        = *reinterpret_cast<const int32_t*>(mod_node + 0x1c);
    const int32_t* mod_ids        = *reinterpret_cast<const int32_t* const*>(mod_node + 0x10);
    const uint8_t* vals_stride16  = *reinterpret_cast<const uint8_t* const*>(mod_node + 0x38);
    const uint8_t* mod_db         = g_s9c.p_modifier_db ? *g_s9c.p_modifier_db : nullptr;

    if (mod_cnt <= 0 || mod_ids == nullptr) {
        if (also_eval_71 && out_mod71_val != nullptr) {
            *out_mod71_val = 0;
        }
        return;
    }

    const uint32_t cls_idx = static_cast<uint32_t>(sb[0x980]);
    const uint8_t* const cls_tbl = g_s9c.p_ship_class_mod_tbl;
    const int32_t id_29c = cls_tbl
        ? *reinterpret_cast<const int32_t*>(cls_tbl + 0x29cu + cls_idx * 4u)
        : -1;
    const int32_t id_2d8 = cls_tbl
        ? *reinterpret_cast<const int32_t*>(cls_tbl + 0x2d8u + cls_idx * 4u)
        : -1;

    const int32_t mapped_2f = s9c_probe_section_mod_map_prehashed(sec_tmpl, 0x2fu, kFnvHashMod2f);
    const int32_t mapped_39 = s9c_probe_section_mod_map_prehashed(sec_tmpl, 0x39u, kFnvHashMod39);

    int32_t q_ids[8] = {
        0x2f,
        mapped_2f,
        id_29c,
        0x39,
        mapped_39,
        id_2d8,
        0x71,
        0
    };
    uint32_t q_cnt = 6u;
    if (also_eval_71) {
        q_ids[7] = s9c_probe_section_mod_map_prehashed(sec_tmpl, 0x71u, kFnvHashMod71);
        q_cnt = 8u;
    }

    int32_t q_idx[8];
    lookup_mods_batch_dispatch(mod_ids, mod_cnt, q_ids, q_cnt, q_idx);

    const int64_t v_2f     = eval_matched_mod_value(vals_stride16, q_idx[0], 0x2f,      mod_db);
    const int64_t v_map2f  = eval_matched_mod_value(vals_stride16, q_idx[1], mapped_2f, mod_db);
    const int64_t v_29c    = (cls_tbl != nullptr)
        ? eval_matched_mod_value(vals_stride16, q_idx[2], id_29c, mod_db)
        : 0;

    const int64_t v_39     = eval_matched_mod_value(vals_stride16, q_idx[3], 0x39,      mod_db);
    const int64_t v_map39  = eval_matched_mod_value(vals_stride16, q_idx[4], mapped_39, mod_db);
    const int64_t v_2d8    = (cls_tbl != nullptr)
        ? eval_matched_mod_value(vals_stride16, q_idx[5], id_2d8, mod_db)
        : 0;

    // 0x00dc4796..0x00dc47a7: out_def5[4] (+0x20) = (v_map2f + v_2f) + v_29c
    out_def5[4] = wrap_add_i64(wrap_add_i64(v_map2f, v_2f), v_29c);
    // 0x00dc4865..0x00dc4878: out_def5[3] (+0x18) = (v_map39 + v_39) + v_2d8
    out_def5[3] = wrap_add_i64(wrap_add_i64(v_map39, v_39), v_2d8);

    if (also_eval_71 && out_mod71_val != nullptr) {
        const int64_t v_71    = eval_matched_mod_value(vals_stride16, q_idx[6], 0x71,     mod_db);
        const int64_t v_map71 = eval_matched_mod_value(vals_stride16, q_idx[7], q_ids[7], mod_db);
        *out_mod71_val = wrap_add_i64(v_map71, v_71);
    }
}

int64_t* __fastcall hk_s9c6_ship_calc_defense_stats(void* ship, int64_t* out_def5) {
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c6_calls;

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c6_ship_def != nullptr) {
        int64_t ref_def[5] = {};
        s9c6_fill_defense_and_opt_71(ship, out_def5, false, nullptr);

        ts->in_verify = true;
        g_s9c.orig_s9c6_ship_def(ship, ref_def);
        ts->in_verify = false;

        if (std::memcmp(out_def5, ref_def, sizeof(ref_def)) != 0) {
            report_verify_mismatch("S9C6_ShipCalcDefenseStats", ship, out_def5[3], ref_def[3]);
            std::memcpy(out_def5, ref_def, sizeof(ref_def));
        }
        return out_def5;
    }

    s9c6_fill_defense_and_opt_71(ship, out_def5, false, nullptr);
    return out_def5;
}

void* s9c7_exec_fast(void* out_prof, void* ship, uint16_t arg2_u16, uint32_t arg3_u32) noexcept {
    uint8_t* const ob = static_cast<uint8_t*>(out_prof);
    int64_t mod71_val = 0;
    s9c6_fill_defense_and_opt_71(ship, reinterpret_cast<int64_t*>(ob), true, &mod71_val);

    // Call (ship + 0x20)->vt[+0x68](ship + 0x20, out_prof + 0x28, 0)
    uint8_t* const sub20 = static_cast<uint8_t*>(ship) + 0x20;
    const uintptr_t* const vt20 = *reinterpret_cast<const uintptr_t* const*>(sub20);
    reinterpret_cast<ShipCalcEvasionVfn>(vt20[0x68u / sizeof(uintptr_t)])(sub20, ob + 0x28, nullptr);

    const int64_t ship_f20 = *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(ship) + 0xf20);
    *reinterpret_cast<int64_t*>(ob + 0x30)  = wrap_add_i64(wrap_add_i64(ship_f20, s9c_rva::kS9cFixedScale), mod71_val);
    *reinterpret_cast<uint32_t*>(ob + 0x38) = arg3_u32;
    *reinterpret_cast<uint16_t*>(ob + 0x3c) = arg2_u16;
    return out_prof;
}

void* __fastcall hk_s9c7_combat_build_target_prof(
    void*    out_prof,
    void*    ship,
    uint16_t arg2_u16,
    uint32_t arg3_u32)
{
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c7_calls;

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c7_target_prof != nullptr) {
        alignas(16) uint8_t ref_prof[64];
        std::memcpy(ref_prof, out_prof, sizeof(ref_prof));

        s9c7_exec_fast(out_prof, ship, arg2_u16, arg3_u32);

        ts->in_verify = true;
        g_s9c.orig_s9c7_target_prof(ref_prof, ship, arg2_u16, arg3_u32);
        ts->in_verify = false;

        if (std::memcmp(out_prof, ref_prof, 0x3Eu) != 0) {
            report_verify_mismatch(
                "S9C7_CombatBuildTargetProf",
                ship,
                *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(out_prof) + 0x30),
                *reinterpret_cast<const int64_t*>(ref_prof + 0x30));
            std::memcpy(out_prof, ref_prof, sizeof(ref_prof));
        }
        return out_prof;
    }

    return s9c7_exec_fast(out_prof, ship, arg2_u16, arg3_u32);
}

// ============================================================================
// Detour 8 (S9C8): CShip::IsCombatTargetAlive (0x00dc9b50)
// ============================================================================

uint8_t __fastcall hk_s9c8_ship_is_target_alive(void* ship_iface20) {
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c8_calls;

    uint8_t* const p = static_cast<uint8_t*>(ship_iface20);
    uint8_t fast_res = 0u;
    if (*reinterpret_cast<const int64_t*>(p + 0xae0) > 0) {
        uint8_t* const sub20 = p + 0x20;
        const uintptr_t* const vt = *reinterpret_cast<const uintptr_t* const*>(sub20);
        const uintptr_t fn = vt[0x308u / sizeof(uintptr_t)];
        if (fn == g_s9c.va_ship_is_destroyed && fn != 0u) [[likely]] {
            ++ts->s9c8_devirt_hits;
            const uint32_t flags_4d0 = *reinterpret_cast<const uint32_t*>(sub20 + 0x4d0);
            fast_res = ((flags_4d0 & 0x8u) == 0u) ? 1u : 0u;
        } else {
            const uint8_t is_dead = reinterpret_cast<BoolVfn0Fn>(fn)(sub20);
            fast_res = (is_dead == 0u) ? 1u : 0u;
        }
    }

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c8_target_alive != nullptr) {
        ts->in_verify = true;
        const uint8_t orig_res = g_s9c.orig_s9c8_target_alive(ship_iface20);
        ts->in_verify = false;

        if (fast_res != orig_res) {
            report_verify_mismatch("S9C8_ShipIsTargetAlive", ship_iface20, fast_res, orig_res);
            return orig_res;
        }
    }
    return fast_res;
}

// ============================================================================
// Detour 9 (S9C9): CShipSectionTemplate::ApplySectionShipModMult (0x00e49cd0)
// ============================================================================

int64_t* s9c9_exec_fast(
    const void* section_tmpl,
    int64_t*    out_mult,
    int64_t*    io_val,
    const void* ship_mods,
    int32_t     base_mod_id,
    uint8_t     negate_mod) noexcept
{
    if (base_mod_id >= 0x7fffffff) {
        *out_mult = s9c_rva::kS9cFixedScale;
        return out_mult;
    }

    const uint8_t* const mod_db = g_s9c.p_modifier_db ? *g_s9c.p_modifier_db : nullptr;
    const int64_t min_floor = (mod_db != nullptr && base_mod_id >= 0)
        ? *reinterpret_cast<const int64_t*>(mod_db + static_cast<int64_t>(base_mod_id) * 0xb0LL + 0xa0LL)
        : INT64_MIN;

    const uint8_t* const mod_node = static_cast<const uint8_t*>(ship_mods);
    const int32_t  mod_cnt        = *reinterpret_cast<const int32_t*>(mod_node + 0x1c);
    const int32_t* mod_ids        = *reinterpret_cast<const int32_t* const*>(mod_node + 0x10);
    const uint8_t* vals_stride16  = *reinterpret_cast<const uint8_t* const*>(mod_node + 0x38);

    const int32_t mapped_id = s9c_probe_section_mod_map(section_tmpl, static_cast<uint32_t>(base_mod_id));

    int64_t mod_sum = 0;
    if (mod_cnt > 0 && mod_ids != nullptr) {
        const int32_t q_ids[2] = { base_mod_id, mapped_id };
        int32_t q_idx[2];
        lookup_mods_batch_dispatch(mod_ids, mod_cnt, q_ids, 2u, q_idx);
        const int64_t v_base   = eval_matched_mod_value(vals_stride16, q_idx[0], base_mod_id, mod_db);
        const int64_t v_mapped = eval_matched_mod_value(vals_stride16, q_idx[1], mapped_id,   mod_db);
        mod_sum = wrap_add_i64(v_mapped, v_base);
    }

    int64_t mult = (negate_mod != 0u)
        ? wrap_sub_i64(s9c_rva::kS9cFixedScale, mod_sum)
        : wrap_add_i64(mod_sum, s9c_rva::kS9cFixedScale);
    if (min_floor > mult) {
        mult = min_floor;
    }

    *io_val   = s9c_fixed_mul_exact(*io_val, mult);
    *out_mult = mult;
    return out_mult;
}

int64_t* __fastcall hk_s9c9_sec_tmpl_apply_mod_mult(
    const void* section_tmpl,
    int64_t*    out_mult,
    int64_t*    io_val,
    const void* ship_mods,
    int32_t     base_mod_id,
    uint8_t     negate_mod)
{
    S9cThreadState* const ts = get_s9c_thread_state();
    ++ts->s9c9_calls;

    if (claim_verify_ticket(ts) && g_s9c.orig_s9c9_sec_mod_mult != nullptr) {
        int64_t ref_io   = *io_val;
        int64_t ref_mult = 0;

        s9c9_exec_fast(section_tmpl, out_mult, io_val, ship_mods, base_mod_id, negate_mod);

        ts->in_verify = true;
        g_s9c.orig_s9c9_sec_mod_mult(section_tmpl, &ref_mult, &ref_io, ship_mods, base_mod_id, negate_mod);
        ts->in_verify = false;

        if (*out_mult != ref_mult || *io_val != ref_io) {
            report_verify_mismatch("S9C9_SecTmplApplyModMult", section_tmpl, *io_val, ref_io);
            *out_mult = ref_mult;
            *io_val   = ref_io;
        }
        return out_mult;
    }

    return s9c9_exec_fast(section_tmpl, out_mult, io_val, ship_mods, base_mod_id, negate_mod);
}

} // namespace

// ============================================================================
// Pure Mathematical, Robin-Hood & AVX2 Kernels
// ============================================================================

int64_t s9c_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    int64_t hi128 = 0;
    const int64_t lo128 = _mul128(a, b, &hi128);
    if (hi128 == (lo128 >> 63)) [[likely]] {
        return lo128 / s9c_rva::kS9cFixedScale;
    }
    const int64_t hi   = (a >= b) ? a : b;
    const int64_t lo   = (a >= b) ? b : a;
    const int64_t q    = hi / s9c_rva::kS9cFixedScale;
    const int64_t r    = hi - q * s9c_rva::kS9cFixedScale;
    const int64_t r_lo = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo));
    const int64_t q_lo = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(lo));
    return wrap_add_i64(r_lo / s9c_rva::kS9cFixedScale, q_lo);
}

int64_t s9c_weapon_avg_dmg_exact(int64_t min_dmg, int64_t dmg_spread) noexcept {
    return wrap_add_i64(min_dmg, dmg_spread / 2);
}

int64_t s9c_weapon_roll_dmg_exact(int64_t min_dmg, int64_t dmg_spread, int32_t rand_val) noexcept {
    if (dmg_spread == 0) {
        return min_dmg;
    }
    // Exact match of 0x00b2636d..0x00b263a0: `cdq; xor r8d, edx; sub r8d, edx` (wrapping i32 abs) % 1000
    const uint32_t sign_mask = static_cast<uint32_t>(rand_val >> 31);
    const int32_t  abs_wrap  = static_cast<int32_t>((static_cast<uint32_t>(rand_val) ^ sign_mask) - sign_mask);
    const int64_t  roll_pct  = static_cast<int64_t>(abs_wrap % 1000) * 100LL;
    return wrap_add_i64(min_dmg, s9c_fixed_mul_exact(roll_pct, dmg_spread));
}

int64_t s9c_vec2_len_sq_exact(int64_t dx, int64_t dy) noexcept {
    return wrap_add_i64(s9c_fixed_mul_exact(dx, dx), s9c_fixed_mul_exact(dy, dy));
}

uint32_t s9c_fnv1a_u32(uint32_t key) noexcept {
    return fnv1a_u32_const(key);
}

int32_t s9c_probe_section_mod_map_prehashed(
    const void* section_tmpl,
    uint32_t    base_mod_id,
    uint32_t    fnv_hash) noexcept
{
    if (section_tmpl == nullptr) {
        return s9c_rva::kS9cUnmappedSectionModId;
    }
    const uint8_t* const tb      = static_cast<const uint8_t*>(section_tmpl);
    const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(tb + 0xaa8);
    if (buckets == nullptr) {
        return s9c_rva::kS9cUnmappedSectionModId;
    }
    const int32_t mask     = *reinterpret_cast<const int32_t*>(tb + 0xab4);
    const uint8_t max_psl  = tb[0xab8];
    const int64_t end_idx  = static_cast<int64_t>(static_cast<int32_t>(
        static_cast<uint32_t>(mask) + static_cast<uint32_t>(max_psl))) + 1LL;
    const uint8_t* const end_ptr = buckets + end_idx * 12LL;

    const int64_t start_idx = static_cast<int64_t>(mask) &
                              static_cast<int64_t>(static_cast<int32_t>(fnv_hash));
    const uint8_t* cur = buckets + start_idx * 12LL;
    uint8_t psl = 1u;
    if (cur[0] >= psl) {
        for (;;) {
            if (*reinterpret_cast<const uint32_t*>(cur + 4) == base_mod_id) {
                return (cur == end_ptr)
                    ? s9c_rva::kS9cUnmappedSectionModId
                    : *reinterpret_cast<const int32_t*>(cur + 8);
            }
            cur += 12;
            ++psl;
            if (psl > cur[0]) {
                break;
            }
        }
    }
    return s9c_rva::kS9cUnmappedSectionModId;
}

int32_t s9c_probe_section_mod_map(const void* section_tmpl, uint32_t base_mod_id) noexcept {
    return s9c_probe_section_mod_map_prehashed(section_tmpl, base_mod_id, fnv1a_u32_const(base_mod_id));
}

void s9c_lookup_mods_batch_scalar(
    const int32_t* ids,
    int32_t        mod_count,
    const int32_t* query_ids,
    uint32_t       query_count,
    int32_t*       out_indices) noexcept
{
    if (query_count == 0u || query_count > 8u || out_indices == nullptr) {
        return;
    }
    for (uint32_t k = 0; k < query_count; ++k) {
        out_indices[k] = -1;
    }
    if (ids == nullptr || query_ids == nullptr || mod_count <= 0) {
        return;
    }

    uint32_t rem_mask = (1u << query_count) - 1u;
    for (int32_t i = 0; i < mod_count; ++i) {
        const int32_t cur = ids[i];
        uint32_t m = rem_mask;
        while (m != 0u) {
            unsigned long k = 0;
            _BitScanForward(&k, m);
            m &= (m - 1u);
            if (cur == query_ids[k]) {
                out_indices[k] = i;
                rem_mask &= ~(1u << k);
            }
        }
        if (rem_mask == 0u) {
            return;
        }
    }
}

void s9c_lookup_mods_batch_avx2(
    const int32_t* ids,
    int32_t        mod_count,
    const int32_t* query_ids,
    uint32_t       query_count,
    int32_t*       out_indices) noexcept
{
    if (query_count == 0u || query_count > 8u || out_indices == nullptr) {
        return;
    }
    for (uint32_t k = 0; k < query_count; ++k) {
        out_indices[k] = -1;
    }
    if (ids == nullptr || query_ids == nullptr || mod_count <= 0) {
        return;
    }

    uint32_t rem_mask = (1u << query_count) - 1u;
    int32_t i = 0;

    if (mod_count >= 8) {
        __m256i vq[8];
        for (uint32_t k = 0; k < query_count; ++k) {
            vq[k] = _mm256_set1_epi32(query_ids[k]);
        }

        for (; i + 8 <= mod_count; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            __m256i any = _mm256_setzero_si256();
            __m256i cmp[8];

            uint32_t m = rem_mask;
            while (m != 0u) {
                unsigned long k = 0;
                _BitScanForward(&k, m);
                m &= (m - 1u);
                cmp[k] = _mm256_cmpeq_epi32(v, vq[k]);
                any    = _mm256_or_si256(any, cmp[k]);
            }

            if (!_mm256_testz_si256(any, any)) {
                uint32_t m2 = rem_mask;
                while (m2 != 0u) {
                    unsigned long k = 0;
                    _BitScanForward(&k, m2);
                    m2 &= (m2 - 1u);
                    const int lane_mask = _mm256_movemask_ps(_mm256_castsi256_ps(cmp[k]));
                    if (lane_mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(lane_mask));
                        out_indices[k] = i + static_cast<int32_t>(lane);
                        rem_mask &= ~(1u << k);
                    }
                }
                if (rem_mask == 0u) {
                    return;
                }
            }
        }
    }

    // Scalar tail for remaining 0..7 modifier IDs
    for (; i < mod_count && rem_mask != 0u; ++i) {
        const int32_t cur = ids[i];
        uint32_t m = rem_mask;
        while (m != 0u) {
            unsigned long k = 0;
            _BitScanForward(&k, m);
            m &= (m - 1u);
            if (cur == query_ids[k]) {
                out_indices[k] = i;
                rem_mask &= ~(1u << k);
            }
        }
    }
}

uint64_t parse_s9c_verify_limit(const wchar_t* value) noexcept {
    if (value == nullptr) return 0u;
    while (*value == L' ' || *value == L'\t') {
        ++value;
    }
    if (*value == L'\0') return 0u;
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 ||
        _wcsicmp(value, L"off") == 0 || _wcsicmp(value, L"no") == 0) {
        return 0u;
    }
    if (_wcsicmp(value, L"all") == 0) {
        return UINT64_MAX;
    }
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 || _wcsicmp(value, L"yes") == 0) {
        return s9c_rva::kS9cDefaultVerifyBudget;
    }
    wchar_t* endp = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) return 0u;
    return static_cast<uint64_t>(parsed);
}

void configure_s9c_test_mock_env(const S9cTestMockEnv* env) noexcept {
    if (env == nullptr) {
        bind_default_exe_pointers(g_s9c.exe_base);
        return;
    }
    g_s9c.p_modifier_db         = env->p_modifier_db;
    g_s9c.p_ship_class_mod_tbl  = env->p_ship_class_mod_tbl;
    g_s9c.p_ship_pool           = env->p_ship_pool;
    g_s9c.p_null_ship           = env->p_null_ship;
    g_s9c.p_max_size_dmg_factor = env->p_max_size_dmg_factor;

    g_s9c.va_ret_false          = env->va_ret_false;
    g_s9c.va_ret_true           = env->va_ret_true;
    g_s9c.va_ship_get_coord     = env->va_ship_get_coord;
    g_s9c.va_ship_get_mod_node  = env->va_ship_get_mod_node;
    g_s9c.va_ship_is_destroyed  = env->va_ship_is_destroyed;
    g_s9c.va_combat_rules_str   = env->va_combat_rules_str;

    g_s9c.fn_check_firing_arc   = reinterpret_cast<CompCheckArcFn>(env->fn_check_firing_arc);
    g_s9c.fn_crandom_draw_int   = reinterpret_cast<CRandomDrawIntFn>(env->fn_crandom_draw_int);
}

// ============================================================================
// Verify Table, Telemetry Aggregation & Module Lifecycle
// ============================================================================

size_t get_s9c_ship_dmgmath_verify_table(const S9cShipDmgMathVerifyEntry** out_entries) noexcept {
    if (out_entries != nullptr) {
        *out_entries = kS9cVerifyTable;
    }
    return sizeof(kS9cVerifyTable) / sizeof(kS9cVerifyTable[0]);
}

S9cShipDmgMathStatsSnapshot get_s9c_ship_dmgmath_stats() noexcept {
    S9cShipDmgMathStatsSnapshot snap{};
    snap.enabled           = g_s9c.enabled;
    snap.installed         = g_s9c.installed;
    snap.has_avx2          = g_s9c.has_avx2;
    snap.fast_teb_tls      = g_s9c.fast_teb_tls;
    snap.hooks_ok          = g_s9c.hooks_ok;
    snap.hooks_failed      = g_s9c.hooks_failed;
    snap.verify_limit      = g_s9c.verify_limit;
    snap.verify_checks     = g_s9c.verify_checks.load(std::memory_order_relaxed);
    snap.verify_mismatches = g_s9c.verify_mismatches.load(std::memory_order_relaxed);

    auto accumulate = [&](const S9cThreadState& s) noexcept {
        snap.s9c1_calls              += s.s9c1_calls;
        snap.s9c1_devirt_hits        += s.s9c1_devirt_hits;
        snap.s9c1_avx2_batches       += s.s9c1_avx2_batches;
        snap.s9c2_calls              += s.s9c2_calls;
        snap.s9c2_immune_skips       += s.s9c2_immune_skips;
        snap.s9c2_zero_rem_shortckts += s.s9c2_zero_rem_shortckts;
        snap.s9c2_rand_rolls         += s.s9c2_rand_rolls;
        snap.s9c3_calls              += s.s9c3_calls;
        snap.s9c3_out_of_range       += s.s9c3_out_of_range;
        snap.s9c3_turret_fast_passes += s.s9c3_turret_fast_passes;
        snap.s9c3_spinal_arc_calls   += s.s9c3_spinal_arc_calls;
        snap.s9c4_calls              += s.s9c4_calls;
        snap.s9c4_flag_shortckts     += s.s9c4_flag_shortckts;
        snap.s9c5_calls              += s.s9c5_calls;
        snap.s9c6_calls              += s.s9c6_calls;
        snap.s9c7_calls              += s.s9c7_calls;
        snap.s9c9_calls              += s.s9c9_calls;
        snap.s9c8_calls              += s.s9c8_calls;
        snap.s9c8_devirt_hits        += s.s9c8_devirt_hits;
        snap.verify_checks           += s.verify_checks_unlimited;
    };

    if (g_s9c.threads != nullptr) {
        const LONG n = g_s9c.thread_count;
        const uint32_t bound = (n <= 0)
            ? 0u
            : (static_cast<uint32_t>(n) < kMaxS9cThreads ? static_cast<uint32_t>(n) : kMaxS9cThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            accumulate(g_s9c.threads[i]);
        }
    }
    accumulate(g_s9c.fallback_tls);
    return snap;
}

void reset_s9c_ship_dmgmath_stats() noexcept {
    auto clear_slot = [](S9cThreadState& s) noexcept {
        s.s9c1_calls              = 0;
        s.s9c1_devirt_hits        = 0;
        s.s9c1_avx2_batches       = 0;
        s.s9c2_calls              = 0;
        s.s9c2_immune_skips       = 0;
        s.s9c2_zero_rem_shortckts = 0;
        s.s9c2_rand_rolls         = 0;
        s.s9c3_calls              = 0;
        s.s9c3_out_of_range       = 0;
        s.s9c3_turret_fast_passes = 0;
        s.s9c3_spinal_arc_calls   = 0;
        s.s9c4_calls              = 0;
        s.s9c4_flag_shortckts     = 0;
        s.s9c5_calls              = 0;
        s.s9c6_calls              = 0;
        s.s9c7_calls              = 0;
        s.s9c9_calls              = 0;
        s.s9c8_calls              = 0;
        s.s9c8_devirt_hits        = 0;
        s.verify_checks_unlimited = 0;
    };

    if (g_s9c.threads != nullptr) {
        const LONG n = g_s9c.thread_count;
        const uint32_t bound = (n <= 0)
            ? 0u
            : (static_cast<uint32_t>(n) < kMaxS9cThreads ? static_cast<uint32_t>(n) : kMaxS9cThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            clear_slot(g_s9c.threads[i]);
        }
    }
    clear_slot(g_s9c.fallback_tls);
    g_s9c.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9c.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9c.verify_logs_emitted.store(0u, std::memory_order_relaxed);
}

OptModuleResult init_s9c_ship_dmgmath(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s9c_ship_dmgmath";

    g_s9c.log_fn   = ctx.log_fn;
    g_s9c.exe_base = ctx.exe_base;
    g_s9c.has_avx2 = detect_cpu_avx2();

    const bool sub_enabled = mts_env_bool(L"MTS_OPT_S9C_SHIP_DMGMATH", true);
    if (!sub_enabled) {
        g_s9c.enabled   = false;
        g_s9c.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S9C_SHIP_DMGMATH=0)");
        return res;
    }

    res.enabled            = true;
    g_s9c.enabled          = true;
    g_s9c.opt_weapon_mods  = mts_env_bool(L"MTS_OPT_S9C_WEAPON_MODS",  true);
    g_s9c.opt_combat_rules = mts_env_bool(L"MTS_OPT_S9C_COMBAT_RULES", true);
    g_s9c.opt_range_check  = mts_env_bool(L"MTS_OPT_S9C_RANGE_CHECK",  true);
    g_s9c.opt_comp_tag     = mts_env_bool(L"MTS_OPT_S9C_COMP_TAG",     true);
    g_s9c.opt_avg_dmg      = mts_env_bool(L"MTS_OPT_S9C_AVG_DMG",      true);
    g_s9c.opt_ship_defense = mts_env_bool(L"MTS_OPT_S9C_SHIP_DEFENSE", true);
    g_s9c.opt_target_alive = mts_env_bool(L"MTS_OPT_S9C_TARGET_ALIVE", true);

    wchar_t verify_buf[64] = {};
    DWORD vlen = GetEnvironmentVariableW(L"MTS_S9_COMBAT_VERIFY", verify_buf, 64u);
    g_s9c.verify_limit = (vlen > 0u && vlen < 64u) ? parse_s9c_verify_limit(verify_buf) : 0u;
    g_s9c.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9c.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9c.verify_logs_emitted.store(0u, std::memory_order_relaxed);

    bind_default_exe_pointers(ctx.exe_base);

    if (g_s9c.threads == nullptr) {
        g_s9c.threads = static_cast<S9cThreadState*>(
            _aligned_malloc(sizeof(S9cThreadState) * kMaxS9cThreads, 64u));
        if (g_s9c.threads != nullptr) {
            std::memset(g_s9c.threads, 0, sizeof(S9cThreadState) * kMaxS9cThreads);
        }
    }
    g_s9c.thread_count = 0;
    g_s9c.fallback_tls = S9cThreadState{};

    if (g_s9c.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s9c.tls_idx      = TlsAlloc();
        g_s9c.fast_teb_tls = probe_fast_teb_tls(g_s9c.tls_idx);
    }

    if (ctx.exe_base == 0u) {
        std::snprintf(res.summary, sizeof(res.summary), "skipped (exe_base == 0)");
        return res;
    }

    const HookTxMark tx = mts_hook_tx_begin();

    auto install_hook = [&](const char*    name,
                            uint32_t       rva,
                            void*          detour_fn,
                            void**         out_orig,
                            const uint8_t* sig,
                            size_t         sig_len)
    {
        if (mts_install_detour(name, ctx.exe_base + rva, detour_fn, out_orig, sig, sig_len)) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    };

    if (g_s9c.opt_weapon_mods) {
        install_hook(
            "S9C1_ShipApplyWeaponMods",
            s9c_rva::kS9cShipApplyWeaponMods,
            reinterpret_cast<void*>(&hk_s9c1_ship_apply_weapon_mods),
            reinterpret_cast<void**>(&g_s9c.orig_s9c1_weapon_mods),
            kSigS9cShipApplyWeaponMods,
            sizeof(kSigS9cShipApplyWeaponMods));
    }
    if (g_s9c.opt_combat_rules) {
        install_hook(
            "S9C2_CombatCalcWeaponDamage",
            s9c_rva::kS9cCombatCalcWeaponDamage,
            reinterpret_cast<void*>(&hk_s9c2_combat_calc_weapon_damage),
            reinterpret_cast<void**>(&g_s9c.orig_s9c2_calc_dmg),
            kSigS9cCombatCalcWeaponDamage,
            sizeof(kSigS9cCombatCalcWeaponDamage));
    }
    if (g_s9c.opt_range_check) {
        install_hook(
            "S9C3_CompIsTargetInRangeArc",
            s9c_rva::kS9cCompIsTargetInRangeArc,
            reinterpret_cast<void*>(&hk_s9c3_comp_is_target_in_range_arc),
            reinterpret_cast<void**>(&g_s9c.orig_s9c3_range_arc),
            kSigS9cCompIsTargetInRangeArc,
            sizeof(kSigS9cCompIsTargetInRangeArc));
    }
    if (g_s9c.opt_comp_tag) {
        install_hook(
            "S9C4_CompHasTag440bOrFlag",
            s9c_rva::kS9cCompHasTag440bOrFlag,
            reinterpret_cast<void*>(&hk_s9c4_comp_has_tag_440b_or_flag),
            reinterpret_cast<void**>(&g_s9c.orig_s9c4_comp_tag),
            kSigS9cCompHasTag440bOrFlag,
            sizeof(kSigS9cCompHasTag440bOrFlag));
    }
    if (g_s9c.opt_avg_dmg) {
        install_hook(
            "S9C5_CompGetAvgDamage",
            s9c_rva::kS9cCompGetAvgDamage,
            reinterpret_cast<void*>(&hk_s9c5_comp_get_avg_damage),
            reinterpret_cast<void**>(&g_s9c.orig_s9c5_avg_dmg),
            kSigS9cCompGetAvgDamage,
            sizeof(kSigS9cCompGetAvgDamage));
    }
    if (g_s9c.opt_ship_defense) {
        install_hook(
            "S9C6_ShipCalcDefenseStats",
            s9c_rva::kS9cShipCalcDefenseStats,
            reinterpret_cast<void*>(&hk_s9c6_ship_calc_defense_stats),
            reinterpret_cast<void**>(&g_s9c.orig_s9c6_ship_def),
            kSigS9cShipCalcDefenseStats,
            sizeof(kSigS9cShipCalcDefenseStats));
        install_hook(
            "S9C7_CombatBuildTargetProf",
            s9c_rva::kS9cCombatBuildTargetProf,
            reinterpret_cast<void*>(&hk_s9c7_combat_build_target_prof),
            reinterpret_cast<void**>(&g_s9c.orig_s9c7_target_prof),
            kSigS9cCombatBuildTargetProf,
            sizeof(kSigS9cCombatBuildTargetProf));
        install_hook(
            "S9C9_SecTmplApplyModMult",
            s9c_rva::kS9cSecTmplApplyModMult,
            reinterpret_cast<void*>(&hk_s9c9_sec_tmpl_apply_mod_mult),
            reinterpret_cast<void**>(&g_s9c.orig_s9c9_sec_mod_mult),
            kSigS9cSecTmplApplyModMult,
            sizeof(kSigS9cSecTmplApplyModMult));
    }
    if (g_s9c.opt_target_alive) {
        install_hook(
            "S9C8_ShipIsTargetAlive",
            s9c_rva::kS9cShipIsTargetAlive,
            reinterpret_cast<void*>(&hk_s9c8_ship_is_target_alive),
            reinterpret_cast<void**>(&g_s9c.orig_s9c8_target_alive),
            kSigS9cShipIsTargetAlive,
            sizeof(kSigS9cShipIsTargetAlive));
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s9c.orig_s9c1_weapon_mods = nullptr;
        g_s9c.orig_s9c2_calc_dmg    = nullptr;
        g_s9c.orig_s9c3_range_arc   = nullptr;
        g_s9c.orig_s9c4_comp_tag    = nullptr;
        g_s9c.orig_s9c5_avg_dmg     = nullptr;
        g_s9c.orig_s9c6_ship_def    = nullptr;
        g_s9c.orig_s9c7_target_prof = nullptr;
        g_s9c.orig_s9c8_target_alive= nullptr;
        g_s9c.orig_s9c9_sec_mod_mult= nullptr;
        g_s9c.opt_weapon_mods       = false;
        g_s9c.opt_combat_rules      = false;
        g_s9c.opt_range_check       = false;
        g_s9c.opt_comp_tag          = false;
        g_s9c.opt_avg_dmg           = false;
        g_s9c.opt_ship_defense      = false;
        g_s9c.opt_target_alive      = false;
        res.hooks_ok                = 0u;
    }

    res.installed      = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_s9c.installed    = res.installed;
    g_s9c.hooks_ok     = res.hooks_ok;
    g_s9c.hooks_failed = res.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "hooks=%u/%u avx2=%u teb_tls=%u verify=%s",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        g_s9c.has_avx2 ? 1u : 0u,
        g_s9c.fast_teb_tls ? 1u : 0u,
        g_s9c.verify_limit > 0u ? "on" : "off");

    s9c_logf("[opt_s9c_ship_dmgmath] %s\n", res.summary);
    return res;
}

void shutdown_s9c_ship_dmgmath(bool process_terminating) {
    if (!g_s9c.enabled) return;

    if (!process_terminating) {
        if (g_s9c.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s9c.tls_idx);
            g_s9c.tls_idx      = TLS_OUT_OF_INDEXES;
            g_s9c.fast_teb_tls = false;
        }
        if (g_s9c.threads != nullptr) {
            _aligned_free(g_s9c.threads);
            g_s9c.threads = nullptr;
        }
        g_s9c.thread_count = 0;
    }

    g_s9c.enabled   = false;
    g_s9c.installed = false;
}

void append_s9c_ship_dmgmath_json(char* buf, size_t buf_cap, size_t* pos) {
    const S9cShipDmgMathStatsSnapshot s = get_s9c_ship_dmgmath_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"has_avx2\": %s, "
        "\"fast_teb_tls\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"s9c1_calls\": %llu, "
        "\"s9c1_devirt_hits\": %llu, "
        "\"s9c1_avx2_batches\": %llu, "
        "\"s9c2_calls\": %llu, "
        "\"s9c2_immune_skips\": %llu, "
        "\"s9c2_zero_rem_shortckts\": %llu, "
        "\"s9c2_rand_rolls\": %llu, "
        "\"s9c3_calls\": %llu, "
        "\"s9c3_out_of_range\": %llu, "
        "\"s9c3_turret_fast_passes\": %llu, "
        "\"s9c3_spinal_arc_calls\": %llu, "
        "\"s9c4_calls\": %llu, "
        "\"s9c4_flag_shortckts\": %llu, "
        "\"s9c5_calls\": %llu, "
        "\"s9c6_calls\": %llu, "
        "\"s9c7_calls\": %llu, "
        "\"s9c8_calls\": %llu, "
        "\"s9c8_devirt_hits\": %llu, "
        "\"s9c9_calls\": %llu, "
        "\"verify_enabled\": %s, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.has_avx2 ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.s9c1_calls),
        static_cast<unsigned long long>(s.s9c1_devirt_hits),
        static_cast<unsigned long long>(s.s9c1_avx2_batches),
        static_cast<unsigned long long>(s.s9c2_calls),
        static_cast<unsigned long long>(s.s9c2_immune_skips),
        static_cast<unsigned long long>(s.s9c2_zero_rem_shortckts),
        static_cast<unsigned long long>(s.s9c2_rand_rolls),
        static_cast<unsigned long long>(s.s9c3_calls),
        static_cast<unsigned long long>(s.s9c3_out_of_range),
        static_cast<unsigned long long>(s.s9c3_turret_fast_passes),
        static_cast<unsigned long long>(s.s9c3_spinal_arc_calls),
        static_cast<unsigned long long>(s.s9c4_calls),
        static_cast<unsigned long long>(s.s9c4_flag_shortckts),
        static_cast<unsigned long long>(s.s9c5_calls),
        static_cast<unsigned long long>(s.s9c6_calls),
        static_cast<unsigned long long>(s.s9c7_calls),
        static_cast<unsigned long long>(s.s9c8_calls),
        static_cast<unsigned long long>(s.s9c8_devirt_hits),
        static_cast<unsigned long long>(s.s9c9_calls),
        s.verify_limit > 0u ? "true" : "false",
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::s9
