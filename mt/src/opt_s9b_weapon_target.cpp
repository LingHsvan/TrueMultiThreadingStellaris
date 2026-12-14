#include "opt_s9b_weapon_target.h"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <new>
#include <xmmintrin.h>

namespace mts::s9 {

namespace {

// ============================================================================
// Audited 12-Byte Machine-Code Signatures (Stellaris v4.6.2, 0x6b12a621)
// Verified via `.github/Scripts/inspect_rva.py --target 4.6.2`
// ============================================================================

constexpr uint8_t kSigS9bSelectWeaponTarget[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigS9bEvalWeaponTargetScore[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigS9bSelectPdTarget[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89
};
constexpr uint8_t kSigS9bPopulateTargetCache[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};

constexpr VerifyEntry kS9bVerifyTable[] = {
    {
        "S9B1_SelectWeaponTarget",
        s9b_rva::kS9bSelectWeaponTarget,
        kSigS9bSelectWeaponTarget,
        sizeof(kSigS9bSelectWeaponTarget),
        false
    },
    {
        "S9B2_EvalWeaponTargetScore",
        s9b_rva::kS9bEvalWeaponTargetScore,
        kSigS9bEvalWeaponTargetScore,
        sizeof(kSigS9bEvalWeaponTargetScore),
        false
    },
    {
        "S9B3_SelectPdTarget",
        s9b_rva::kS9bSelectPdTarget,
        kSigS9bSelectPdTarget,
        sizeof(kSigS9bSelectPdTarget),
        false
    },
    {
        "S9B4_PopulateTargetCache",
        s9b_rva::kS9bPopulateTargetCache,
        kSigS9bPopulateTargetCache,
        sizeof(kSigS9bPopulateTargetCache),
        false
    },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================

using SelectWeaponTargetFn = S9bCombatTarget* (__fastcall*)(
    const void* prev_holder, S9bCombatTarget* out_tgt, void* weapon,
    const void* wctx, const S9bTargetListView* view);
using EvalWeaponTargetScoreFn = int64_t* (__fastcall*)(
    int64_t* out_score, void* weapon, const void* wctx,
    const void* info64, const void* attr64);
using SelectPdTargetFn = S9bCombatTarget* (__fastcall*)(
    S9bCombatTarget* out_tgt, const void* fleet, const void* att_coord,
    const void* allowed_types_arr);
using PopulateTargetCacheFn = void (__fastcall*)(
    const void* ctx_ptr_ptr, void* unused_rdx, const int32_t* idx_ptr);

using CalcWeaponRangeSqFn = int64_t* (__fastcall*)(
    int64_t* out_pair, const void* ship, const void* weapon);
using CheckFocusRangeFn = uint8_t (__fastcall*)(
    const void* weapon, const void* ship, const void* tgt_coord);
using ResolveTargetObjFn = void* (__fastcall*)(
    int32_t type, uint32_t handle);
using GetWeaponCurTargetFn = void* (__fastcall*)(
    const void* weapon);
using ShipGetFleetFn = void* (__fastcall*)(
    const void* ship);
using ApplyShipWeaponModsFn = void (__fastcall*)(
    const void* ship, S9bModifiedWeaponStats* io_stats, const void* wctx,
    uint64_t mod_and_flags, const void* tmpl);
using FillTargetAttrFn = void* (__fastcall*)(
    void* out_attr, const void* ship, uint16_t flags, int32_t vs_mod_id);
using FixedAtan2Fn = int64_t* (__fastcall*)(
    int64_t* out, const int64_t* y, const int64_t* x);

using VfnBoolFn      = uint8_t        (__fastcall*)(const void* self);
using VfnGetCoordFn  = const uint8_t* (__fastcall*)(const void* self);
using VfnGetAngleFn  = const int64_t* (__fastcall*)(const void* self);
using VfnGetSecArrFn = const uint8_t* (__fastcall*)(const void* self);

inline uint8_t call_vfn_bool(const void* obj, size_t byte_off) noexcept {
    const uintptr_t* const vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
    const auto fn = reinterpret_cast<VfnBoolFn>(vptr[byte_off / sizeof(uintptr_t)]);
    return fn(obj);
}

inline const uint8_t* call_vfn_coord(const void* obj, size_t byte_off) noexcept {
    const uintptr_t* const vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
    const auto fn = reinterpret_cast<VfnGetCoordFn>(vptr[byte_off / sizeof(uintptr_t)]);
    return fn(obj);
}

inline const int64_t* call_vfn_angle(const void* obj, size_t byte_off) noexcept {
    const uintptr_t* const vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
    const auto fn = reinterpret_cast<VfnGetAngleFn>(vptr[byte_off / sizeof(uintptr_t)]);
    return fn(obj);
}

inline const uint8_t* call_vfn_sec_arr(const void* obj, size_t byte_off) noexcept {
    const uintptr_t* const vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
    const auto fn = reinterpret_cast<VfnGetSecArrFn>(vptr[byte_off / sizeof(uintptr_t)]);
    return fn(obj);
}

// ============================================================================
// Per-Thread Lazy L2-Resident `TargetListHotSlice` & Caches (Issue #11 Safe)
// ============================================================================
// Zero static `thread_local` arrays: uses dynamic `TlsAlloc()` + Win64 TEB
// `TlsSlots` (`0` bytes in PE `.tls`) and demand-committed `VirtualAlloc`
// slices only when combat target selection actually executes.

constexpr size_t   kTebTlsSlotsOffset   = 0x1480u;
constexpr uint32_t kHotSliceLruWays     = 4u;
constexpr uint32_t kInitialHotSliceCap  = 1024u;
constexpr uint32_t kWpnProfileCacheWays = 4u;
constexpr uint32_t kInitialPdHotCap     = 256u;

struct S9bPrecomputedWpnProfile {
    uint64_t key_mod_flags      = UINT64_MAX;
    bool     valid              = false;
    bool     is_type4_zero_dmg  = false;
    int64_t  initial_rem_dmg    = 0; // max(0, fixed_mul(avg_dmg, 100000))
    int64_t  hull_mult          = 0;
    int64_t  armor_mult         = 0;
    int64_t  shield_mult        = 0;
    int64_t  armor_pen          = 0;
    int64_t  shield_pen         = 0;
    int64_t  size_damage_factor = 0;
};

struct S9bWpnSharedInvariantCache {
    uint64_t                 epoch           = 0;
    const void*              attacker_ship   = nullptr;
    const void*              wctx            = nullptr;
    const void*              tmpl            = nullptr;
    uint32_t                 wpn_ship_handle = 0xFFFFFFFFu;
    bool                     range_valid     = false;
    bool                     att_pos_valid   = false;
    bool                     att_ang_valid   = false;
    int64_t                  min_range_sq    = 0;
    int64_t                  max_range_sq    = 0;
    int64_t                  att_x           = 0;
    int64_t                  att_y           = 0;
    int64_t                  att_heading     = 0;
    uint32_t                 profile_count   = 0;
    uint32_t                 profile_Victim  = 0;
    S9bPrecomputedWpnProfile profiles[kWpnProfileCacheWays]{};
};

struct S9bSameWeaponResultCache {
    bool        valid               = false;
    uint64_t    epoch               = 0;
    const void* attacker_ship       = nullptr;
    const void* attacker_fleet      = nullptr;
    const void* wctx                = nullptr;
    const void* tmpl                = nullptr;
    const void* idx_begin           = nullptr;
    const void* idx_end             = nullptr;
    const void* info_begin          = nullptr;
    const void* attr_begin          = nullptr;
    uint32_t    wpn_ship_handle     = 0xFFFFFFFFu;
    int32_t     focus_type          = 3;
    uint32_t    focus_handle        = 0xFFFFFFFFu;
    uint32_t    ship_flags_510      = 0;
    bool        has_arc             = false;
    int64_t     section_heading_off = 0;
    bool        has_sticky          = false;
    const void* sticky_target_obj   = nullptr;
    int32_t     targeting_mode      = 0;
    int32_t     result_type         = 3;
    uint32_t    result_handle       = 0xFFFFFFFFu;
};

struct S9bTargetListHotSlice {
    uint64_t            epoch            = 0;
    const int32_t*      idx_begin        = nullptr;
    size_t              idx_count        = 0;
    const uint8_t*      info_begin       = nullptr;
    size_t              info_cap_count   = 0;
    const uint8_t*      attr_begin       = nullptr;
    size_t              attr_cap_count   = 0;
    uint64_t            lru_tick         = 0;
    int32_t             common_vs_mod_id = 0;
    uint32_t            valid_count      = 0;
    uint32_t            capacity         = 0;
    size_t              alloc_bytes      = 0;
    ShipTargetHotEntry* entries          = nullptr; // 64B-aligned VirtualAlloc block
    uint32_t*           orig_indices     = nullptr; // trailing uint32_t[capacity] inside same block

    void release_vm() noexcept {
        if (entries != nullptr) {
            VirtualFree(entries, 0, MEM_RELEASE);
            entries      = nullptr;
            orig_indices = nullptr;
            capacity     = 0;
            alloc_bytes  = 0;
        }
        epoch       = 0;
        valid_count = 0;
    }

    bool ensure_capacity(uint32_t needed) noexcept {
        if (needed <= capacity && entries != nullptr) {
            return true;
        }
        uint32_t new_cap = (capacity > 0u) ? capacity : kInitialHotSliceCap;
        while (new_cap < needed) {
            if (new_cap > (UINT32_MAX / 2u)) {
                new_cap = needed;
                break;
            }
            new_cap *= 2u;
        }
        const size_t hot_bytes = static_cast<size_t>(new_cap) * sizeof(ShipTargetHotEntry);
        const size_t idx_bytes = static_cast<size_t>(new_cap) * sizeof(uint32_t);
        const size_t total     = hot_bytes + idx_bytes;
        void* const mem = VirtualAlloc(nullptr, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (mem == nullptr) {
            return false;
        }
        release_vm();
        entries      = static_cast<ShipTargetHotEntry*>(mem);
        orig_indices = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(mem) + hot_bytes);
        capacity     = new_cap;
        alloc_bytes  = total;
        return true;
    }
};

struct S9bPdHotEntry {
    int64_t  pos_x;      // +0x00
    int64_t  pos_y;      // +0x08
    int32_t  out_type;   // +0x10
    uint32_t out_handle; // +0x14
};
static_assert(sizeof(S9bPdHotEntry) == 24, "S9bPdHotEntry size check");

struct S9bPdFleetHotCache {
    uint64_t       epoch          = 0;
    const void*    fleet          = nullptr;
    bool           missiles_built = false;
    bool           scraft_built   = false;
    uint32_t       missile_count  = 0;
    uint32_t       missile_cap    = 0;
    uint32_t       scraft_count   = 0;
    uint32_t       scraft_cap     = 0;
    S9bPdHotEntry* missiles       = nullptr;
    S9bPdHotEntry* scraft         = nullptr;

    void release_vm() noexcept {
        if (missiles != nullptr) {
            VirtualFree(missiles, 0, MEM_RELEASE);
            missiles    = nullptr;
            missile_cap = 0;
        }
        if (scraft != nullptr) {
            VirtualFree(scraft, 0, MEM_RELEASE);
            scraft     = nullptr;
            scraft_cap = 0;
        }
        epoch          = 0;
        fleet          = nullptr;
        missiles_built = false;
        scraft_built   = false;
        missile_count  = 0;
        scraft_count   = 0;
    }

    static bool grow_buf(S9bPdHotEntry*& ptr, uint32_t& cap, uint32_t count, uint32_t needed) noexcept {
        if (needed <= cap && ptr != nullptr) {
            return true;
        }
        uint32_t new_cap = (cap > 0u) ? cap : kInitialPdHotCap;
        while (new_cap < needed) {
            new_cap *= 2u;
        }
        void* const mem = VirtualAlloc(
            nullptr,
            static_cast<size_t>(new_cap) * sizeof(S9bPdHotEntry),
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE);
        if (mem == nullptr) {
            return false;
        }
        if (ptr != nullptr) {
            if (count > 0u) {
                std::memcpy(mem, ptr, static_cast<size_t>(count) * sizeof(S9bPdHotEntry));
            }
            VirtualFree(ptr, 0, MEM_RELEASE);
        }
        ptr = static_cast<S9bPdHotEntry*>(mem);
        cap = new_cap;
        return true;
    }
};

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct alignas(64) S9bThreadState {
    S9bThreadState* next = nullptr;
    bool            in_verify = false;
    uint64_t        lru_clock = 0;

    // Zero-RFO thread-local telemetry counters
    uint64_t select_calls                = 0;
    uint64_t select_pd_delegated         = 0;
    uint64_t select_focus_hits           = 0;
    uint64_t select_same_wpn_cache_hits  = 0;
    uint64_t select_parallel_hot_runs    = 0;
    uint64_t select_serial_live_runs     = 0;

    uint64_t hot_slice_hits              = 0;
    uint64_t hot_slice_builds            = 0;
    uint64_t hot_entries_built           = 0;

    uint64_t candidates_scanned          = 0;
    uint64_t rejected_self_or_size       = 0;
    uint64_t rejected_range              = 0;
    uint64_t rejected_arc                = 0;
    uint64_t candidates_scored           = 0;
    uint64_t wpn_profile_cache_hits      = 0;
    uint64_t wpn_profile_cache_misses    = 0;

    uint64_t standalone_score_calls      = 0;
    uint64_t pd_calls                    = 0;
    uint64_t pd_hot_cache_hits           = 0;
    uint64_t pd_hot_cache_builds         = 0;
    uint64_t cache_entry_populate_calls  = 0;

    // Thread-private L2-resident caches
    S9bWpnSharedInvariantCache wpn_inv{};
    S9bSameWeaponResultCache   same_wpn{};
    S9bTargetListHotSlice      slices[kHotSliceLruWays]{};
    S9bPdFleetHotCache         pd_cache{};

    void clear_counters_and_caches() noexcept {
        select_calls               = 0;
        select_pd_delegated        = 0;
        select_focus_hits          = 0;
        select_same_wpn_cache_hits = 0;
        select_parallel_hot_runs   = 0;
        select_serial_live_runs    = 0;
        hot_slice_hits             = 0;
        hot_slice_builds           = 0;
        hot_entries_built          = 0;
        candidates_scanned         = 0;
        rejected_self_or_size      = 0;
        rejected_range             = 0;
        rejected_arc               = 0;
        candidates_scored          = 0;
        wpn_profile_cache_hits     = 0;
        wpn_profile_cache_misses   = 0;
        standalone_score_calls     = 0;
        pd_calls                   = 0;
        pd_hot_cache_hits          = 0;
        pd_hot_cache_builds        = 0;
        cache_entry_populate_calls = 0;

        wpn_inv  = S9bWpnSharedInvariantCache{};
        same_wpn = S9bSameWeaponResultCache{};
        for (uint32_t i = 0; i < kHotSliceLruWays; ++i) {
            slices[i].epoch       = 0;
            slices[i].valid_count = 0;
        }
        pd_cache.epoch          = 0;
        pd_cache.fleet          = nullptr;
        pd_cache.missiles_built = false;
        pd_cache.scraft_built   = false;
    }

    void release_all_vm() noexcept {
        for (uint32_t i = 0; i < kHotSliceLruWays; ++i) {
            slices[i].release_vm();
        }
        pd_cache.release_vm();
    }
};

struct S9bGlobalState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      test_mode        = false;
    bool      fast_teb_tls     = false;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;
    uintptr_t exe_base         = 0;
    MtLogFn   log_fn           = nullptr;
    DWORD     tls_idx          = TLS_OUT_OF_INDEXES;

    std::atomic<S9bThreadState*> tls_head{nullptr};
    S9bThreadState               fallback_tls{};

    // Original trampolines
    SelectWeaponTargetFn    orig_select_target  = nullptr;
    EvalWeaponTargetScoreFn orig_eval_score     = nullptr;
    SelectPdTargetFn        orig_select_pd      = nullptr;
    PopulateTargetCacheFn   orig_populate_cache = nullptr;

    // Engine helpers
    CalcWeaponRangeSqFn     fn_calc_range_sq      = nullptr;
    CheckFocusRangeFn       fn_check_focus_range  = nullptr;
    ResolveTargetObjFn      fn_resolve_target_obj = nullptr;
    GetWeaponCurTargetFn    fn_get_wpn_cur_target = nullptr;
    ShipGetFleetFn          fn_ship_get_fleet     = nullptr;
    ApplyShipWeaponModsFn   fn_apply_ship_wpn_mods = nullptr;
    FillTargetAttrFn        fn_fill_target_attr   = nullptr;
    FixedAtan2Fn            fn_fixed_atan2        = nullptr;

    // Engine globals (double-indirection pointers into exe .data, or test harness pointers)
    const uint8_t* const*   pp_game_state       = nullptr;
    const uint8_t* const*   pp_ship_pool        = nullptr;
    const void* const*      pp_null_ship        = nullptr;
    const uint8_t* const*   pp_fleet_pool       = nullptr;
    const void* const*      pp_null_fleet       = nullptr;
    const uint8_t* const*   pp_missile_pool     = nullptr;
    const void* const*      pp_null_missile     = nullptr;
    const uint8_t* const*   pp_strikecraft_pool = nullptr;
    const void* const*      pp_null_strikecraft = nullptr;
    const void* const*      pp_null_target_obj  = nullptr;

    const uint8_t*          p_in_parallel_flag  = nullptr;
    const uint32_t*         p_rng_counter       = nullptr;
    const int64_t*          p_fixed_two_pi      = nullptr;
    const int64_t*          p_size_factor_cap   = nullptr;
    const int64_t*          p_no_shield_mult    = nullptr;
    const int64_t*          p_sticky_mult       = nullptr;
    const int64_t*          p_spread_mult       = nullptr;
    uintptr_t               vtable_combat_tgt   = 0;

    // Direct pointers used when test_mode == true
    S9bTestHarnessConfig    test_cfg{};

    // Shadow verifier state (MTS_S9_COMBAT_VERIFY / MTS_S9B_WEAPON_VERIFY)
    uint64_t                verify_limit        = 0;
    std::atomic<uint64_t>   verify_checks{0};
    std::atomic<uint64_t>   verify_mismatches{0};
    std::atomic<uint32_t>   verify_logs_emitted{0};
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

S9bGlobalState g_s9b{};

void s9b_logf(const char* fmt, ...) noexcept {
    if (!g_s9b.log_fn) {
        return;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s9b.log_fn("%s", buf);
}

uint64_t parse_verify_limit_str(const wchar_t* s) noexcept {
    if (!s || !s[0]) {
        return 0u;
    }
    if (_wcsicmp(s, L"0") == 0 || _wcsicmp(s, L"false") == 0 ||
        _wcsicmp(s, L"off") == 0 || _wcsicmp(s, L"no") == 0) {
        return 0u;
    }
    if (_wcsicmp(s, L"1") == 0 || _wcsicmp(s, L"true") == 0 ||
        _wcsicmp(s, L"on") == 0 || _wcsicmp(s, L"yes") == 0 ||
        _wcsicmp(s, L"all") == 0) {
        return UINT64_MAX;
    }
    wchar_t* endp = nullptr;
    const unsigned long long v = std::wcstoull(s, &endp, 10);
    if (endp == s) {
        return 0u;
    }
    return (v == 1ULL) ? UINT64_MAX : static_cast<uint64_t>(v);
}

uint64_t query_s9b_verify_limit() noexcept {
    wchar_t buf[64]{};
    DWORD n = GetEnvironmentVariableW(L"MTS_S9B_WEAPON_VERIFY", buf, 64u);
    if (n > 0u && n < 64u) {
        return parse_verify_limit_str(buf);
    }
    n = GetEnvironmentVariableW(L"MTS_S9_COMBAT_VERIFY", buf, 64u);
    if (n > 0u && n < 64u) {
        return parse_verify_limit_str(buf);
    }
    return 0u;
}

bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x59B09B592468ACE1ULL;
    void* const prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

S9bThreadState* get_s9b_thread_state() noexcept {
    if (g_s9b.tls_idx == TLS_OUT_OF_INDEXES) {
        return &g_s9b.fallback_tls;
    }
    void* const raw = g_s9b.fast_teb_tls
        ? reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_s9b.tls_idx * 8u)))
        : TlsGetValue(g_s9b.tls_idx);
    if (raw != nullptr) {
        return static_cast<S9bThreadState*>(raw);
    }
    void* const mem = VirtualAlloc(nullptr, sizeof(S9bThreadState), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (mem == nullptr) {
        return &g_s9b.fallback_tls;
    }
    S9bThreadState* const ts = new (mem) S9bThreadState();
    S9bThreadState* head = g_s9b.tls_head.load(std::memory_order_relaxed);
    do {
        ts->next = head;
    } while (!g_s9b.tls_head.compare_exchange_weak(head, ts, std::memory_order_release, std::memory_order_relaxed));
    TlsSetValue(g_s9b.tls_idx, ts);
    return ts;
}

void release_all_tls_states() noexcept {
    S9bThreadState* cur = g_s9b.tls_head.exchange(nullptr, std::memory_order_acq_rel);
    while (cur != nullptr) {
        S9bThreadState* const nxt = cur->next;
        cur->release_all_vm();
        cur->~S9bThreadState();
        VirtualFree(cur, 0, MEM_RELEASE);
        cur = nxt;
    }
    g_s9b.fallback_tls.release_all_vm();
    g_s9b.fallback_tls.clear_counters_and_caches();
}

void bind_exe_pointers(uintptr_t b) noexcept {
    g_s9b.fn_calc_range_sq       = reinterpret_cast<CalcWeaponRangeSqFn>(b + s9b_rva::kFnCalcWeaponRangeSq);
    g_s9b.fn_check_focus_range   = reinterpret_cast<CheckFocusRangeFn>(b + s9b_rva::kFnCheckShipInWeaponRange);
    g_s9b.fn_resolve_target_obj  = reinterpret_cast<ResolveTargetObjFn>(b + s9b_rva::kFnResolveTargetObj);
    g_s9b.fn_get_wpn_cur_target  = reinterpret_cast<GetWeaponCurTargetFn>(b + s9b_rva::kFnGetWeaponCurTargetObj);
    g_s9b.fn_ship_get_fleet      = reinterpret_cast<ShipGetFleetFn>(b + s9b_rva::kFnShipGetFleet);
    g_s9b.fn_apply_ship_wpn_mods = reinterpret_cast<ApplyShipWeaponModsFn>(b + s9b_rva::kFnApplyShipWeaponMods);
    g_s9b.fn_fill_target_attr    = reinterpret_cast<FillTargetAttrFn>(b + s9b_rva::kFnFillTargetAttr);
    g_s9b.fn_fixed_atan2         = reinterpret_cast<FixedAtan2Fn>(b + s9b_rva::kFnFixedAtan2);

    g_s9b.pp_game_state          = reinterpret_cast<const uint8_t* const*>(b + s9b_rva::kGameStatePtrGlobal);
    g_s9b.pp_ship_pool           = reinterpret_cast<const uint8_t* const*>(b + s9b_rva::kShipPoolPtr);
    g_s9b.pp_null_ship           = reinterpret_cast<const void* const*>(b + s9b_rva::kNullShipPtr);
    g_s9b.pp_fleet_pool          = reinterpret_cast<const uint8_t* const*>(b + s9b_rva::kFleetPoolPtr);
    g_s9b.pp_null_fleet          = reinterpret_cast<const void* const*>(b + s9b_rva::kNullFleetPtr);
    g_s9b.pp_missile_pool        = reinterpret_cast<const uint8_t* const*>(b + s9b_rva::kMissilePoolPtr);
    g_s9b.pp_null_missile        = reinterpret_cast<const void* const*>(b + s9b_rva::kNullMissilePtr);
    g_s9b.pp_strikecraft_pool    = reinterpret_cast<const uint8_t* const*>(b + s9b_rva::kStrikeCraftPoolPtr);
    g_s9b.pp_null_strikecraft    = reinterpret_cast<const void* const*>(b + s9b_rva::kNullStrikeCraftPtr);
    g_s9b.pp_null_target_obj     = reinterpret_cast<const void* const*>(b + s9b_rva::kNullTargetObjPtr);

    g_s9b.p_in_parallel_flag     = reinterpret_cast<const uint8_t*>(b + s9b_rva::kInParallelFlagGlobal);
    g_s9b.p_rng_counter          = reinterpret_cast<const uint32_t*>(b + s9b_rva::kRngCounterGlobal);
    g_s9b.p_fixed_two_pi         = reinterpret_cast<const int64_t*>(b + s9b_rva::kFixedTwoPiGlobal);
    g_s9b.p_size_factor_cap      = reinterpret_cast<const int64_t*>(b + s9b_rva::kSizeFactorCapGlobal);
    g_s9b.p_no_shield_mult       = reinterpret_cast<const int64_t*>(b + s9b_rva::kNoShieldScoreMultGlobal);
    g_s9b.p_sticky_mult          = reinterpret_cast<const int64_t*>(b + s9b_rva::kStickyTargetMultGlobal);
    g_s9b.p_spread_mult          = reinterpret_cast<const int64_t*>(b + s9b_rva::kSpreadTargetMultGlobal);
    g_s9b.vtable_combat_tgt      = b + s9b_rva::kVtableCombatTarget;
}

// ============================================================================
// Runtime Environment Readers (Seamless Production & Hermetic Test Support)
// ============================================================================

inline const uint8_t* read_game_state() noexcept {
    if (g_s9b.test_mode) return g_s9b.test_cfg.game_state;
    return g_s9b.pp_game_state ? *g_s9b.pp_game_state : nullptr;
}

inline const uint8_t* read_ship_pool() noexcept {
    if (g_s9b.test_mode) return g_s9b.test_cfg.ship_pool;
    return g_s9b.pp_ship_pool ? *g_s9b.pp_ship_pool : nullptr;
}

inline const uint8_t* read_null_ship() noexcept {
    if (g_s9b.test_mode) return static_cast<const uint8_t*>(g_s9b.test_cfg.null_ship);
    return g_s9b.pp_null_ship ? static_cast<const uint8_t*>(*g_s9b.pp_null_ship) : nullptr;
}

inline const uint8_t* read_fleet_pool() noexcept {
    if (g_s9b.test_mode) return g_s9b.test_cfg.fleet_pool;
    return g_s9b.pp_fleet_pool ? *g_s9b.pp_fleet_pool : nullptr;
}

inline const uint8_t* read_null_fleet() noexcept {
    if (g_s9b.test_mode) return static_cast<const uint8_t*>(g_s9b.test_cfg.null_fleet);
    return g_s9b.pp_null_fleet ? static_cast<const uint8_t*>(*g_s9b.pp_null_fleet) : nullptr;
}

inline const uint8_t* read_missile_pool() noexcept {
    if (g_s9b.test_mode) return g_s9b.test_cfg.missile_pool;
    return g_s9b.pp_missile_pool ? *g_s9b.pp_missile_pool : nullptr;
}

inline const uint8_t* read_null_missile() noexcept {
    if (g_s9b.test_mode) return static_cast<const uint8_t*>(g_s9b.test_cfg.null_missile);
    return g_s9b.pp_null_missile ? static_cast<const uint8_t*>(*g_s9b.pp_null_missile) : nullptr;
}

inline const uint8_t* read_strikecraft_pool() noexcept {
    if (g_s9b.test_mode) return g_s9b.test_cfg.strikecraft_pool;
    return g_s9b.pp_strikecraft_pool ? *g_s9b.pp_strikecraft_pool : nullptr;
}

inline const uint8_t* read_null_strikecraft() noexcept {
    if (g_s9b.test_mode) return static_cast<const uint8_t*>(g_s9b.test_cfg.null_strikecraft);
    return g_s9b.pp_null_strikecraft ? static_cast<const uint8_t*>(*g_s9b.pp_null_strikecraft) : nullptr;
}

inline const uint8_t* read_null_target_obj() noexcept {
    if (g_s9b.test_mode) return static_cast<const uint8_t*>(g_s9b.test_cfg.null_target_obj);
    return g_s9b.pp_null_target_obj ? static_cast<const uint8_t*>(*g_s9b.pp_null_target_obj) : nullptr;
}

inline bool is_in_parallel_block() noexcept {
    return g_s9b.p_in_parallel_flag && (*g_s9b.p_in_parallel_flag != 0u);
}

inline uint64_t read_subtick_epoch() noexcept {
    const uint8_t* const gs = read_game_state();
    const uint32_t subtick = gs
        ? *reinterpret_cast<const uint32_t*>(gs + s9b_rva::kGameStateSubtickOff)
        : 0u;
    const uint32_t dticks = gs
        ? *reinterpret_cast<const uint32_t*>(gs + s9b_rva::kGameStateDateTicksOff)
        : 0u;
    const uint32_t rng_cnt = g_s9b.p_rng_counter ? *g_s9b.p_rng_counter : 0u;
    // Non-zero epoch mixing [CGameState + 0x08] subtick, date_ticks, and g_rng_counter.
    const uint64_t raw =
        (static_cast<uint64_t>(subtick) << 32) ^
        (static_cast<uint64_t>(dticks) * 0x9e3779b97f4a7c15ULL) ^
        static_cast<uint64_t>(rng_cnt);
    return (raw != 0ULL) ? raw : 1ULL;
}

inline bool should_verify_now(const S9bThreadState* ts) noexcept {
    if (g_s9b.verify_limit == 0u || ts->in_verify) {
        return false;
    }
    return g_s9b.verify_checks.load(std::memory_order_relaxed) < g_s9b.verify_limit;
}

void record_verify_result(const char* hook_name, bool matched) noexcept {
    g_s9b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
    if (!matched) {
        const uint64_t mm = g_s9b.verify_mismatches.fetch_add(1u, std::memory_order_relaxed) + 1u;
        const uint32_t emitted = g_s9b.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed);
        if (emitted < 16u) {
            s9b_logf("OPT S9B_WEAPON_TARGET VERIFY MISMATCH in %s (total_mismatches=%llu)",
                     hook_name, static_cast<unsigned long long>(mm));
        }
    }
}

// ============================================================================
// Exact Entity Pool Resolution Helpers (Matching Stellaris CEntityPool<T>)
// ============================================================================

template <size_t kHandleOff>
inline const uint8_t* resolve_pool_entity(
    const uint8_t* pool,
    const uint8_t* null_entity,
    uint32_t       handle) noexcept
{
    if (pool != nullptr) {
        const uint32_t slot = handle & 0x00FFFFFFu;
        const uint32_t cap  = *reinterpret_cast<const uint32_t*>(pool + s9b_rva::kPoolCapacityOff);
        if (slot < cap) {
            const uint8_t* const slots_base =
                *reinterpret_cast<const uint8_t* const*>(pool + s9b_rva::kPoolSlotsPtrOff);
            const uint8_t* const ent =
                *reinterpret_cast<const uint8_t* const*>(slots_base + static_cast<size_t>(slot) * 16u + 8u);
            if (ent != nullptr && *reinterpret_cast<const uint32_t*>(ent + kHandleOff) == handle) {
                return ent;
            }
        }
    }
    return null_entity;
}

inline const uint8_t* resolve_ship_fast(
    const uint8_t* ship_pool,
    const uint8_t* null_ship,
    uint32_t       ship_handle) noexcept
{
    return resolve_pool_entity<s9b_rva::kShipHandleOff>(ship_pool, null_ship, ship_handle);
}

inline const uint8_t* resolve_fleet_fast(
    const uint8_t* fleet_pool,
    const uint8_t* null_fleet,
    uint32_t       fleet_handle) noexcept
{
    return resolve_pool_entity<0x30u>(fleet_pool, null_fleet, fleet_handle);
}

inline const uint8_t* resolve_proj_fast(
    const uint8_t* proj_pool,
    const uint8_t* null_proj,
    uint32_t       proj_handle) noexcept
{
    return resolve_pool_entity<s9b_rva::kProjHandleOff>(proj_pool, null_proj, proj_handle);
}

// ============================================================================
// Weapon Profile & Expected Damage Evaluation (100% Bit-Exact to 0x00bb95c0)
// ============================================================================

const S9bPrecomputedWpnProfile& get_or_build_wpn_profile(
    S9bThreadState*            ts,
    S9bWpnSharedInvariantCache& inv,
    const void*                attacker_ship,
    const void*                wctx,
    const uint8_t*             tmpl,
    int32_t                    vs_mod_id,
    uint16_t                   target_flags) noexcept
{
    const uint64_t key =
        static_cast<uint64_t>(static_cast<uint32_t>(vs_mod_id)) |
        (static_cast<uint64_t>(target_flags) << 32);

    for (uint32_t i = 0; i < inv.profile_count; ++i) {
        if (inv.profiles[i].valid && inv.profiles[i].key_mod_flags == key) {
            ++ts->wpn_profile_cache_hits;
            return inv.profiles[i];
        }
    }

    ++ts->wpn_profile_cache_misses;
    uint32_t slot = 0;
    if (inv.profile_count < kWpnProfileCacheWays) {
        slot = inv.profile_count++;
    } else {
        slot = inv.profile_Victim;
        inv.profile_Victim = (inv.profile_Victim + 1u) & (kWpnProfileCacheWays - 1u);
    }

    S9bModifiedWeaponStats stats{};
    std::memcpy(&stats, tmpl + s9b_rva::kTmplBaseStatsOff, 0x84u);
    if (g_s9b.fn_apply_ship_wpn_mods) {
        g_s9b.fn_apply_ship_wpn_mods(attacker_ship, &stats, wctx, key, tmpl);
    }

    S9bPrecomputedWpnProfile& prof = inv.profiles[slot];
    prof.key_mod_flags      = key;
    prof.valid              = true;
    prof.hull_mult          = stats.hull_mult;
    prof.armor_mult         = stats.armor_mult;
    prof.shield_mult        = stats.shield_mult;
    prof.armor_pen          = stats.armor_pen;
    prof.shield_pen         = stats.shield_pen;
    prof.size_damage_factor = stats.size_damage_factor;
    prof.is_type4_zero_dmg  =
        (stats.special_tmpl != nullptr) &&
        (stats.special_tmpl[0x229] == 0u) &&
        (stats.special_tmpl[s9b_rva::kTmplWeaponRoleTypeOff] == 4u);

    const int64_t avg_dmg = s9b_avg_weapon_dmg_exact(stats.min_dmg, stats.delta_dmg);
    const int64_t scaled  = s9b_fixed_mul_exact(avg_dmg, s9b_rva::kFixedScale);
    prof.initial_rem_dmg  = (scaled > 0) ? scaled : 0LL;
    return prof;
}

inline int64_t eval_candidate_score_core(
    const S9bPrecomputedWpnProfile& prof,
    int64_t                         base_accuracy,
    int64_t                         base_tracking,
    const uint8_t*                  size_weights_data,
    int32_t                         size_weights_cnt,
    int64_t                         size_factor_cap,
    int64_t                         no_shield_mult,
    const void*                     tgt_ship_size,
    int64_t                         cur_hull,
    int64_t                         cur_shield,
    int64_t                         cur_armor,
    int64_t                         size_factor,
    int64_t                         shield_hardening,
    int64_t                         armor_hardening,
    int64_t                         evasion,
    int64_t                         weight_mult,
    bool                            le_zero_5e8) noexcept
{
    int64_t out_hull_dmg       = 0;
    int64_t total_expected_dmg = 0;

    if (!prof.is_type4_zero_dmg) {
        int64_t rem_dmg = prof.initial_rem_dmg;

        if (prof.size_damage_factor > 0) {
            int64_t sf = size_factor;
            if (sf < s9b_rva::kFixedScale) sf = s9b_rva::kFixedScale;
            if (sf > size_factor_cap)      sf = size_factor_cap;
            const int64_t bonus = s9b_fixed_mul_exact(prof.size_damage_factor, sf);
            rem_dmg = s9b_fixed_mul_exact(
                rem_dmg,
                static_cast<int64_t>(static_cast<uint64_t>(bonus) + static_cast<uint64_t>(s9b_rva::kFixedScale)));
        }

        int64_t out_shield_dmg = 0;
        if (cur_shield > 0) {
            int64_t pen = static_cast<int64_t>(
                static_cast<uint64_t>(prof.shield_pen) - static_cast<uint64_t>(shield_hardening));
            if (pen < 0) {
                pen = 0;
            } else if (pen > s9b_rva::kFixedScale) {
                pen = s9b_rva::kFixedScale;
            }
            const int64_t shield_raw = s9b_fixed_mul_exact(rem_dmg, s9b_rva::kFixedScale - pen);
            const int64_t absorbed   = (shield_raw < cur_shield) ? shield_raw : cur_shield;
            rem_dmg = static_cast<int64_t>(static_cast<uint64_t>(rem_dmg) - static_cast<uint64_t>(absorbed));
            out_shield_dmg = s9b_fixed_mul_exact(shield_raw, prof.shield_mult);
            if (out_shield_dmg <= 0) {
                out_shield_dmg = 0;
            }
        }

        int64_t out_armor_dmg = 0;
        if (cur_armor > 0) {
            int64_t pen = static_cast<int64_t>(
                static_cast<uint64_t>(prof.armor_pen) - static_cast<uint64_t>(armor_hardening));
            if (pen < 0) {
                pen = 0;
            } else if (pen > s9b_rva::kFixedScale) {
                pen = s9b_rva::kFixedScale;
            }
            const int64_t armor_raw = s9b_fixed_mul_exact(rem_dmg, s9b_rva::kFixedScale - pen);
            const int64_t absorbed  = (armor_raw < cur_armor) ? armor_raw : cur_armor;
            rem_dmg = static_cast<int64_t>(static_cast<uint64_t>(rem_dmg) - static_cast<uint64_t>(absorbed));
            out_armor_dmg = s9b_fixed_mul_exact(armor_raw, prof.armor_mult);
            if (out_armor_dmg <= 0) {
                out_armor_dmg = 0;
            }
        }

        out_hull_dmg = s9b_fixed_mul_exact(rem_dmg, prof.hull_mult);
        if (out_hull_dmg <= 0) {
            out_hull_dmg = 0;
        }

        total_expected_dmg = static_cast<int64_t>(
            static_cast<uint64_t>(out_shield_dmg) +
            static_cast<uint64_t>(out_armor_dmg) +
            static_cast<uint64_t>(out_hull_dmg));
    }

    int64_t eff_evasion = static_cast<int64_t>(
        static_cast<uint64_t>(evasion) - static_cast<uint64_t>(base_tracking));
    if (eff_evasion < 0) {
        eff_evasion = 0;
    } else if (eff_evasion > s9b_rva::kFixedScale) {
        eff_evasion = s9b_rva::kFixedScale;
    }

    int64_t hit_chance = static_cast<int64_t>(
        static_cast<uint64_t>(base_accuracy) - static_cast<uint64_t>(eff_evasion));
    if (hit_chance < 0) {
        hit_chance = 0;
    } else if (hit_chance > s9b_rva::kFixedScale) {
        hit_chance = s9b_rva::kFixedScale;
    }

    int64_t score = s9b_fixed_mul_exact(total_expected_dmg, hit_chance);
    score = s9b_fixed_mul_exact(score, weight_mult);

    if (out_hull_dmg >= cur_hull) {
        const int64_t kill_bonus = s9b_fixed_mul_exact(score, s9b_rva::kFixedHalf);
        score = static_cast<int64_t>(static_cast<uint64_t>(score) + static_cast<uint64_t>(kill_bonus));
    }

    if (le_zero_5e8) {
        score = s9b_fixed_mul_exact(score, no_shield_mult);
    }

    if (size_weights_cnt > 0 && size_weights_data != nullptr) {
        const uint8_t* p   = size_weights_data;
        const uint8_t* end = size_weights_data + static_cast<size_t>(size_weights_cnt) * 64u;
        for (; p != end; p += 64u) {
            if (*reinterpret_cast<const void* const*>(p + 0x30u) == tgt_ship_size) {
                const int64_t add_w = *reinterpret_cast<const int64_t*>(p + 0x38u);
                score = static_cast<int64_t>(static_cast<uint64_t>(score) + static_cast<uint64_t>(add_w));
                break;
            }
        }
    }

    return score;
}

// ============================================================================
// L2-Resident `TargetListHotSlice` Builder (On-Demand Per Sub-Tick)
// ============================================================================

S9bTargetListHotSlice* get_or_build_hot_slice(
    S9bThreadState*          ts,
    uint64_t                 epoch,
    const S9bTargetListView* view) noexcept
{
    const int32_t* const idx_begin = view->idx_begin;
    const int32_t* const idx_end   = view->idx_end;
    if (idx_begin == nullptr || idx_end <= idx_begin ||
        view->info_begin == nullptr || view->attr_begin == nullptr) {
        return nullptr;
    }

    const size_t idx_count = static_cast<size_t>(idx_end - idx_begin);
    if (idx_count > static_cast<size_t>(UINT32_MAX / 128u)) {
        return nullptr;
    }
    const size_t info_cap_count = (view->info_end >= view->info_begin)
        ? static_cast<size_t>(view->info_end - view->info_begin) / 64u
        : 0u;
    const size_t attr_cap_count = (view->attr_end >= view->attr_begin)
        ? static_cast<size_t>(view->attr_end - view->attr_begin) / 64u
        : 0u;

    for (uint32_t i = 0; i < kHotSliceLruWays; ++i) {
        S9bTargetListHotSlice& s = ts->slices[i];
        if (s.epoch == epoch &&
            s.idx_begin == idx_begin &&
            s.idx_count == idx_count &&
            s.info_begin == view->info_begin &&
            s.info_cap_count == info_cap_count &&
            s.attr_begin == view->attr_begin &&
            s.attr_cap_count == attr_cap_count) {
            s.lru_tick = ++ts->lru_clock;
            ++ts->hot_slice_hits;
            return &s;
        }
    }

    // Choose victim slot (prefer empty/stale epoch first, then oldest lru_tick)
    uint32_t victim = 0;
    for (uint32_t i = 0; i < kHotSliceLruWays; ++i) {
        if (ts->slices[i].epoch != epoch) {
            victim = i;
            break;
        }
        if (ts->slices[i].lru_tick < ts->slices[victim].lru_tick) {
            victim = i;
        }
    }

    S9bTargetListHotSlice& s = ts->slices[victim];
    if (!s.ensure_capacity(static_cast<uint32_t>(idx_count))) {
        return nullptr;
    }

    const uint8_t* const ship_pool = read_ship_pool();
    const uint8_t* const null_ship = read_null_ship();
    const uint8_t* const info_base = view->info_begin;
    const uint8_t* const attr_base = view->attr_begin;

    int32_t  common_vs_mod = 0;
    bool     have_common   = false;
    uint32_t out_n         = 0;

    for (size_t k = 0; k < idx_count; ++k) {
        if (k + 4u < idx_count) {
            const int32_t pf_idx = idx_begin[k + 4u];
            if (pf_idx >= 0) {
                const size_t pf_off = static_cast<size_t>(pf_idx) * 64u;
                _mm_prefetch(reinterpret_cast<const char*>(info_base + pf_off), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(attr_base + pf_off), _MM_HINT_T0);
            }
        }

        const int32_t raw_idx = idx_begin[k];
        const size_t  byte_off = static_cast<size_t>(static_cast<int64_t>(raw_idx)) * 64u;
        const uint8_t* const info = info_base + byte_off;
        const int32_t gal_obj = *reinterpret_cast<const int32_t*>(info + 0x28u);
        if (gal_obj == -1) {
            // Unconditionally skipped in 0x00bb920a @ 0x00bb923c for every weapon/ship.
            continue;
        }

        const uint8_t* const attr = attr_base + byte_off;
        const uint32_t handle = *reinterpret_cast<const uint32_t*>(info + 0x38u);
        const uint8_t* const ship = resolve_ship_fast(ship_pool, null_ship, handle);

        const int32_t vs_mod_id = *reinterpret_cast<const int32_t*>(attr + 0x38u);
        if (!have_common) {
            common_vs_mod = vs_mod_id;
            have_common   = true;
        }

        const int64_t evasion          = *reinterpret_cast<const int64_t*>(attr + 0x28u);
        const int64_t weight_mult      = *reinterpret_cast<const int64_t*>(attr + 0x30u);
        const int64_t size_factor      = *reinterpret_cast<const int64_t*>(attr + 0x10u);
        const int64_t shield_hardening = *reinterpret_cast<const int64_t*>(attr + 0x18u);
        const int64_t armor_hardening  = *reinterpret_cast<const int64_t*>(attr + 0x20u);

        const auto ev_i32 = static_cast<int32_t>(evasion);
        const auto wm_i32 = static_cast<int32_t>(weight_mult);

        int8_t sf_units = -1;
        if (size_factor >= 0 && size_factor <= 127LL * s9b_rva::kFixedScale) {
            const int64_t q = size_factor / s9b_rva::kFixedScale;
            if (q * s9b_rva::kFixedScale == size_factor) {
                sf_units = static_cast<int8_t>(q);
            }
        }

        uint8_t hflags = 0u;
        if (ship != nullptr) {
            hflags |= kS9bHotFlagHasShip;
            if (*reinterpret_cast<const int64_t*>(ship + s9b_rva::kShipShieldVal5e8Off) <= 0) {
                hflags |= kS9bHotFlagLeZero5e8;
            }
        }
        if (sf_units >= 0) {
            hflags |= kS9bHotFlagSizeFactorExact;
        }
        if (static_cast<int64_t>(ev_i32) == evasion &&
            static_cast<int64_t>(wm_i32) == weight_mult &&
            shield_hardening == 0 &&
            armor_hardening == 0 &&
            vs_mod_id == common_vs_mod) {
            hflags |= kS9bHotFlagFastAttrExact;
        }

        ShipTargetHotEntry& dst = s.entries[out_n];
        dst.pos_x             = *reinterpret_cast<const int64_t*>(info + 0x10u);
        dst.pos_y             = *reinterpret_cast<const int64_t*>(info + 0x18u);
        dst.ship_size         = *reinterpret_cast<const void* const*>(info + 0x00u);
        dst.cur_hull          = ship ? *reinterpret_cast<const int64_t*>(ship + s9b_rva::kShipCurHullOff) : 0LL;
        dst.cur_shield        = *reinterpret_cast<const int64_t*>(attr + 0x00u);
        dst.cur_armor         = *reinterpret_cast<const int64_t*>(attr + 0x08u);
        dst.evasion_i32       = ev_i32;
        dst.weight_mult_i32   = wm_i32;
        dst.ship_handle       = handle;
        dst.target_flags      = *reinterpret_cast<const uint16_t*>(attr + 0x3cu);
        dst.size_factor_units = sf_units;
        dst.hot_flags         = hflags;

        s.orig_indices[out_n] = static_cast<uint32_t>(raw_idx);
        ++out_n;
    }

    s.epoch            = epoch;
    s.idx_begin        = idx_begin;
    s.idx_count        = idx_count;
    s.info_begin       = view->info_begin;
    s.info_cap_count   = info_cap_count;
    s.attr_begin       = view->attr_begin;
    s.attr_cap_count   = attr_cap_count;
    s.lru_tick         = ++ts->lru_clock;
    s.common_vs_mod_id = common_vs_mod;
    s.valid_count      = out_n;

    ++ts->hot_slice_builds;
    ts->hot_entries_built += out_n;
    return &s;
}

// ============================================================================
// Core Implementation of S9B3 (`0x00bb8900`): Nearest Missile / Strike-Craft
// ============================================================================

inline void extract_proj_target_fields(
    const uint8_t* proj_entity,
    int32_t*       out_type,
    uint32_t*      out_handle) noexcept
{
    const uint8_t* const rdx = (proj_entity != nullptr)
        ? (proj_entity + s9b_rva::kProjTargetableOff)
        : nullptr;
    if (rdx == nullptr) {
        *out_type   = 3;
        *out_handle = 0xFFFFFFFFu;
        return;
    }
    const int32_t ecx = *reinterpret_cast<const int32_t*>(rdx + 0x08u);
    *out_type = ecx;
    if (ecx == 0) {
        *out_handle = *reinterpret_cast<const uint32_t*>(rdx - 0x08u);
    } else if (ecx == 1 || ecx == 2) {
        *out_handle = *reinterpret_cast<const uint32_t*>(rdx - 0x10u);
    } else {
        *out_handle = 0xFFFFFFFFu;
    }
}

bool array_contains_i32(const uint8_t* pdx_arr, int32_t needle) noexcept {
    if (pdx_arr == nullptr) {
        return false;
    }
    const int32_t cnt = *reinterpret_cast<const int32_t*>(pdx_arr + 0x14u);
    if (cnt <= 0) {
        return false;
    }
    const int32_t* const data = *reinterpret_cast<const int32_t* const*>(pdx_arr + 0x08u);
    for (int32_t i = 0; i < cnt; ++i) {
        if (data[i] == needle) {
            return true;
        }
    }
    return false;
}

bool ensure_pd_fleet_kind_built(
    S9bPdFleetHotCache& pd,
    const uint8_t*      fleet,
    bool                is_missile) noexcept
{
    bool&           built_flag = is_missile ? pd.missiles_built : pd.scraft_built;
    uint32_t&       out_cnt    = is_missile ? pd.missile_count  : pd.scraft_count;
    uint32_t&       out_cap    = is_missile ? pd.missile_cap    : pd.scraft_cap;
    S9bPdHotEntry*& out_buf    = is_missile ? pd.missiles       : pd.scraft;
    if (built_flag) {
        return true;
    }

    out_cnt = 0u;
    const int32_t ef_cnt = *reinterpret_cast<const int32_t*>(fleet + s9b_rva::kFleetEngagedArrSizeOff);
    if (ef_cnt > 0) {
        const uint8_t* const ef_arr     = *reinterpret_cast<const uint8_t* const*>(fleet + s9b_rva::kFleetEngagedArrDataOff);
        const uint8_t* const fleet_pool = read_fleet_pool();
        const uint8_t* const null_fleet = read_null_fleet();
        const uint8_t* const proj_pool  = is_missile ? read_missile_pool()     : read_strikecraft_pool();
        const uint8_t* const null_proj  = is_missile ? read_null_missile()     : read_null_strikecraft();
        const size_t         data_off   = is_missile ? s9b_rva::kFleetMissilesDataOff : s9b_rva::kFleetStrikeCraftDataOff;
        const size_t         size_off   = is_missile ? s9b_rva::kFleetMissilesSizeOff : s9b_rva::kFleetStrikeCraftSizeOff;

        for (int32_t f = 0; f < ef_cnt; ++f) {
            const uint32_t ef_handle = *reinterpret_cast<const uint32_t*>(ef_arr + static_cast<size_t>(f) * 16u + 0x08u);
            const uint8_t* const ef  = resolve_fleet_fast(fleet_pool, null_fleet, ef_handle);
            if (!ef) continue;
            const int32_t p_cnt = *reinterpret_cast<const int32_t*>(ef + size_off);
            if (p_cnt <= 0) continue;
            const uint32_t* const p_handles = *reinterpret_cast<const uint32_t* const*>(ef + data_off);
            for (int32_t j = 0; j < p_cnt; ++j) {
                const uint8_t* const proj = resolve_proj_fast(proj_pool, null_proj, p_handles[j]);
                const uint8_t* const tgt_sub = proj + s9b_rva::kProjTargetableOff;
                if (!call_vfn_bool(tgt_sub, 0x70u)) {
                    continue;
                }
                const uint8_t* const coord = call_vfn_coord(tgt_sub, 0x08u);
                if (!S9bPdFleetHotCache::grow_buf(out_buf, out_cap, out_cnt, out_cnt + 1u)) {
                    return false;
                }
                S9bPdHotEntry& e = out_buf[out_cnt++];
                e.pos_x = *reinterpret_cast<const int64_t*>(coord + 0x08u);
                e.pos_y = *reinterpret_cast<const int64_t*>(coord + 0x10u);
                extract_proj_target_fields(proj, &e.out_type, &e.out_handle);
            }
        }
    }

    built_flag = true;
    return true;
}

S9bCombatTarget eval_select_pd_fast(
    S9bThreadState* ts,
    const uint8_t*  fleet,
    const uint8_t*  att_coord,
    const uint8_t*  allowed_types_arr) noexcept
{
    S9bCombatTarget res{};
    res.vtable = g_s9b.vtable_combat_tgt;
    res.type   = 3;
    res.handle = 0xFFFFFFFFu;

    const bool allow_missile = array_contains_i32(allowed_types_arr, 1);
    const bool allow_scraft  = array_contains_i32(allowed_types_arr, 2);
    if ((!allow_missile && !allow_scraft) || fleet == nullptr || att_coord == nullptr) {
        return res;
    }

    const int64_t att_x = *reinterpret_cast<const int64_t*>(att_coord + 0x08u);
    const int64_t att_y = *reinterpret_cast<const int64_t*>(att_coord + 0x10u);

    const bool in_par = is_in_parallel_block();
    if (in_par) {
        const uint64_t epoch = read_subtick_epoch();
        S9bPdFleetHotCache& pd = ts->pd_cache;
        if (pd.epoch != epoch || pd.fleet != fleet) {
            pd.epoch          = epoch;
            pd.fleet          = fleet;
            pd.missiles_built = false;
            pd.scraft_built   = false;
            ++ts->pd_hot_cache_builds;
        } else if ((allow_missile && pd.missiles_built) || (allow_scraft && pd.scraft_built)) {
            ++ts->pd_hot_cache_hits;
        }

        bool cache_ok = true;
        if (allow_missile && !ensure_pd_fleet_kind_built(pd, fleet, true)) {
            cache_ok = false;
        }
        if (cache_ok && allow_scraft && !ensure_pd_fleet_kind_built(pd, fleet, false)) {
            cache_ok = false;
        }

        if (cache_ok) {
            int32_t  winner_kind = 3;
            int64_t  best_dist   = 0;

            if (allow_missile) {
                for (uint32_t i = 0; i < pd.missile_count; ++i) {
                    const S9bPdHotEntry& e = pd.missiles[i];
                    const int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(att_x) - static_cast<uint64_t>(e.pos_x));
                    const int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(att_y) - static_cast<uint64_t>(e.pos_y));
                    const int64_t d2 = s9b_euclid_dist_sq_exact(dx, dy);
                    if (winner_kind == 3 || d2 < best_dist) {
                        best_dist   = d2;
                        winner_kind = 1;
                        res.type    = e.out_type;
                        res.handle  = e.out_handle;
                    }
                }
            }
            if (allow_scraft) {
                for (uint32_t i = 0; i < pd.scraft_count; ++i) {
                    const S9bPdHotEntry& e = pd.scraft[i];
                    const int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(att_x) - static_cast<uint64_t>(e.pos_x));
                    const int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(att_y) - static_cast<uint64_t>(e.pos_y));
                    const int64_t d2 = s9b_euclid_dist_sq_exact(dx, dy);
                    if (winner_kind == 3 || d2 < best_dist) {
                        best_dist   = d2;
                        winner_kind = 2;
                        res.type    = e.out_type;
                        res.handle  = e.out_handle;
                    }
                }
            }
            return res;
        }
    }

    // Zero-allocation direct live scan (serial phase or VM pressure fallback)
    const int32_t ef_cnt = *reinterpret_cast<const int32_t*>(fleet + s9b_rva::kFleetEngagedArrSizeOff);
    if (ef_cnt <= 0) {
        return res;
    }
    const uint8_t* const ef_arr     = *reinterpret_cast<const uint8_t* const*>(fleet + s9b_rva::kFleetEngagedArrDataOff);
    const uint8_t* const fleet_pool = read_fleet_pool();
    const uint8_t* const null_fleet = read_null_fleet();

    int32_t        winner_kind = 3;
    int64_t        best_dist   = 0;
    const uint8_t* winner_proj = nullptr;

    auto scan_kind = [&](bool is_missile, int32_t kind_tag) noexcept {
        const uint8_t* const proj_pool = is_missile ? read_missile_pool()  : read_strikecraft_pool();
        const uint8_t* const null_proj = is_missile ? read_null_missile()  : read_null_strikecraft();
        const size_t data_off = is_missile ? s9b_rva::kFleetMissilesDataOff : s9b_rva::kFleetStrikeCraftDataOff;
        const size_t size_off = is_missile ? s9b_rva::kFleetMissilesSizeOff : s9b_rva::kFleetStrikeCraftSizeOff;

        for (int32_t f = 0; f < ef_cnt; ++f) {
            const uint32_t ef_handle = *reinterpret_cast<const uint32_t*>(ef_arr + static_cast<size_t>(f) * 16u + 0x08u);
            const uint8_t* const ef  = resolve_fleet_fast(fleet_pool, null_fleet, ef_handle);
            if (!ef) continue;
            const int32_t p_cnt = *reinterpret_cast<const int32_t*>(ef + size_off);
            if (p_cnt <= 0) continue;
            const uint32_t* const p_handles = *reinterpret_cast<const uint32_t* const*>(ef + data_off);
            for (int32_t j = 0; j < p_cnt; ++j) {
                const uint8_t* const proj    = resolve_proj_fast(proj_pool, null_proj, p_handles[j]);
                const uint8_t* const tgt_sub = proj + s9b_rva::kProjTargetableOff;
                if (!call_vfn_bool(tgt_sub, 0x70u)) {
                    continue;
                }
                const uint8_t* const coord = call_vfn_coord(tgt_sub, 0x08u);
                const int64_t px = *reinterpret_cast<const int64_t*>(coord + 0x08u);
                const int64_t py = *reinterpret_cast<const int64_t*>(coord + 0x10u);
                const int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(att_x) - static_cast<uint64_t>(px));
                const int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(att_y) - static_cast<uint64_t>(py));
                const int64_t d2 = s9b_euclid_dist_sq_exact(dx, dy);
                if (winner_kind == 3 || d2 < best_dist) {
                    best_dist   = d2;
                    winner_kind = kind_tag;
                    winner_proj = proj;
                }
            }
        }
    };

    if (allow_missile) scan_kind(true, 1);
    if (allow_scraft)  scan_kind(false, 2);

    if (winner_kind == 1 || winner_kind == 2) {
        extract_proj_target_fields(winner_proj, &res.type, &res.handle);
    }
    return res;
}

// ============================================================================
// Core Implementation of S9B1 (`0x00bb8dd0` + `0x00bb9100`/`0x00bb920a` + `0x00bb95c0`)
// ============================================================================

inline bool check_size_allowed(
    const void* const* allowed_ptr,
    int32_t            allowed_cnt,
    const void*        ship_size) noexcept
{
    if (allowed_cnt == 0) {
        return true;
    }
    if (allowed_cnt < 0 || allowed_ptr == nullptr) {
        return false;
    }
    for (int32_t i = 0; i < allowed_cnt; ++i) {
        if (allowed_ptr[i] == ship_size) {
            return true;
        }
    }
    return false;
}

inline bool prev_targets_contains_ship(
    const uint8_t* prev_arr,
    int32_t        prev_cnt,
    uint32_t       ship_handle) noexcept
{
    for (int32_t i = 0; i < prev_cnt; ++i) {
        const uint8_t* const e = prev_arr + static_cast<size_t>(i) * 16u;
        if (*reinterpret_cast<const int32_t*>(e + 0x08u) == 0 &&
            *reinterpret_cast<const uint32_t*>(e + 0x0cu) == ship_handle) {
            return true;
        }
    }
    return false;
}

S9bCombatTarget eval_select_weapon_target_fast(
    S9bThreadState*          ts,
    const void*              prev_holder,
    void*                    weapon_void,
    const void*              wctx_void,
    const S9bTargetListView* view) noexcept
{
    S9bCombatTarget out{};
    out.vtable = g_s9b.vtable_combat_tgt;
    out.type   = 3;
    out.handle = 0xFFFFFFFFu;

    const auto* const weapon        = static_cast<const uint8_t*>(weapon_void);
    const auto* const wctx          = static_cast<const uint8_t*>(wctx_void);
    const auto* const tmpl          = *reinterpret_cast<const uint8_t* const*>(weapon + s9b_rva::kWeaponTemplateOff);
    const auto* const attacker_ship = *reinterpret_cast<const uint8_t* const*>(wctx + 0x68u);
    const auto* const attacker_flt  = *reinterpret_cast<const uint8_t* const*>(wctx + 0x70u);

    // 1. Point-defense weapon role (`byte [tmpl + 0x12d8] == 2` @ 0x00bb8e04..0x00bb8e60)
    if (tmpl[s9b_rva::kTmplWeaponRoleTypeOff] == 2u) {
        ++ts->select_pd_delegated;
        const uint8_t* const att_coord = call_vfn_coord(attacker_ship + s9b_rva::kShipTargetableOff, 0x08u);
        const S9bCombatTarget pd_tgt = eval_select_pd_fast(
            ts,
            attacker_flt,
            att_coord,
            tmpl + s9b_rva::kTmplPdAllowedTypesOff);
        if (g_s9b.fn_resolve_target_obj) {
            const void* const obj = g_s9b.fn_resolve_target_obj(pd_tgt.type, pd_tgt.handle);
            if (obj != nullptr && call_vfn_bool(obj, 0x78u)) {
                out.type   = pd_tgt.type;
                out.handle = pd_tgt.handle;
                return out;
            }
        }
    }

    // 2. Fleet focus-fire target override (`([tmpl + 0x88] >> 2) & 1` @ 0x00bb8e65..0x00bb9082)
    const uint32_t tmpl_flags88 = *reinterpret_cast<const uint32_t*>(tmpl + s9b_rva::kTmplFlags88Off);
    const int32_t  focus_type   = *reinterpret_cast<const int32_t*>(attacker_ship + s9b_rva::kShipFocusTypeOff);
    const uint32_t focus_handle = *reinterpret_cast<const uint32_t*>(attacker_ship + s9b_rva::kShipFocusHandleOff);

    if ((tmpl_flags88 & 0x4u) != 0u && focus_type != 3 && focus_handle != 0xFFFFFFFFu && g_s9b.fn_resolve_target_obj) {
        const uint8_t* focus_obj = static_cast<const uint8_t*>(g_s9b.fn_resolve_target_obj(focus_type, focus_handle));
        if (!focus_obj || !call_vfn_bool(focus_obj, 0x78u)) {
            focus_obj = read_null_target_obj();
        }
        if (focus_obj != nullptr) {
            const uint8_t* const focus_ship =
                (*reinterpret_cast<const int32_t*>(focus_obj + 0x08u) == 0)
                    ? (focus_obj - s9b_rva::kShipTargetableOff)
                    : read_null_ship();
            if (focus_ship != nullptr &&
                call_vfn_bool(focus_ship, 0x20u) &&
                call_vfn_bool(focus_ship + s9b_rva::kShipTargetableOff, 0x70u)) {
                const uint32_t f_flags = *reinterpret_cast<const uint32_t*>(focus_ship + s9b_rva::kShipFlags510Off);
                if ((f_flags & 0x120u) == 0u && g_s9b.fn_ship_get_fleet) {
                    const auto* const f_fleet = static_cast<const uint8_t*>(g_s9b.fn_ship_get_fleet(focus_ship));
                    if (f_fleet != nullptr &&
                        ((*reinterpret_cast<const uint32_t*>(f_fleet + s9b_rva::kFleetCombatFlagsOff) >> 10u) & 1u) != 0u) {
                        const uint8_t* const f_coord = call_vfn_coord(focus_ship + s9b_rva::kShipTargetableOff, 0x08u);
                        if (g_s9b.fn_check_focus_range && g_s9b.fn_check_focus_range(weapon, attacker_ship, f_coord)) {
                            const uint8_t* const f_tgt_sub = focus_ship + s9b_rva::kShipTargetableOff;
                            const int32_t  esi = *reinterpret_cast<const int32_t*>(f_tgt_sub + 0x08u);
                            uint32_t       ebx = 0xFFFFFFFFu;
                            if (esi == 0) {
                                ebx = *reinterpret_cast<const uint32_t*>(f_tgt_sub - 0x08u);
                            } else if (esi == 1 || esi == 2) {
                                ebx = *reinterpret_cast<const uint32_t*>(f_tgt_sub - 0x10u);
                            }

                            const uint8_t* verify_rcx = nullptr;
                            if (esi == 0) {
                                const uint8_t* const s = resolve_ship_fast(read_ship_pool(), read_null_ship(), ebx);
                                verify_rcx = s ? (s + s9b_rva::kShipTargetableOff) : nullptr;
                            } else if (esi == 1) {
                                const uint8_t* const m = resolve_proj_fast(read_missile_pool(), read_null_missile(), ebx);
                                verify_rcx = m ? (m + s9b_rva::kProjTargetableOff) : nullptr;
                            } else if (esi == 2) {
                                const uint8_t* const sc = resolve_proj_fast(read_strikecraft_pool(), read_null_strikecraft(), ebx);
                                verify_rcx = sc ? (sc + s9b_rva::kProjTargetableOff) : nullptr;
                            } else {
                                verify_rcx = read_null_target_obj();
                            }

                            if (verify_rcx != nullptr && call_vfn_bool(verify_rcx, 0x78u)) {
                                ++ts->select_focus_hits;
                                out.type   = esi;
                                out.handle = ebx;
                                return out;
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Main ship target selection (`0x00bb9100` -> `0x00bb920a` -> `0x00bb95c0`)
    if (!call_vfn_bool(attacker_ship, 0x20u) || !call_vfn_bool(weapon, 0x38u)) {
        return out;
    }
    if (!view || view->idx_begin == view->idx_end) {
        return out;
    }

    const void* cur_target_obj = g_s9b.fn_get_wpn_cur_target
        ? g_s9b.fn_get_wpn_cur_target(weapon)
        : const_cast<uint8_t*>(read_null_target_obj());
    const bool has_sticky = (cur_target_obj != nullptr) &&
                            call_vfn_bool(cur_target_obj, 0x78u) &&
                            call_vfn_bool(cur_target_obj, 0x70u);

    const uint32_t ship_flags_510 = *reinterpret_cast<const uint32_t*>(attacker_ship + s9b_rva::kShipFlags510Off);
    const int32_t  targeting_mode = ((ship_flags_510 >> 15u) & 1u)
        ? 1
        : *reinterpret_cast<const int32_t*>(tmpl + s9b_rva::kTmplTargetModeOff);

    const auto* const prev_bytes = static_cast<const uint8_t*>(prev_holder);
    const int32_t  prev_cnt = (targeting_mode == 1 && prev_bytes != nullptr)
        ? *reinterpret_cast<const int32_t*>(prev_bytes + 0x2cu)
        : 0;
    const uint8_t* prev_arr = (prev_cnt > 0)
        ? *reinterpret_cast<const uint8_t* const*>(prev_bytes + 0x20u)
        : nullptr;

    const auto* const ship_ref = *reinterpret_cast<const uint8_t* const*>(weapon + s9b_rva::kWeaponShipRefOff);
    const uint32_t wpn_ship_handle = ship_ref
        ? *reinterpret_cast<const uint32_t*>(ship_ref + 0x80u)
        : *reinterpret_cast<const uint32_t*>(attacker_ship + s9b_rva::kShipHandleOff);

    const int64_t firing_arc = *reinterpret_cast<const int64_t*>(tmpl + s9b_rva::kTmplFiringArcOff);
    const bool    has_arc    = (weapon[s9b_rva::kWeaponHasArcOff] != 0u) && (firing_arc > 0);
    int64_t section_heading_off = 0;
    if (has_arc) {
        const auto* const sec = *reinterpret_cast<const uint8_t* const*>(weapon + s9b_rva::kWeaponSectionOff);
        section_heading_off = sec ? *reinterpret_cast<const int64_t*>(sec + 0x78u) : 0LL;
    }

    const bool     in_par = is_in_parallel_block();
    const uint64_t epoch  = in_par ? read_subtick_epoch() : 0ULL;

    // 3A. Same-ship identical-weapon deterministic O(1) result sharing (parallel phase only)
    const bool can_share_same_wpn = in_par && (prev_cnt <= 0);
    if (can_share_same_wpn) {
        const S9bSameWeaponResultCache& sw = ts->same_wpn;
        if (sw.valid &&
            sw.epoch == epoch &&
            sw.attacker_ship == attacker_ship &&
            sw.attacker_fleet == attacker_flt &&
            sw.wctx == wctx &&
            sw.tmpl == tmpl &&
            sw.idx_begin == view->idx_begin &&
            sw.idx_end == view->idx_end &&
            sw.info_begin == view->info_begin &&
            sw.attr_begin == view->attr_begin &&
            sw.wpn_ship_handle == wpn_ship_handle &&
            sw.focus_type == focus_type &&
            sw.focus_handle == focus_handle &&
            sw.ship_flags_510 == ship_flags_510 &&
            sw.has_arc == has_arc &&
            (!has_arc || sw.section_heading_off == section_heading_off) &&
            sw.targeting_mode == targeting_mode &&
            sw.has_sticky == has_sticky &&
            (!has_sticky || targeting_mode != 0 || sw.sticky_target_obj == cur_target_obj)) {
            ++ts->select_same_wpn_cache_hits;
            out.type   = sw.result_type;
            out.handle = sw.result_handle;
            return out;
        }
    }

    // 3B. Allowed target ship-size filter check (early-exit if < 0)
    const int32_t allowed_sizes_cnt = *reinterpret_cast<const int32_t*>(tmpl + s9b_rva::kTmplAllowedSizesSizeOff);
    if (allowed_sizes_cnt < 0) {
        return out;
    }
    const void* const* const allowed_sizes_ptr = (allowed_sizes_cnt > 0)
        ? *reinterpret_cast<const void* const* const*>(tmpl + s9b_rva::kTmplAllowedSizesDataOff)
        : nullptr;

    // 3C. Hoist per-ship/template weapon range, attacker coordinates, heading & modifier profile cache
    S9bWpnSharedInvariantCache local_inv{};
    S9bWpnSharedInvariantCache* inv = &local_inv;
    if (in_par) {
        inv = &ts->wpn_inv;
        if (inv->epoch != epoch ||
            inv->attacker_ship != attacker_ship ||
            inv->wctx != wctx ||
            inv->tmpl != tmpl ||
            inv->wpn_ship_handle != wpn_ship_handle) {
            inv->epoch           = epoch;
            inv->attacker_ship   = attacker_ship;
            inv->wctx            = wctx;
            inv->tmpl            = tmpl;
            inv->wpn_ship_handle = wpn_ship_handle;
            inv->range_valid     = false;
            inv->att_pos_valid   = false;
            inv->att_ang_valid   = false;
            inv->profile_count   = 0;
            inv->profile_Victim  = 0;
        }
    }

    if (!inv->range_valid) {
        int64_t range_pair[2]{0, 0};
        if (g_s9b.fn_calc_range_sq) {
            g_s9b.fn_calc_range_sq(range_pair, attacker_ship, weapon);
        }
        inv->min_range_sq = range_pair[0];
        inv->max_range_sq = range_pair[1];
        inv->range_valid  = true;
    }

    const uint8_t* const ship_pool = read_ship_pool();
    const uint8_t* const null_ship = read_null_ship();

    if (!inv->att_pos_valid || (has_arc && !inv->att_ang_valid)) {
        const uint8_t* const wpn_ship = resolve_ship_fast(ship_pool, null_ship, wpn_ship_handle);
        const uint8_t* const wpn_ship_tgt = wpn_ship + s9b_rva::kShipTargetableOff;
        if (!inv->att_pos_valid) {
            const uint8_t* const att_coord = call_vfn_coord(wpn_ship_tgt, 0x08u);
            inv->att_x         = *reinterpret_cast<const int64_t*>(att_coord + 0x08u);
            inv->att_y         = *reinterpret_cast<const int64_t*>(att_coord + 0x10u);
            inv->att_pos_valid = true;
        }
        if (has_arc && !inv->att_ang_valid) {
            const int64_t* const ang_ptr = call_vfn_angle(wpn_ship_tgt, 0x10u);
            inv->att_heading   = ang_ptr ? *ang_ptr : 0LL;
            inv->att_ang_valid = true;
        }
    }

    const int64_t  min_range_sq      = inv->min_range_sq;
    const int64_t  max_range_sq      = inv->max_range_sq;
    const int64_t  att_x             = inv->att_x;
    const int64_t  att_y             = inv->att_y;
    const int64_t  att_heading       = inv->att_heading;
    const uint32_t attacker_handle   = *reinterpret_cast<const uint32_t*>(attacker_ship + s9b_rva::kShipHandleOff);
    const int64_t  base_accuracy     = *reinterpret_cast<const int64_t*>(tmpl + s9b_rva::kTmplAccuracyOff);
    const int64_t  base_tracking     = *reinterpret_cast<const int64_t*>(tmpl + s9b_rva::kTmplTrackingOff);
    const int32_t  size_weights_cnt  = *reinterpret_cast<const int32_t*>(tmpl + s9b_rva::kTmplSizeWeightsSizeOff);
    const uint8_t* size_weights_data = (size_weights_cnt > 0)
        ? *reinterpret_cast<const uint8_t* const*>(tmpl + s9b_rva::kTmplSizeWeightsDataOff)
        : nullptr;

    const int64_t two_pi           = g_s9b.p_fixed_two_pi    ? *g_s9b.p_fixed_two_pi    : 628318LL;
    const int64_t size_factor_cap  = g_s9b.p_size_factor_cap ? *g_s9b.p_size_factor_cap : 1000000LL;
    const int64_t no_shield_mult   = g_s9b.p_no_shield_mult  ? *g_s9b.p_no_shield_mult  : s9b_rva::kFixedScale;
    const int64_t sticky_mult      = g_s9b.p_sticky_mult     ? *g_s9b.p_sticky_mult     : s9b_rva::kFixedScale;
    const int64_t spread_mult      = g_s9b.p_spread_mult     ? *g_s9b.p_spread_mult     : s9b_rva::kFixedScale;

    const bool check_sticky = has_sticky && (targeting_mode == 0);
    bool     sticky_can_match_ship = false;
    uint32_t sticky_handle_fast    = 0xFFFFFFFFu;
    bool     sticky_is_null_ship   = false;
    if (check_sticky && cur_target_obj != nullptr) {
        const auto* const cur_obj_bytes = static_cast<const uint8_t*>(cur_target_obj);
        // Only ITargetable objects with target_type == 0 (+0x08) are CShip + 0x20 subobjects.
        if (*reinterpret_cast<const int32_t*>(cur_obj_bytes + 0x08u) == 0) {
            sticky_can_match_ship = true;
            const uint8_t* const sticky_ship_expect = cur_obj_bytes - s9b_rva::kShipTargetableOff;
            sticky_is_null_ship = (sticky_ship_expect == null_ship);
            if (!sticky_is_null_ship) {
                sticky_handle_fast = *reinterpret_cast<const uint32_t*>(
                    sticky_ship_expect + s9b_rva::kShipHandleOff);
            }
        }
    }

    int64_t  best_score  = s9b_rva::kFixedNegOne;
    int32_t  best_type   = 3;
    uint32_t best_handle = 0xFFFFFFFFu;

    uint64_t local_scanned       = 0;
    uint64_t local_rej_self_size = 0;
    uint64_t local_rej_range     = 0;
    uint64_t local_rej_arc       = 0;
    uint64_t local_scored        = 0;

    // 3D. Parallel L2-Resident `ShipTargetHotEntry` Fast Path (`g_bInParallelBlock == 1`)
    S9bTargetListHotSlice* const hot_slice = in_par ? get_or_build_hot_slice(ts, epoch, view) : nullptr;
    if (hot_slice != nullptr) {
        ++ts->select_parallel_hot_runs;
        const ShipTargetHotEntry* const entries  = hot_slice->entries;
        const uint32_t* const           orig_idx = hot_slice->orig_indices;
        const uint32_t                  n_valid  = hot_slice->valid_count;
        const int32_t                   common_vs_mod = hot_slice->common_vs_mod_id;
        const uint8_t* const            attr_base = view->attr_begin;

        for (uint32_t i = 0; i < n_valid; ++i) {
            if (i + 4u < n_valid) {
                _mm_prefetch(reinterpret_cast<const char*>(&entries[i + 4u]), _MM_HINT_T0);
            }
            ++local_scanned;
            const ShipTargetHotEntry& e = entries[i];

            if (e.ship_handle == attacker_handle) {
                ++local_rej_self_size;
                continue;
            }
            if (allowed_sizes_cnt != 0 && !check_size_allowed(allowed_sizes_ptr, allowed_sizes_cnt, e.ship_size)) {
                ++local_rej_self_size;
                continue;
            }

            const int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(e.pos_x) - static_cast<uint64_t>(att_x));
            const int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(e.pos_y) - static_cast<uint64_t>(att_y));
            const int64_t dist_sq = s9b_weapon_range_dist_sq_exact(dx, dy);
            if (dist_sq < min_range_sq || dist_sq > max_range_sq) {
                ++local_rej_range;
                continue;
            }

            if (has_arc && !s9b_check_firing_arc_exact(
                    att_x, att_y, att_heading,
                    e.pos_x, e.pos_y, section_heading_off,
                    firing_arc, two_pi, g_s9b.fn_fixed_atan2)) {
                ++local_rej_arc;
                continue;
            }

            ++local_scored;
            int32_t vs_mod_id        = common_vs_mod;
            int64_t evasion          = static_cast<int64_t>(e.evasion_i32);
            int64_t weight_mult      = static_cast<int64_t>(e.weight_mult_i32);
            int64_t shield_hardening = 0;
            int64_t armor_hardening  = 0;
            int64_t size_factor      = ((e.hot_flags & kS9bHotFlagSizeFactorExact) != 0u)
                ? (static_cast<int64_t>(e.size_factor_units) * s9b_rva::kFixedScale)
                : 0LL;

            if ((e.hot_flags & kS9bHotFlagFastAttrExact) == 0u ||
                (e.hot_flags & kS9bHotFlagSizeFactorExact) == 0u) {
                const uint8_t* const attr = attr_base + static_cast<size_t>(orig_idx[i]) * 64u;
                vs_mod_id        = *reinterpret_cast<const int32_t*>(attr + 0x38u);
                evasion          = *reinterpret_cast<const int64_t*>(attr + 0x28u);
                weight_mult      = *reinterpret_cast<const int64_t*>(attr + 0x30u);
                shield_hardening = *reinterpret_cast<const int64_t*>(attr + 0x18u);
                armor_hardening  = *reinterpret_cast<const int64_t*>(attr + 0x20u);
                size_factor      = *reinterpret_cast<const int64_t*>(attr + 0x10u);
            }

            const S9bPrecomputedWpnProfile& prof = get_or_build_wpn_profile(
                ts, *inv, attacker_ship, wctx, tmpl, vs_mod_id, e.target_flags);

            int64_t score = eval_candidate_score_core(
                prof,
                base_accuracy,
                base_tracking,
                size_weights_data,
                size_weights_cnt,
                size_factor_cap,
                no_shield_mult,
                e.ship_size,
                e.cur_hull,
                e.cur_shield,
                e.cur_armor,
                size_factor,
                shield_hardening,
                armor_hardening,
                evasion,
                weight_mult,
                (e.hot_flags & kS9bHotFlagLeZero5e8) != 0u);

            if (sticky_can_match_ship) {
                bool is_sticky_match = false;
                if (sticky_is_null_ship || e.ship_handle == sticky_handle_fast) {
                    const uint8_t* const resolved = resolve_ship_fast(ship_pool, null_ship, e.ship_handle);
                    is_sticky_match = (resolved != nullptr) &&
                                      ((resolved + s9b_rva::kShipTargetableOff) == cur_target_obj);
                }
                if (is_sticky_match) {
                    score = s9b_fixed_mul_exact(score, sticky_mult);
                }
            }

            if (score <= best_score) {
                continue;
            }

            if (targeting_mode == 1 && prev_cnt > 0 &&
                prev_targets_contains_ship(prev_arr, prev_cnt, e.ship_handle)) {
                score = s9b_fixed_mul_exact(score, spread_mult);
                if (score <= best_score) {
                    continue;
                }
            }

            best_score  = score;
            best_type   = 0;
            best_handle = e.ship_handle;
        }
    } else {
        // 3E. Serial-Phase Mutation-Safe Live Path (`g_bInParallelBlock == 0` or VM pressure)
        // Never reads cached hull/shield/alive across calls; resolves live `CShip*` only after
        // hoisted handle, gal_obj, ship_size, range, and firing-arc filters succeed!
        ++ts->select_serial_live_runs;
        const uint8_t* const info_base = view->info_begin;
        const uint8_t* const attr_base = view->attr_begin;

        for (const int32_t* p = view->idx_begin; p != view->idx_end; ++p) {
            ++local_scanned;
            const size_t   byte_off = static_cast<size_t>(static_cast<int64_t>(*p)) * 64u;
            const uint8_t* info     = info_base + byte_off;

            const uint32_t tgt_handle = *reinterpret_cast<const uint32_t*>(info + 0x38u);
            if (tgt_handle == attacker_handle) {
                ++local_rej_self_size;
                continue;
            }
            if (*reinterpret_cast<const int32_t*>(info + 0x28u) == -1) {
                continue;
            }
            const void* const tgt_size = *reinterpret_cast<const void* const*>(info + 0x00u);
            if (allowed_sizes_cnt != 0 && !check_size_allowed(allowed_sizes_ptr, allowed_sizes_cnt, tgt_size)) {
                ++local_rej_self_size;
                continue;
            }

            const int64_t tgt_x = *reinterpret_cast<const int64_t*>(info + 0x10u);
            const int64_t tgt_y = *reinterpret_cast<const int64_t*>(info + 0x18u);
            const int64_t dx    = static_cast<int64_t>(static_cast<uint64_t>(tgt_x) - static_cast<uint64_t>(att_x));
            const int64_t dy    = static_cast<int64_t>(static_cast<uint64_t>(tgt_y) - static_cast<uint64_t>(att_y));
            const int64_t d2    = s9b_weapon_range_dist_sq_exact(dx, dy);
            if (d2 < min_range_sq || d2 > max_range_sq) {
                ++local_rej_range;
                continue;
            }

            if (has_arc && !s9b_check_firing_arc_exact(
                    att_x, att_y, att_heading,
                    tgt_x, tgt_y, section_heading_off,
                    firing_arc, two_pi, g_s9b.fn_fixed_atan2)) {
                ++local_rej_arc;
                continue;
            }

            ++local_scored;
            const uint8_t* const attr     = attr_base + byte_off;
            const uint8_t* const tgt_ship = resolve_ship_fast(ship_pool, null_ship, tgt_handle);

            const int32_t  vs_mod_id   = *reinterpret_cast<const int32_t*>(attr + 0x38u);
            const uint16_t tgt_flags   = *reinterpret_cast<const uint16_t*>(attr + 0x3cu);
            const S9bPrecomputedWpnProfile& prof = get_or_build_wpn_profile(
                ts, *inv, attacker_ship, wctx, tmpl, vs_mod_id, tgt_flags);

            const int64_t cur_hull = tgt_ship
                ? *reinterpret_cast<const int64_t*>(tgt_ship + s9b_rva::kShipCurHullOff)
                : 0LL;
            const bool le_zero_5e8 = tgt_ship
                ? (*reinterpret_cast<const int64_t*>(tgt_ship + s9b_rva::kShipShieldVal5e8Off) <= 0)
                : true;

            int64_t score = eval_candidate_score_core(
                prof,
                base_accuracy,
                base_tracking,
                size_weights_data,
                size_weights_cnt,
                size_factor_cap,
                no_shield_mult,
                tgt_size,
                cur_hull,
                *reinterpret_cast<const int64_t*>(attr + 0x00u),
                *reinterpret_cast<const int64_t*>(attr + 0x08u),
                *reinterpret_cast<const int64_t*>(attr + 0x10u),
                *reinterpret_cast<const int64_t*>(attr + 0x18u),
                *reinterpret_cast<const int64_t*>(attr + 0x20u),
                *reinterpret_cast<const int64_t*>(attr + 0x28u),
                *reinterpret_cast<const int64_t*>(attr + 0x30u),
                le_zero_5e8);

            if (check_sticky) {
                const void* const cand_obj = tgt_ship ? (tgt_ship + s9b_rva::kShipTargetableOff) : nullptr;
                if (cand_obj == cur_target_obj) {
                    score = s9b_fixed_mul_exact(score, sticky_mult);
                }
            }

            if (score <= best_score) {
                continue;
            }

            if (targeting_mode == 1 && prev_cnt > 0 &&
                prev_targets_contains_ship(prev_arr, prev_cnt, tgt_handle)) {
                score = s9b_fixed_mul_exact(score, spread_mult);
                if (score <= best_score) {
                    continue;
                }
            }

            best_score  = score;
            best_type   = 0;
            best_handle = tgt_handle;
        }
    }

    ts->candidates_scanned    += local_scanned;
    ts->rejected_self_or_size += local_rej_self_size;
    ts->rejected_range        += local_rej_range;
    ts->rejected_arc          += local_rej_arc;
    ts->candidates_scored     += local_scored;

    // 4. Final `0x009b0730(best_type, best_handle)->vfn[15]()` validation (`0x00bb90a4..0x00bb90d9`)
    if (g_s9b.fn_resolve_target_obj) {
        const void* const final_obj = g_s9b.fn_resolve_target_obj(best_type, best_handle);
        if (final_obj != nullptr && call_vfn_bool(final_obj, 0x78u)) {
            out.type   = best_type;
            out.handle = best_handle;
        }
    } else if (best_type != 3) {
        out.type   = best_type;
        out.handle = best_handle;
    }

    if (can_share_same_wpn) {
        S9bSameWeaponResultCache& sw = ts->same_wpn;
        sw.valid               = true;
        sw.epoch               = epoch;
        sw.attacker_ship       = attacker_ship;
        sw.attacker_fleet      = attacker_flt;
        sw.wctx                = wctx;
        sw.tmpl                = tmpl;
        sw.idx_begin           = view->idx_begin;
        sw.idx_end             = view->idx_end;
        sw.info_begin          = view->info_begin;
        sw.attr_begin          = view->attr_begin;
        sw.wpn_ship_handle     = wpn_ship_handle;
        sw.focus_type          = focus_type;
        sw.focus_handle        = focus_handle;
        sw.ship_flags_510      = ship_flags_510;
        sw.has_arc             = has_arc;
        sw.section_heading_off = section_heading_off;
        sw.has_sticky          = has_sticky;
        sw.sticky_target_obj   = cur_target_obj;
        sw.targeting_mode      = targeting_mode;
        sw.result_type         = out.type;
        sw.result_handle       = out.handle;
    }

    return out;
}

// ============================================================================
// Core Implementation of S9B2 (`0x00bb95c0`): Standalone Score Evaluation
// ============================================================================

int64_t eval_standalone_score_fast(
    S9bThreadState* ts,
    const uint8_t*  weapon,
    const uint8_t*  wctx,
    const uint8_t*  info,
    const uint8_t*  attr) noexcept
{
    const auto* const tmpl          = *reinterpret_cast<const uint8_t* const*>(weapon + s9b_rva::kWeaponTemplateOff);
    const auto* const attacker_ship = *reinterpret_cast<const uint8_t* const*>(wctx + 0x68u);
    const uint32_t    tgt_handle    = *reinterpret_cast<const uint32_t*>(info + 0x38u);
    const uint8_t*    tgt_ship      = resolve_ship_fast(read_ship_pool(), read_null_ship(), tgt_handle);

    const bool     in_par = is_in_parallel_block();
    const uint64_t epoch  = in_par ? read_subtick_epoch() : 0ULL;

    S9bWpnSharedInvariantCache local_inv{};
    S9bWpnSharedInvariantCache* inv = &local_inv;
    if (in_par) {
        inv = &ts->wpn_inv;
        if (inv->epoch != epoch ||
            inv->attacker_ship != attacker_ship ||
            inv->wctx != wctx ||
            inv->tmpl != tmpl) {
            inv->epoch           = epoch;
            inv->attacker_ship   = attacker_ship;
            inv->wctx            = wctx;
            inv->tmpl            = tmpl;
            inv->wpn_ship_handle = 0xFFFFFFFFu;
            inv->range_valid     = false;
            inv->att_pos_valid   = false;
            inv->att_ang_valid   = false;
            inv->profile_count   = 0;
            inv->profile_Victim  = 0;
        }
    }

    const int32_t  vs_mod_id = *reinterpret_cast<const int32_t*>(attr + 0x38u);
    const uint16_t tgt_flags = *reinterpret_cast<const uint16_t*>(attr + 0x3cu);
    const S9bPrecomputedWpnProfile& prof = get_or_build_wpn_profile(
        ts, *inv, attacker_ship, wctx, tmpl, vs_mod_id, tgt_flags);

    const int64_t  base_accuracy     = *reinterpret_cast<const int64_t*>(tmpl + s9b_rva::kTmplAccuracyOff);
    const int64_t  base_tracking     = *reinterpret_cast<const int64_t*>(tmpl + s9b_rva::kTmplTrackingOff);
    const int32_t  size_weights_cnt  = *reinterpret_cast<const int32_t*>(tmpl + s9b_rva::kTmplSizeWeightsSizeOff);
    const uint8_t* size_weights_data = (size_weights_cnt > 0)
        ? *reinterpret_cast<const uint8_t* const*>(tmpl + s9b_rva::kTmplSizeWeightsDataOff)
        : nullptr;

    const int64_t size_factor_cap = g_s9b.p_size_factor_cap ? *g_s9b.p_size_factor_cap : 1000000LL;
    const int64_t no_shield_mult  = g_s9b.p_no_shield_mult  ? *g_s9b.p_no_shield_mult  : s9b_rva::kFixedScale;

    const int64_t cur_hull = tgt_ship
        ? *reinterpret_cast<const int64_t*>(tgt_ship + s9b_rva::kShipCurHullOff)
        : 0LL;
    const bool le_zero_5e8 = tgt_ship
        ? (*reinterpret_cast<const int64_t*>(tgt_ship + s9b_rva::kShipShieldVal5e8Off) <= 0)
        : true;

    return eval_candidate_score_core(
        prof,
        base_accuracy,
        base_tracking,
        size_weights_data,
        size_weights_cnt,
        size_factor_cap,
        no_shield_mult,
        *reinterpret_cast<const void* const*>(info + 0x00u),
        cur_hull,
        *reinterpret_cast<const int64_t*>(attr + 0x00u),
        *reinterpret_cast<const int64_t*>(attr + 0x08u),
        *reinterpret_cast<const int64_t*>(attr + 0x10u),
        *reinterpret_cast<const int64_t*>(attr + 0x18u),
        *reinterpret_cast<const int64_t*>(attr + 0x20u),
        *reinterpret_cast<const int64_t*>(attr + 0x28u),
        *reinterpret_cast<const int64_t*>(attr + 0x30u),
        le_zero_5e8);
}

// ============================================================================
// Core Implementation of S9B4 (`0x00bba0c0`): PopulateTargetCacheEntry
// ============================================================================

void populate_target_cache_entry_fast(
    const void*    ctx_ptr_ptr,
    const int32_t* idx_ptr) noexcept
{
    const auto* const r12   = *reinterpret_cast<const uint8_t* const*>(ctx_ptr_ptr);
    const int64_t     off64 = static_cast<int64_t>(*idx_ptr) * 64LL;
    const auto* const cache = *reinterpret_cast<const uint8_t* const*>(r12);

    uint8_t* const r14 = *reinterpret_cast<uint8_t* const*>(cache + 0x80u) + off64;
    uint8_t* const r15 = *reinterpret_cast<uint8_t* const*>(cache + 0x98u) + off64;

    const uint32_t ship_handle = *reinterpret_cast<const uint32_t*>(r14 + 0x38u);
    const uint8_t* const ship  = resolve_ship_fast(read_ship_pool(), read_null_ship(), ship_handle);

    const int32_t  orig_vs_mod_id = *reinterpret_cast<const int32_t*>(r15 + 0x38u);
    const uint16_t orig_attr_flgs = *reinterpret_cast<const uint16_t*>(r15 + 0x3cu);

    // Single virtual call to (ship + 0x518)->vfn[2] (eliminates duplicate call in 0x00bb5fc0!)
    const uint8_t* const sec_arr = call_vfn_sec_arr(ship + s9b_rva::kShipSectionMgrOff, 0x10u);
    const int32_t  sec_idx = *reinterpret_cast<const int32_t*>(ship + s9b_rva::kShipDesignIdxOff);
    const int32_t  sec_cnt = *reinterpret_cast<const int32_t*>(sec_arr + 0x2cu);
    const uint8_t* const sec_base = *reinterpret_cast<const uint8_t* const*>(sec_arr + 0x20u);
    const uint8_t* const sec_entry = (sec_idx >= 0 && sec_idx < sec_cnt)
        ? (sec_base + static_cast<size_t>(sec_idx) * 0x110u)
        : sec_base;
    const uint8_t* const ship_size_def = *reinterpret_cast<const uint8_t* const*>(sec_entry + 0x08u);

    uint16_t flags_w = orig_attr_flgs;
    if (ship_size_def[0x9f8u] == 0x0au) {
        flags_w = static_cast<uint16_t>(flags_w | 0x0010u);
    }
    const uint64_t mask_100 = *reinterpret_cast<const uint64_t*>(ship_size_def + 0x100u);
    if (((mask_100 >> 14u) & 1ULL) != 0ULL) {
        flags_w = static_cast<uint16_t>(flags_w | 0x0020u);
    }
    if (((mask_100 >> 27u) & 1ULL) != 0ULL) {
        flags_w = static_cast<uint16_t>(flags_w | 0x0040u);
    }

    // Single virtual call to (ship + 0x20)->vfn[1] (eliminates duplicate calls in 0x00bb5fc0!)
    const uint8_t* const coord     = call_vfn_coord(ship + s9b_rva::kShipTargetableOff, 0x08u);
    const int64_t* const center_xy = *reinterpret_cast<const int64_t* const*>(r12 + 0x08u);

    const int64_t sx = *reinterpret_cast<const int64_t*>(coord + 0x08u);
    const int64_t sy = *reinterpret_cast<const int64_t*>(coord + 0x10u);
    const int64_t sz = *reinterpret_cast<const int64_t*>(coord + 0x18u);

    int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(center_xy[0]) - static_cast<uint64_t>(sx));
    if (dx < 0) dx = static_cast<int64_t>(0ULL - static_cast<uint64_t>(dx));
    int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(center_xy[1]) - static_cast<uint64_t>(sy));
    if (dy < 0) dy = static_cast<int64_t>(0ULL - static_cast<uint64_t>(dy));

    // Preserve [r14 + 0x08] (embedded CCoordinate vtable) and trailing padding, exact to 0x00bba1cf..0x00bba224!
    *reinterpret_cast<const void**>(r14 + 0x00u) = ship_size_def;
    *reinterpret_cast<int64_t*>(r14 + 0x10u)     = sx;
    *reinterpret_cast<int64_t*>(r14 + 0x18u)     = sy;
    *reinterpret_cast<int64_t*>(r14 + 0x20u)     = sz;
    *reinterpret_cast<int32_t*>(r14 + 0x28u)     = *reinterpret_cast<const int32_t*>(coord + 0x20u);
    r14[0x2cu]                                   = coord[0x24u];
    r14[0x2du]                                   = coord[0x25u];
    *reinterpret_cast<int64_t*>(r14 + 0x30u)     = static_cast<int64_t>(static_cast<uint64_t>(dy) + static_cast<uint64_t>(dx));
    *reinterpret_cast<uint32_t*>(r14 + 0x38u)    = *reinterpret_cast<const uint32_t*>(ship + s9b_rva::kShipHandleOff);

    if (g_s9b.fn_fill_target_attr) {
        alignas(16) uint8_t tmp_attr[64]{};
        const void* const ret_attr = g_s9b.fn_fill_target_attr(tmp_attr, ship, flags_w, orig_vs_mod_id);
        std::memcpy(r15, ret_attr ? ret_attr : tmp_attr, 64u);
    }
}

} // namespace

// ============================================================================
// Pure Exact Mathematical Helpers (100% Bit-Exact to Stellaris v4.6.2)
// ============================================================================

int64_t s9b_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kMulOff   = 0xb504f333ULL;
    constexpr uint64_t kMulSpan  = 0x16a09e666ULL;
    constexpr int64_t  kMagicDiv = 0x29f16b11c6d1e109LL;

    if ((static_cast<uint64_t>(a) + kMulOff) <= kMulSpan &&
        (static_cast<uint64_t>(b) + kMulOff) <= kMulSpan) {
        const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b));
        const int64_t rdx  = __mulh(prod, kMagicDiv);
        return (rdx >> 14) + static_cast<int64_t>(static_cast<uint64_t>(rdx) >> 63u);
    }

    const int64_t r8   = (a >= b) ? a : b;
    const int64_t r9   = (a >= b) ? b : a;
    const int64_t rdx1 = __mulh(r8, kMagicDiv);
    const int64_t rcx  = (rdx1 >> 14) + static_cast<int64_t>(static_cast<uint64_t>(rdx1) >> 63u);
    const int64_t rem  = static_cast<int64_t>(static_cast<uint64_t>(r8) - static_cast<uint64_t>(rcx) * 0x186a0ULL);

    const int64_t rem_prod = static_cast<int64_t>(static_cast<uint64_t>(rem) * static_cast<uint64_t>(r9));
    const int64_t q_prod   = static_cast<int64_t>(static_cast<uint64_t>(r9) * static_cast<uint64_t>(rcx));
    const int64_t rdx2     = __mulh(rem_prod, kMagicDiv);
    const int64_t d2       = (rdx2 >> 14) + static_cast<int64_t>(static_cast<uint64_t>(rdx2) >> 63u);
    return static_cast<int64_t>(static_cast<uint64_t>(d2) + static_cast<uint64_t>(q_prod));
}

int64_t s9b_avg_weapon_dmg_exact(int64_t min_dmg, int64_t delta_dmg) noexcept {
    // Exact replica of 0x00730500..0x007305fc: min_dmg + fixed_div(delta_dmg, 2.0)
    constexpr uint64_t kDivOff   = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan  = 0xa7c5ac471b46ULL;
    constexpr int64_t  kMagicDiv = 0x29f16b11c6d1e109LL;

    if ((static_cast<uint64_t>(delta_dmg) + kDivOff) <= kDivSpan) {
        const int64_t r8  = static_cast<int64_t>(static_cast<uint64_t>(delta_dmg) * 0x186a0ULL);
        const int64_t rdx = __mulh(r8, kMagicDiv);
        const int64_t q   = (rdx >> 15) + static_cast<int64_t>(static_cast<uint64_t>(rdx) >> 63u);
        return static_cast<int64_t>(static_cast<uint64_t>(min_dmg) + static_cast<uint64_t>(q));
    }

    const int64_t hi0  = __mulh(delta_dmg, kMagicDiv);
    const int64_t q0   = (hi0 >> 14) + static_cast<int64_t>(static_cast<uint64_t>(hi0) >> 63u);
    const int64_t n_hi = static_cast<int64_t>(static_cast<uint64_t>(q0) * 0x186a0ULL);
    const int64_t n_lo = static_cast<int64_t>(static_cast<uint64_t>(delta_dmg) - static_cast<uint64_t>(n_hi));

    const int64_t hi1  = __mulh(n_hi, kMagicDiv);
    const int64_t r10  = (hi1 >> 15) + static_cast<int64_t>(static_cast<uint64_t>(hi1) >> 63u);
    const int64_t r8   = static_cast<int64_t>(static_cast<uint64_t>(n_hi) - static_cast<uint64_t>(r10) * 0x30d40ULL);

    const int64_t c1   = static_cast<int64_t>(static_cast<uint64_t>(n_lo) * 0x186a0ULL);
    const int64_t hi2  = __mulh(c1, kMagicDiv);
    const int64_t p2   = (hi2 >> 15) + static_cast<int64_t>(static_cast<uint64_t>(hi2) >> 63u);

    const int64_t c2   = static_cast<int64_t>(static_cast<uint64_t>(r8) * 0x186a0ULL);
    const int64_t hi3  = __mulh(c2, kMagicDiv);
    const int64_t p3   = (hi3 >> 15) + static_cast<int64_t>(static_cast<uint64_t>(hi3) >> 63u);

    const int64_t p1   = static_cast<int64_t>(static_cast<uint64_t>(r10) * 0x186a0ULL);
    const int64_t half = static_cast<int64_t>(
        static_cast<uint64_t>(p3) + static_cast<uint64_t>(p2) + static_cast<uint64_t>(p1));
    return static_cast<int64_t>(static_cast<uint64_t>(min_dmg) + static_cast<uint64_t>(half));
}

int64_t s9b_euclid_dist_sq_exact(int64_t dx, int64_t dy) noexcept {
    // Exact replica of 0x003aa8f0
    const int64_t x2 = s9b_fixed_mul_exact(dx, dx);
    const int64_t y2 = s9b_fixed_mul_exact(dy, dy);
    return static_cast<int64_t>(static_cast<uint64_t>(y2) + static_cast<uint64_t>(x2));
}

int64_t s9b_weapon_range_dist_sq_exact(int64_t dx, int64_t dy) noexcept {
    // Exact replica of 0x0072ab13..0x0072ab6b (< 0x2710 small-delta zero clamp)
    const int64_t adx = (dx < 0) ? static_cast<int64_t>(0ULL - static_cast<uint64_t>(dx)) : dx;
    if (adx < 0x2710LL) {
        const int64_t ady = (dy < 0) ? static_cast<int64_t>(0ULL - static_cast<uint64_t>(dy)) : dy;
        if (ady < 0x2710LL) {
            return 0LL;
        }
    }
    return s9b_euclid_dist_sq_exact(dx, dy);
}

bool s9b_check_firing_arc_exact(
    int64_t att_x, int64_t att_y, int64_t att_heading,
    int64_t tgt_x, int64_t tgt_y, int64_t section_heading_off,
    int64_t firing_arc, int64_t two_pi,
    int64_t* (__fastcall* fn_atan2)(int64_t* out, const int64_t* y, const int64_t* x)) noexcept
{
    // Exact replica of 0x0072abb0..0x0072add3
    if (firing_arc <= 0 || !fn_atan2) {
        return true;
    }
    const int64_t vec_y = static_cast<int64_t>(static_cast<uint64_t>(att_y) - static_cast<uint64_t>(tgt_y));
    const int64_t vec_x = static_cast<int64_t>(static_cast<uint64_t>(att_x) - static_cast<uint64_t>(tgt_x));
    int64_t atan_out = 0;
    const int64_t* const ret = fn_atan2(&atan_out, &vec_y, &vec_x);
    const int64_t atan_val = ret ? *ret : atan_out;

    const int64_t rbx = static_cast<int64_t>(
        static_cast<uint64_t>(atan_val) - static_cast<uint64_t>(s9b_rva::kFixedHalfPiOff));
    const int64_t rdx = static_cast<int64_t>(
        static_cast<uint64_t>(section_heading_off) -
        static_cast<uint64_t>(rbx) -
        static_cast<uint64_t>(s9b_rva::kFixedPiWrap));
    int64_t ang = static_cast<int64_t>(static_cast<uint64_t>(att_heading) + static_cast<uint64_t>(rdx));

    if (two_pi > 0) {
        while (ang > s9b_rva::kFixedPiWrap) {
            ang = static_cast<int64_t>(static_cast<uint64_t>(ang) - static_cast<uint64_t>(two_pi));
        }
        while (ang < -s9b_rva::kFixedPiWrap) {
            ang = static_cast<int64_t>(static_cast<uint64_t>(ang) + static_cast<uint64_t>(two_pi));
        }
    }

    const int64_t abs_ang  = (ang < 0) ? static_cast<int64_t>(0ULL - static_cast<uint64_t>(ang)) : ang;
    const int64_t half_arc = s9b_fixed_mul_exact(firing_arc, s9b_rva::kFixedHalf);
    return abs_ang <= half_arc;
}

// ============================================================================
// Production Detour Entry Points (S9B1 .. S9B4)
// ============================================================================

S9bCombatTarget* __fastcall s9b_detour_select_weapon_target(
    const void* prev_holder, S9bCombatTarget* out_tgt, void* weapon,
    const void* wctx, const S9bTargetListView* view)
{
    S9bThreadState* const ts = get_s9b_thread_state();
    if (ts->in_verify && g_s9b.orig_select_target != nullptr) {
        return g_s9b.orig_select_target(prev_holder, out_tgt, weapon, wctx, view);
    }

    ++ts->select_calls;
    const S9bCombatTarget fast_res = eval_select_weapon_target_fast(ts, prev_holder, weapon, wctx, view);

    if (should_verify_now(ts) && g_s9b.orig_select_target != nullptr) {
        ts->in_verify = true;
        S9bCombatTarget ref_res{};
        g_s9b.orig_select_target(prev_holder, &ref_res, weapon, wctx, view);
        ts->in_verify = false;

        const bool ok = (fast_res.vtable == ref_res.vtable) &&
                        (fast_res.type   == ref_res.type) &&
                        (fast_res.handle == ref_res.handle);
        record_verify_result("S9B1_SelectWeaponTarget", ok);
        if (!ok) {
            *out_tgt = ref_res;
            return out_tgt;
        }
    }

    *out_tgt = fast_res;
    return out_tgt;
}

int64_t* __fastcall s9b_detour_eval_weapon_target_score(
    int64_t* out_score, void* weapon, const void* wctx,
    const void* info64, const void* attr64)
{
    S9bThreadState* const ts = get_s9b_thread_state();
    if (ts->in_verify && g_s9b.orig_eval_score != nullptr) {
        return g_s9b.orig_eval_score(out_score, weapon, wctx, info64, attr64);
    }

    ++ts->standalone_score_calls;
    const int64_t fast_score = eval_standalone_score_fast(
        ts,
        static_cast<const uint8_t*>(weapon),
        static_cast<const uint8_t*>(wctx),
        static_cast<const uint8_t*>(info64),
        static_cast<const uint8_t*>(attr64));

    if (should_verify_now(ts) && g_s9b.orig_eval_score != nullptr) {
        ts->in_verify = true;
        int64_t ref_score = 0;
        g_s9b.orig_eval_score(&ref_score, weapon, wctx, info64, attr64);
        ts->in_verify = false;

        const bool ok = (fast_score == ref_score);
        record_verify_result("S9B2_EvalWeaponTargetScore", ok);
        if (!ok) {
            *out_score = ref_score;
            return out_score;
        }
    }

    *out_score = fast_score;
    return out_score;
}

S9bCombatTarget* __fastcall s9b_detour_select_pd_target(
    S9bCombatTarget* out_tgt, const void* fleet, const void* att_coord,
    const void* allowed_types_arr)
{
    S9bThreadState* const ts = get_s9b_thread_state();
    if (ts->in_verify && g_s9b.orig_select_pd != nullptr) {
        return g_s9b.orig_select_pd(out_tgt, fleet, att_coord, allowed_types_arr);
    }

    ++ts->pd_calls;
    const S9bCombatTarget fast_res = eval_select_pd_fast(
        ts,
        static_cast<const uint8_t*>(fleet),
        static_cast<const uint8_t*>(att_coord),
        static_cast<const uint8_t*>(allowed_types_arr));

    if (should_verify_now(ts) && g_s9b.orig_select_pd != nullptr) {
        ts->in_verify = true;
        S9bCombatTarget ref_res{};
        g_s9b.orig_select_pd(&ref_res, fleet, att_coord, allowed_types_arr);
        ts->in_verify = false;

        const bool ok = (fast_res.vtable == ref_res.vtable) &&
                        (fast_res.type   == ref_res.type) &&
                        (fast_res.handle == ref_res.handle);
        record_verify_result("S9B3_SelectPdTarget", ok);
        if (!ok) {
            *out_tgt = ref_res;
            return out_tgt;
        }
    }

    *out_tgt = fast_res;
    return out_tgt;
}

void __fastcall s9b_detour_populate_target_cache(
    const void* ctx_ptr_ptr, void* unused_rdx, const int32_t* idx_ptr)
{
    S9bThreadState* const ts = get_s9b_thread_state();
    if (ts->in_verify && g_s9b.orig_populate_cache != nullptr) {
        g_s9b.orig_populate_cache(ctx_ptr_ptr, unused_rdx, idx_ptr);
        return;
    }

    ++ts->cache_entry_populate_calls;
    if (should_verify_now(ts) && g_s9b.orig_populate_cache != nullptr) {
        const auto* const r12   = *reinterpret_cast<const uint8_t* const*>(ctx_ptr_ptr);
        const int64_t     off64 = static_cast<int64_t>(*idx_ptr) * 64LL;
        const auto* const cache = *reinterpret_cast<const uint8_t* const*>(r12);
        uint8_t* const    r14   = *reinterpret_cast<uint8_t* const*>(cache + 0x80u) + off64;
        uint8_t* const    r15   = *reinterpret_cast<uint8_t* const*>(cache + 0x98u) + off64;

        uint8_t pre_info[64];
        uint8_t pre_attr[64];
        std::memcpy(pre_info, r14, 64u);
        std::memcpy(pre_attr, r15, 64u);

        populate_target_cache_entry_fast(ctx_ptr_ptr, idx_ptr);

        uint8_t fast_info[64];
        uint8_t fast_attr[64];
        std::memcpy(fast_info, r14, 64u);
        std::memcpy(fast_attr, r15, 64u);

        std::memcpy(r14, pre_info, 64u);
        std::memcpy(r15, pre_attr, 64u);

        ts->in_verify = true;
        g_s9b.orig_populate_cache(ctx_ptr_ptr, unused_rdx, idx_ptr);
        ts->in_verify = false;

        const bool ok_info =
            (std::memcmp(fast_info + 0x00u, r14 + 0x00u, 0x2Eu) == 0) &&
            (std::memcmp(fast_info + 0x30u, r14 + 0x30u, 0x0Cu) == 0);
        const bool ok_attr = (std::memcmp(fast_attr, r15, 0x3Eu) == 0);
        const bool ok = ok_info && ok_attr;
        record_verify_result("S9B4_PopulateTargetCache", ok);
        return;
    }

    populate_target_cache_entry_fast(ctx_ptr_ptr, idx_ptr);
}

// ============================================================================
// Stage 9B Lifecycle, Telemetry & Verification Table API
// ============================================================================

size_t get_s9b_weapon_target_verify_table(const VerifyEntry** out_entries) noexcept {
    if (out_entries != nullptr) {
        *out_entries = kS9bVerifyTable;
    }
    return sizeof(kS9bVerifyTable) / sizeof(kS9bVerifyTable[0]);
}

S9bWeaponTargetStatsSnapshot get_s9b_weapon_target_stats() noexcept {
    S9bWeaponTargetStatsSnapshot snap{};
    snap.enabled        = g_s9b.enabled;
    snap.installed      = g_s9b.installed;
    snap.fast_teb_tls   = g_s9b.fast_teb_tls;
    snap.verify_enabled = (g_s9b.verify_limit > 0u);
    snap.hooks_ok       = g_s9b.hooks_ok;
    snap.hooks_failed   = g_s9b.hooks_failed;

    auto accum = [&](const S9bThreadState& s) noexcept {
        snap.select_calls               += s.select_calls;
        snap.select_pd_delegated        += s.select_pd_delegated;
        snap.select_focus_hits          += s.select_focus_hits;
        snap.select_same_wpn_cache_hits += s.select_same_wpn_cache_hits;
        snap.select_parallel_hot_runs   += s.select_parallel_hot_runs;
        snap.select_serial_live_runs    += s.select_serial_live_runs;
        snap.hot_slice_hits             += s.hot_slice_hits;
        snap.hot_slice_builds           += s.hot_slice_builds;
        snap.hot_entries_built          += s.hot_entries_built;
        snap.candidates_scanned         += s.candidates_scanned;
        snap.rejected_self_or_size      += s.rejected_self_or_size;
        snap.rejected_range             += s.rejected_range;
        snap.rejected_arc               += s.rejected_arc;
        snap.candidates_scored          += s.candidates_scored;
        snap.wpn_profile_cache_hits     += s.wpn_profile_cache_hits;
        snap.wpn_profile_cache_misses   += s.wpn_profile_cache_misses;
        snap.standalone_score_calls     += s.standalone_score_calls;
        snap.pd_calls                   += s.pd_calls;
        snap.pd_hot_cache_hits          += s.pd_hot_cache_hits;
        snap.pd_hot_cache_builds        += s.pd_hot_cache_builds;
        snap.cache_entry_populate_calls += s.cache_entry_populate_calls;
    };

    for (const S9bThreadState* cur = g_s9b.tls_head.load(std::memory_order_acquire);
         cur != nullptr;
         cur = cur->next) {
        accum(*cur);
    }
    accum(g_s9b.fallback_tls);

    snap.verify_checks     = g_s9b.verify_checks.load(std::memory_order_relaxed);
    snap.verify_mismatches = g_s9b.verify_mismatches.load(std::memory_order_relaxed);
    return snap;
}

OptModuleResult init_s9b_weapon_target(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s9b_weapon_target";

    release_all_tls_states();
    g_s9b.enabled      = false;
    g_s9b.installed    = false;
    g_s9b.test_mode    = false;
    g_s9b.hooks_ok     = 0;
    g_s9b.hooks_failed = 0;
    g_s9b.exe_base     = ctx.exe_base;
    g_s9b.log_fn       = ctx.log_fn;
    g_s9b.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9b.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9b.verify_logs_emitted.store(0u, std::memory_order_relaxed);

    if (!mts_env_bool(L"MTS_OPT_S9B_WEAPON_TARGET", true)) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S9B_WEAPON_TARGET=0)");
        return res;
    }

    g_s9b.verify_limit = query_s9b_verify_limit();
    g_s9b.enabled      = true;
    res.enabled        = true;

    if (ctx.exe_base == 0u) {
        res.hooks_failed   = 1u;
        g_s9b.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "failed: exe_base == 0");
        return res;
    }

    if (g_s9b.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s9b.tls_idx      = TlsAlloc();
        g_s9b.fast_teb_tls = probe_fast_teb_tls(g_s9b.tls_idx);
    } else {
        TlsSetValue(g_s9b.tls_idx, nullptr);
    }

    bind_exe_pointers(ctx.exe_base);
    const HookTxMark tx = mts_hook_tx_begin();

    if (mts_install_detour(
            "S9B1_SelectWeaponTarget",
            ctx.exe_base + s9b_rva::kS9bSelectWeaponTarget,
            reinterpret_cast<void*>(&s9b_detour_select_weapon_target),
            reinterpret_cast<void**>(&g_s9b.orig_select_target),
            kSigS9bSelectWeaponTarget,
            sizeof(kSigS9bSelectWeaponTarget))) {
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    if (mts_install_detour(
            "S9B2_EvalWeaponTargetScore",
            ctx.exe_base + s9b_rva::kS9bEvalWeaponTargetScore,
            reinterpret_cast<void*>(&s9b_detour_eval_weapon_target_score),
            reinterpret_cast<void**>(&g_s9b.orig_eval_score),
            kSigS9bEvalWeaponTargetScore,
            sizeof(kSigS9bEvalWeaponTargetScore))) {
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    if (mts_install_detour(
            "S9B3_SelectPdTarget",
            ctx.exe_base + s9b_rva::kS9bSelectPdTarget,
            reinterpret_cast<void*>(&s9b_detour_select_pd_target),
            reinterpret_cast<void**>(&g_s9b.orig_select_pd),
            kSigS9bSelectPdTarget,
            sizeof(kSigS9bSelectPdTarget))) {
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    if (mts_install_detour(
            "S9B4_PopulateTargetCache",
            ctx.exe_base + s9b_rva::kS9bPopulateTargetCache,
            reinterpret_cast<void*>(&s9b_detour_populate_target_cache),
            reinterpret_cast<void**>(&g_s9b.orig_populate_cache),
            kSigS9bPopulateTargetCache,
            sizeof(kSigS9bPopulateTargetCache))) {
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s9b.orig_select_target  = nullptr;
        g_s9b.orig_eval_score     = nullptr;
        g_s9b.orig_select_pd      = nullptr;
        g_s9b.orig_populate_cache = nullptr;
        res.hooks_ok              = 0u;
    }

    res.installed      = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_s9b.installed    = res.installed;
    g_s9b.hooks_ok     = res.hooks_ok;
    g_s9b.hooks_failed = res.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "hooks=%u/%u teb_tls=%u verify=%s",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        g_s9b.fast_teb_tls ? 1u : 0u,
        g_s9b.verify_limit > 0u ? "on" : "off");
    return res;
}

void shutdown_s9b_weapon_target(bool process_terminating) {
    if (!g_s9b.enabled && !g_s9b.test_mode) {
        return;
    }
    g_s9b.enabled   = false;
    g_s9b.installed = false;
    g_s9b.test_mode = false;

    if (!process_terminating) {
        release_all_tls_states();
        if (g_s9b.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s9b.tls_idx);
            g_s9b.tls_idx      = TLS_OUT_OF_INDEXES;
            g_s9b.fast_teb_tls = false;
        }
    }
}

void append_s9b_weapon_target_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!buf || !pos || *pos + 1u >= buf_cap) {
        return;
    }
    const S9bWeaponTargetStatsSnapshot s = get_s9b_weapon_target_stats();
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
        "\"fast_teb_tls\": %s, "
        "\"verify_enabled\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"select_calls\": %llu, "
        "\"select_pd_delegated\": %llu, "
        "\"select_focus_hits\": %llu, "
        "\"select_same_wpn_cache_hits\": %llu, "
        "\"select_parallel_hot_runs\": %llu, "
        "\"select_serial_live_runs\": %llu, "
        "\"hot_slice_hits\": %llu, "
        "\"hot_slice_builds\": %llu, "
        "\"hot_entries_built\": %llu, "
        "\"candidates_scanned\": %llu, "
        "\"rejected_self_or_size\": %llu, "
        "\"rejected_range\": %llu, "
        "\"rejected_arc\": %llu, "
        "\"candidates_scored\": %llu, "
        "\"wpn_profile_cache_hits\": %llu, "
        "\"wpn_profile_cache_misses\": %llu, "
        "\"standalone_score_calls\": %llu, "
        "\"pd_calls\": %llu, "
        "\"pd_hot_cache_hits\": %llu, "
        "\"pd_hot_cache_builds\": %llu, "
        "\"cache_entry_populate_calls\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.select_calls),
        static_cast<unsigned long long>(s.select_pd_delegated),
        static_cast<unsigned long long>(s.select_focus_hits),
        static_cast<unsigned long long>(s.select_same_wpn_cache_hits),
        static_cast<unsigned long long>(s.select_parallel_hot_runs),
        static_cast<unsigned long long>(s.select_serial_live_runs),
        static_cast<unsigned long long>(s.hot_slice_hits),
        static_cast<unsigned long long>(s.hot_slice_builds),
        static_cast<unsigned long long>(s.hot_entries_built),
        static_cast<unsigned long long>(s.candidates_scanned),
        static_cast<unsigned long long>(s.rejected_self_or_size),
        static_cast<unsigned long long>(s.rejected_range),
        static_cast<unsigned long long>(s.rejected_arc),
        static_cast<unsigned long long>(s.candidates_scored),
        static_cast<unsigned long long>(s.wpn_profile_cache_hits),
        static_cast<unsigned long long>(s.wpn_profile_cache_misses),
        static_cast<unsigned long long>(s.standalone_score_calls),
        static_cast<unsigned long long>(s.pd_calls),
        static_cast<unsigned long long>(s.pd_hot_cache_hits),
        static_cast<unsigned long long>(s.pd_hot_cache_builds),
        static_cast<unsigned long long>(s.cache_entry_populate_calls),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

// ============================================================================
// Hermetic Unit-Test Harness Setup / Teardown
// ============================================================================

bool s9b_configure_test_harness(const S9bTestHarnessConfig& cfg) noexcept {
    release_all_tls_states();
    if (g_s9b.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s9b.tls_idx      = TlsAlloc();
        g_s9b.fast_teb_tls = probe_fast_teb_tls(g_s9b.tls_idx);
    } else {
        TlsSetValue(g_s9b.tls_idx, nullptr);
    }

    g_s9b.test_mode              = true;
    g_s9b.enabled                = true;
    g_s9b.installed              = true;
    g_s9b.hooks_ok               = 4u;
    g_s9b.hooks_failed           = 0u;
    g_s9b.test_cfg               = cfg;

    g_s9b.p_in_parallel_flag     = cfg.p_in_parallel_flag;
    g_s9b.p_rng_counter          = cfg.p_rng_counter;
    g_s9b.p_fixed_two_pi         = cfg.p_fixed_two_pi;
    g_s9b.p_size_factor_cap      = cfg.p_size_factor_cap;
    g_s9b.p_no_shield_mult       = cfg.p_no_shield_mult;
    g_s9b.p_sticky_mult          = cfg.p_sticky_mult;
    g_s9b.p_spread_mult          = cfg.p_spread_mult;
    g_s9b.vtable_combat_tgt      = cfg.vtable_combat_tgt;
    g_s9b.verify_limit           = cfg.verify_limit;

    g_s9b.fn_calc_range_sq       = cfg.fn_calc_range_sq;
    g_s9b.fn_check_focus_range   = cfg.fn_check_focus_range;
    g_s9b.fn_resolve_target_obj  = cfg.fn_resolve_target_obj;
    g_s9b.fn_get_wpn_cur_target  = cfg.fn_get_wpn_cur_target;
    g_s9b.fn_ship_get_fleet      = cfg.fn_ship_get_fleet;
    g_s9b.fn_apply_ship_wpn_mods = cfg.fn_apply_ship_wpn_mods;
    g_s9b.fn_fill_target_attr    = cfg.fn_fill_target_attr;
    g_s9b.fn_fixed_atan2         = cfg.fn_fixed_atan2;

    g_s9b.orig_select_target     = cfg.orig_select_target;
    g_s9b.orig_eval_score        = cfg.orig_eval_score;
    g_s9b.orig_select_pd         = cfg.orig_select_pd;
    g_s9b.orig_populate_cache    = cfg.orig_populate_cache;

    g_s9b.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9b.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9b.verify_logs_emitted.store(0u, std::memory_order_relaxed);
    return true;
}

void s9b_reset_test_harness() noexcept {
    shutdown_s9b_weapon_target(false);
}

} // namespace mts::s9
