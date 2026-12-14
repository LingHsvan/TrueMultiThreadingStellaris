#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s8b_fleet_serial.h"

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

namespace mts::s8 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 9281, TS=0x6b12a621)
// ============================================================================

constexpr uint8_t kSigS8bFleetUpdateLeaderMonthlyExp[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigS8bFleetUpdateBombardment[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41
};
constexpr uint8_t kSigS8bFleetUpdateFollowFleet[12] = {
    0x40, 0x56, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8b, 0x15, 0xb3, 0x67, 0x5d
};
constexpr uint8_t kSigS8bFleetUpdateOrdersSerial[12] = {
    0x40, 0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8b, 0xd9, 0x48, 0x8b, 0x89
};
constexpr uint8_t kSigS8bAutoFleetOrderFindNextTask[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigS8bFleetUpdateHullBalance[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x48, 0x89, 0x48, 0x08, 0x55
};

constexpr S8bFleetSerialVerifyEntry kS8bVerifyTable[] = {
    {
        "S8B1_FleetUpdateLeaderMonthlyExp",
        s8b_rva::kS8bFleetUpdateLeaderMonthlyExp,
        kSigS8bFleetUpdateLeaderMonthlyExp,
        sizeof(kSigS8bFleetUpdateLeaderMonthlyExp),
        false
    },
    {
        "S8B2_FleetUpdateBombardment",
        s8b_rva::kS8bFleetUpdateBombardment,
        kSigS8bFleetUpdateBombardment,
        sizeof(kSigS8bFleetUpdateBombardment),
        false
    },
    {
        "S8B3_FleetUpdateFollowFleet",
        s8b_rva::kS8bFleetUpdateFollowFleet,
        kSigS8bFleetUpdateFollowFleet,
        sizeof(kSigS8bFleetUpdateFollowFleet),
        false
    },
    {
        "S8B4a_FleetUpdateOrdersSerial",
        s8b_rva::kS8bFleetUpdateOrdersSerial,
        kSigS8bFleetUpdateOrdersSerial,
        sizeof(kSigS8bFleetUpdateOrdersSerial),
        false
    },
    {
        "S8B4b_AutoFleetOrderFindNextTask",
        s8b_rva::kS8bAutoFleetOrderFindNextTask,
        kSigS8bAutoFleetOrderFindNextTask,
        sizeof(kSigS8bAutoFleetOrderFindNextTask),
        false
    },
    {
        "S8B5_FleetUpdateHullBalance",
        s8b_rva::kS8bFleetUpdateHullBalance,
        kSigS8bFleetUpdateHullBalance,
        sizeof(kSigS8bFleetUpdateHullBalance),
        false
    },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================

using FleetSerialPassFn       = void     (__fastcall*)(void* fleet);
using AutoOrderFindNextTaskFn = void     (__fastcall*)(void* order, void* fleet);

using BoolVfn0Fn              = uint8_t  (__fastcall*)(const void* obj);
using OrderCanExecVfnFn       = uint8_t  (__fastcall*)(void* order, void* fleet, void* out_reason);
using OrderFleetActionVfnFn   = void     (__fastcall*)(void* order, void* fleet);
using OrderScalarDtorVfnFn    = void*    (__fastcall*)(void* order, uint32_t flags);

using FleetIsBusyOrInvalidFn  = uint8_t  (__fastcall*)(void* fleet);
using CollectShipActsFn       = uint8_t  (__fastcall*)(void* ship, void* pp_hybrid_arr);
using FilterOrderActsFn       = uint64_t (__fastcall*)(void* hybrid_arr, void* pp_closure);
using HybridPtrArrayDtorFn    = void     (__fastcall*)(void* hybrid_arr);

using FindAutoSurveyOrderFn   = void*    (__fastcall*)(void* country, void* fleet, uint8_t b7, uint8_t b8, uint8_t b9);
using FindAutoBuildOrderFn    = void*    (__fastcall*)(void* order, void* fleet);
using FindAutoExploreOrderFn  = void*    (__fastcall*)(void* country, void* fleet, void* null_galobj);

// Exact 32-byte Clausewitz CPdxHybridArray<void*> layout (0x00e119dc..0x00e11a10 / 0x00348ed0)
struct S8bPdxHybridPtrArray {
    uintptr_t vtable     = 0;       // +0x00: exe_base + 0x02536868
    void**    data       = nullptr; // +0x08: inline_buf (or heap ptr if grown)
    int32_t   capacity   = 0;       // +0x10
    int32_t   size       = 0;       // +0x14
    void**    inline_buf = nullptr; // +0x18: original stack inline buffer
};
static_assert(sizeof(S8bPdxHybridPtrArray) == 0x20, "S8bPdxHybridPtrArray must be 32 bytes");

struct S8bOrderFilterClosure {
    void* order = nullptr; // +0x00 ([rbp + 0xd8] in 0x00e116c0)
    void* fleet = nullptr; // +0x08 ([rbp + 0xe0] in 0x00e116c0)
};

// ============================================================================
// Fast TEB TLS Per-Thread Telemetry & Per-Tick Date Cache (Zero LOCK XADD)
// ============================================================================

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxS8bThreads     = 256u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S8bThreadState {
    // Per-tick cached Stellaris calendar state from [CGameState + 0xc0]
    int32_t     cached_date_ticks              = INT32_MIN;
    bool        cached_date_valid              = false;
    bool        in_verify                      = false;
    S8bDateInfo cached_date{};

    // S8B1 counters
    uint64_t    leader_exp_day_skips           = 0;
    uint64_t    leader_exp_day2_null_skips     = 0;
    uint64_t    leader_exp_active_runs         = 0;

    // S8B2 counters
    uint64_t    bombard_fast_skips             = 0;
    uint64_t    bombard_active_runs            = 0;

    // S8B3 counters
    uint64_t    follow_fast_skips              = 0;
    uint64_t    follow_active_runs             = 0;

    // S8B4a counters
    uint64_t    orders_idle_skips              = 0;
    uint64_t    orders_noop_steady_skips       = 0;
    uint64_t    orders_auto_retry_skips        = 0;
    uint64_t    orders_active_runs             = 0;

    // S8B4b counters
    uint64_t    auto_order_bfs_bypass_hits     = 0;
    uint64_t    auto_order_invalid_sys_skips   = 0;
    uint64_t    auto_order_suborders_started   = 0;
    uint64_t    auto_order_fallbacks           = 0;

    // S8B5 counters
    uint64_t    hull_balance_fast_skips        = 0;
    uint64_t    hull_balance_active_runs       = 0;
};

struct S8bGlobalState {
    bool                    enabled                  = false;
    bool                    installed                = false;
    bool                    opt_leader_exp           = false;
    bool                    opt_bombard              = false;
    bool                    opt_follow               = false;
    bool                    opt_orders               = false;
    bool                    opt_hull_balance         = false;
    uint32_t                hooks_ok                 = 0;
    uint32_t                hooks_failed             = 0;
    uintptr_t               exe_base                 = 0;
    MtLogFn                 log_fn                   = nullptr;

    // Fast TEB TLS
    DWORD                   tls_idx                  = TLS_OUT_OF_INDEXES;
    bool                    fast_teb_tls             = false;
    S8bThreadState*         threads                  = nullptr;
    volatile LONG           thread_count             = 0;
    S8bThreadState          fallback_tls{};

    // Original trampolines
    FleetSerialPassFn       orig_leader_exp          = nullptr;
    FleetSerialPassFn       orig_bombard             = nullptr;
    FleetSerialPassFn       orig_follow              = nullptr;
    FleetSerialPassFn       orig_orders              = nullptr;
    AutoOrderFindNextTaskFn orig_auto_find_task      = nullptr;
    FleetSerialPassFn       orig_hull_balance        = nullptr;

    // Pre-resolved runtime pointers (exe_base + RVA in production; mockable in tests)
    uint8_t* const*         p_game_state             = nullptr;
    const uint8_t* const*   p_ship_pool              = nullptr;
    void* const*            p_null_ship              = nullptr;
    const uint8_t* const*   p_fleet_pool             = nullptr;
    void* const*            p_null_fleet             = nullptr;
    void* const*            p_null_fleet_order       = nullptr;
    void* const*            p_null_leader_slot       = nullptr;
    const uint8_t* const*   p_country_pool           = nullptr;
    void* const*            p_null_country           = nullptr;
    const uint8_t* const*   p_galobj_pool            = nullptr;
    void* const*            p_null_galobj            = nullptr;
    const uint8_t* const*   p_scripted_action_db     = nullptr;
    const int32_t*          p_auto_retry_period      = nullptr;
    const uint32_t*         p_global_rng_count       = nullptr;

    uintptr_t               va_ret_false             = 0;
    uintptr_t               va_ret_true              = 0;
    uintptr_t               va_ret_void              = 0;
    uintptr_t               va_vtbl_auto_fleet_order = 0;
    uintptr_t               va_vtbl_hybrid_ptr_array = 0;
    uintptr_t               va_sleep_should_cancel   = 0;
    uintptr_t               va_sleep_is_finished     = 0;
    uintptr_t               va_mia_is_finished       = 0;
    uintptr_t               va_flag_should_cancel    = 0;

    FleetIsBusyOrInvalidFn  fn_fleet_is_busy         = nullptr;
    CollectShipActsFn       fn_collect_ship_acts     = nullptr;
    FilterOrderActsFn       fn_filter_order_acts     = nullptr;
    HybridPtrArrayDtorFn    fn_hybrid_arr_dtor       = nullptr;
    FindAutoSurveyOrderFn   fn_find_auto_survey      = nullptr;
    FindAutoBuildOrderFn    fn_find_auto_build       = nullptr;
    FindAutoExploreOrderFn  fn_find_auto_explore     = nullptr;

    // Shadow verification (MTS_S8_DAILY_VERIFY)
    uint64_t                verify_limit             = 0;
    std::atomic<uint64_t>   verify_checks{0};
    std::atomic<uint64_t>   verify_mismatches{0};
    std::atomic<uint32_t>   verify_logs_emitted{0};
};
#pragma warning(pop)

S8bGlobalState g_s8b{};

void s8b_logf(const char* fmt, ...) {
    if (!g_s8b.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s8b.log_fn("%s", buf);
}

bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x58B08B5813579BDFULL;
    void* const prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

inline S8bThreadState* get_s8b_thread_state() noexcept {
    if (g_s8b.tls_idx == TLS_OUT_OF_INDEXES || g_s8b.threads == nullptr) {
        return &g_s8b.fallback_tls;
    }
    void* const raw = g_s8b.fast_teb_tls
        ? reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_s8b.tls_idx * 8u)))
        : TlsGetValue(g_s8b.tls_idx);
    if (raw != nullptr) {
        return static_cast<S8bThreadState*>(raw);
    }
    const LONG slot = InterlockedIncrement(&g_s8b.thread_count) - 1;
    if (slot < 0 || static_cast<uint32_t>(slot) >= kMaxS8bThreads) {
        return &g_s8b.fallback_tls;
    }
    S8bThreadState* const ts = new (&g_s8b.threads[slot]) S8bThreadState();
    TlsSetValue(g_s8b.tls_idx, ts);
    return ts;
}

inline const S8bDateInfo& get_cached_date(S8bThreadState* ts, int32_t raw_ticks) noexcept {
    if (!ts->cached_date_valid || ts->cached_date_ticks != raw_ticks) {
        ts->cached_date       = s8b_calc_date_info(raw_ticks);
        ts->cached_date_ticks = raw_ticks;
        ts->cached_date_valid = true;
    }
    return ts->cached_date;
}

inline bool should_verify_now(const S8bThreadState* ts) noexcept {
    if (g_s8b.verify_limit == 0u || ts->in_verify) {
        return false;
    }
    return g_s8b.verify_checks.load(std::memory_order_relaxed) < g_s8b.verify_limit;
}

inline uint32_t read_global_rng_count() noexcept {
    return g_s8b.p_global_rng_count ? *g_s8b.p_global_rng_count : 0u;
}

void report_verify_result(bool ok, const char* site, const void* obj, uint32_t rng_before, uint32_t rng_after) {
    g_s8b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
    if (!ok) {
        g_s8b.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        if (g_s8b.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 32u) {
            s8b_logf("[S8B VERIFY MISMATCH] site=%s obj=%p rng=%u->%u\n",
                     site, obj, rng_before, rng_after);
        }
    }
}

// ============================================================================
// Low-Level Clausewitz Entity-Pool & Devirtualized Vtable Helpers
// ============================================================================

template <size_t HandleOffset>
inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool != nullptr) {
        const uint32_t idx = handle & s8b_rva::kHandleIndexMask;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s8b_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* const slots = *reinterpret_cast<const uint8_t* const*>(pool + s8b_rva::kPoolSlotsOff);
            if (slots != nullptr) {
                void* const obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj != nullptr) {
                    const uint32_t obj_h = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + HandleOffset);
                    if (obj_h == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

template <size_t SlotIdx>
inline bool eval_vtable_bool_slot(const void* obj) noexcept {
    if (obj == nullptr) return false;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(obj);
    if (vtbl == nullptr) return false;
    const uintptr_t fn = vtbl[SlotIdx];
    if (fn == g_s8b.va_ret_false) return false;
    if (fn == g_s8b.va_ret_true)  return true;
    return fn ? (reinterpret_cast<BoolVfn0Fn>(fn)(obj) != 0u) : false;
}

// ============================================================================
// Detour 1 (S8B1): CFleet::UpdateLeaderMonthlyExp (0x00d82a30)
// ============================================================================

void verify_s8b1_skip(S8bThreadState* ts, void* fleet, const char* tag) {
    const auto* fb = static_cast<const uint8_t*>(fleet);
    void* const   slot_before = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetLeaderSlotPtrOff);
    const int64_t acc_before  = *reinterpret_cast<const int64_t*>(fb + s8b_rva::kFleetLeaderMonthlyAccOff);
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_leader_exp(fleet);
    ts->in_verify = false;

    void* const   slot_after = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetLeaderSlotPtrOff);
    const int64_t acc_after  = *reinterpret_cast<const int64_t*>(fb + s8b_rva::kFleetLeaderMonthlyAccOff);
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (slot_after == slot_before) &&
                    (acc_after == acc_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, tag, fleet, rng_before, rng_after);
}

void __fastcall hk_s8b1_fleet_update_leader_monthly_exp(void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (fleet == nullptr || ts->in_verify) {
        g_s8b.orig_leader_exp(fleet);
        return;
    }

    const uint8_t* const gs = g_s8b.p_game_state ? *g_s8b.p_game_state : nullptr;
    if (gs != nullptr) {
        const int32_t raw_ticks = *reinterpret_cast<const int32_t*>(gs + s8b_rva::kGameStateDateTicksOff);
        const S8bDateInfo& d = get_cached_date(ts, raw_ticks);

        // 29 out of every 30 days (day_of_month != 1): 0x00d82a30 performs ZERO writes
        // and ZERO GlobalRNG draws (0x00d82acf -> jne 0x00d8310f BEFORE add [rdi+0x490]
        // at 0x00d82ad5 and BEFORE RNG 0x01c3e010 at 0x00d82afc).
        // Return immediately without touching [fleet + 0x488]!
        if (!d.is_day_2) {
            ++ts->leader_exp_day_skips;
            if (should_verify_now(ts)) {
                verify_s8b1_skip(ts, fleet, "S8B1_day_skip");
            }
            return;
        }

        // Day 2 of the month (is_day_2 == true): inspect [fleet + 0x488] and [entry + 0x3d0].
        const auto* fb = static_cast<const uint8_t*>(fleet);
        const void* const entry = *reinterpret_cast<const void* const*>(fb + s8b_rva::kFleetLeaderSlotPtrOff);
        if (entry != nullptr) {
            const void* const null_entry = g_s8b.p_null_leader_slot ? *g_s8b.p_null_leader_slot : nullptr;
            const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(entry);
            if (vtbl != nullptr) {
                const uintptr_t vt1 = vtbl[1];
                if (vt1 == g_s8b.va_ret_false || (entry == null_entry && vt1 == g_s8b.va_ret_false)) {
                    ++ts->leader_exp_day2_null_skips;
                    if (should_verify_now(ts)) {
                        verify_s8b1_skip(ts, fleet, "S8B1_day2_invalid_slot");
                    }
                    return;
                }
                if (vt1 == g_s8b.va_ret_true) {
                    const int64_t rate = *reinterpret_cast<const int64_t*>(
                        static_cast<const uint8_t*>(entry) + s8b_rva::kLeaderSlotMonthlyRateOff);
                    if (rate <= 0) {
                        ++ts->leader_exp_day2_null_skips;
                        if (should_verify_now(ts)) {
                            verify_s8b1_skip(ts, fleet, "S8B1_day2_zero_rate");
                        }
                        return;
                    }
                }
            }
        }
    }

    ++ts->leader_exp_active_runs;
    g_s8b.orig_leader_exp(fleet);
}

// ============================================================================
// Detour 2 (S8B2): CFleet::UpdateBombardmentSerial (0x00d80ba0)
// ============================================================================

void verify_s8b2_skip(S8bThreadState* ts, void* fleet) {
    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int32_t  st_before  = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetBombardStateOff);
    const uint32_t fl_before  = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    void* const    ord_before = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_bombard(fleet);
    ts->in_verify = false;

    const int32_t  st_after  = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetBombardStateOff);
    const uint32_t fl_after  = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    void* const    ord_after = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (st_after == st_before) &&
                    (fl_after == fl_before) &&
                    (ord_after == ord_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, "S8B2_bombard_skip", fleet, rng_before, rng_after);
}

void __fastcall hk_s8b2_fleet_update_bombardment(void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (fleet == nullptr || ts->in_verify) {
        g_s8b.orig_bombard(fleet);
        return;
    }

    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int32_t bombard_state = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetBombardStateOff);
    if (bombard_state != 2) {
        // Inline pure read-only 0x00d80aa0(fleet):
        //   if ship_cnt == 0 -> g_pNullShip -> vt[4]() == false -> returns nullptr -> skip!
        //   else resolve ships[0] -> if !vt[4]() or [ship+0xa28] == nullptr or [[ship+0xa28]+0x101] == 0 -> skip!
        void* const null_ship = g_s8b.p_null_ship ? *g_s8b.p_null_ship : nullptr;
        const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);

        bool can_skip = false;
        if (ship_cnt == 0) {
            can_skip = !eval_vtable_bool_slot<4>(null_ship);
        } else if (ship_cnt > 0) {
            const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(fb + s8b_rva::kFleetShipsDataOff);
            if (handles != nullptr) {
                const uint8_t* const ship_pool = g_s8b.p_ship_pool ? *g_s8b.p_ship_pool : nullptr;
                const void* const ship0 = resolve_pool_obj<s8b_rva::kShipHandleOff>(ship_pool, null_ship, handles[0]);
                if (!eval_vtable_bool_slot<4>(ship0)) {
                    can_skip = true;
                } else {
                    const uint8_t* const p_a28 = *reinterpret_cast<const uint8_t* const*>(
                        static_cast<const uint8_t*>(ship0) + s8b_rva::kShipCompPtrA28Off);
                    if (p_a28 == nullptr || p_a28[s8b_rva::kShipCompAutoBombardByteOff] == 0u) {
                        can_skip = true;
                    }
                }
            }
        }

        if (can_skip) {
            ++ts->bombard_fast_skips;
            if (should_verify_now(ts)) {
                verify_s8b2_skip(ts, fleet);
            }
            return;
        }
    }

    ++ts->bombard_active_runs;
    g_s8b.orig_bombard(fleet);
}

// ============================================================================
// Detour 3 (S8B3): CFleet::UpdateFollowFleetSerial (0x00d813e0)
// ============================================================================

void verify_s8b3_skip(S8bThreadState* ts, void* fleet) {
    const auto* fb = static_cast<const uint8_t*>(fleet);
    const uint32_t tgt_before = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFollowTargetHandleOff);
    const int32_t  cnt_before = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetFollowersCntOff);
    const uint8_t  flg_before = *reinterpret_cast<const uint8_t*>(fb + s8b_rva::kFleetFollowFlag304Off);
    void* const    ord_before = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_follow(fleet);
    ts->in_verify = false;

    const uint32_t tgt_after = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFollowTargetHandleOff);
    const int32_t  cnt_after = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetFollowersCntOff);
    const uint8_t  flg_after = *reinterpret_cast<const uint8_t*>(fb + s8b_rva::kFleetFollowFlag304Off);
    void* const    ord_after = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (tgt_after == tgt_before) &&
                    (cnt_after == cnt_before) &&
                    (flg_after == flg_before) &&
                    (ord_after == ord_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, "S8B3_follow_skip", fleet, rng_before, rng_after);
}

void __fastcall hk_s8b3_fleet_update_follow_fleet(void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (fleet == nullptr || ts->in_verify) {
        g_s8b.orig_follow(fleet);
        return;
    }

    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int32_t followers_cnt = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetFollowersCntOff);
    const int32_t ship_cnt      = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);

    // 0x00da6c60(fleet) is 100% pure read-only (checks ship_cnt == 1, ship0->IsValid(),
    // (ship0+0x20)->vt[14](), and ship_size bit 29), and 0x00d8150d immediately exits
    // when [fleet + 0x2fc] <= 0. Thus when target_fleet resolves to invalid g_pNullFleet
    // AND (followers_cnt <= 0 || ship_cnt != 1), 0x00d813e0 is a guaranteed no-op!
    if (followers_cnt <= 0 || ship_cnt != 1) {
        const uint32_t follow_h = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFollowTargetHandleOff);
        void* const null_fleet = g_s8b.p_null_fleet ? *g_s8b.p_null_fleet : nullptr;
        const uint8_t* const fleet_pool = g_s8b.p_fleet_pool ? *g_s8b.p_fleet_pool : nullptr;

        void* target_fleet = null_fleet;
        if (follow_h != 0xFFFFFFFFu && fleet_pool != nullptr) {
            target_fleet = resolve_pool_obj<s8b_rva::kFleetHandleOff>(fleet_pool, null_fleet, follow_h);
        } else if (follow_h == 0xFFFFFFFFu && fleet_pool != nullptr) {
            const uint32_t cap = *reinterpret_cast<const uint32_t*>(fleet_pool + s8b_rva::kPoolCapOff);
            if (s8b_rva::kHandleIndexMask < cap) {
                target_fleet = resolve_pool_obj<s8b_rva::kFleetHandleOff>(fleet_pool, null_fleet, follow_h);
            }
        }

        if (target_fleet == null_fleet && null_fleet != nullptr) {
            const void* const null_iface18 = static_cast<const uint8_t*>(null_fleet) + s8b_rva::kFleetIface18Off;
            const uintptr_t* const nvt = *reinterpret_cast<const uintptr_t* const*>(null_iface18);
            if (nvt != nullptr && nvt[4] == g_s8b.va_ret_false) {
                ++ts->follow_fast_skips;
                if (should_verify_now(ts)) {
                    verify_s8b3_skip(ts, fleet);
                }
                return;
            }
        }
    }

    ++ts->follow_active_runs;
    g_s8b.orig_follow(fleet);
}

// ============================================================================
// Detour 5 (S8B4b): CAutoFleetOrder::FindAndStartNextTask (0x00e10e30)
// ============================================================================

void verify_s8b4b_noop_skip(S8bThreadState* ts, void* order, void* fleet, const char* tag) {
    const auto* ob = static_cast<const uint8_t*>(order);
    void* const    sub_before = *reinterpret_cast<void* const*>(ob + s8b_rva::kOrderInnerSubOrderOff);
    const uint16_t flg_before = *reinterpret_cast<const uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff);
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_auto_find_task(order, fleet);
    ts->in_verify = false;

    void* const    sub_after = *reinterpret_cast<void* const*>(ob + s8b_rva::kOrderInnerSubOrderOff);
    const uint16_t flg_after = *reinterpret_cast<const uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff);
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (sub_after == sub_before) &&
                    (flg_after == flg_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, tag, order, rng_before, rng_after);
}

// Evaluates whether (order, fleet) has at least 1 enabled CScriptedAction matching
// 0x00e1199e..0x00e11ac4 (0x00da9b40 + 0x00e3f060). Returns true only if >= 1
// CScriptedAction survives filtering (or if helper pointers are unavailable).
bool fleet_order_has_enabled_scripted_actions(void* order, void* fleet) {
    const auto* ob = static_cast<const uint8_t*>(order);
    const int32_t allowed_cnt = *reinterpret_cast<const int32_t*>(ob + s8b_rva::kAutoOrderAllowedActsCntOff);
    if (allowed_cnt <= 0) {
        // In 0x00e3f060 (0x00e3f0b5..0x00e3f0bc), allowed_cnt <= 0 erases 100% of actions!
        return false;
    }

    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);
    if (ship_cnt <= 0) {
        return false;
    }

    const uint8_t* const sa_db = g_s8b.p_scripted_action_db ? *g_s8b.p_scripted_action_db : nullptr;
    if (sa_db != nullptr) {
        const int32_t db_cnt = *reinterpret_cast<const int32_t*>(sa_db + 0x64u);
        if (db_cnt <= 0) {
            return false;
        }
    }

    if (!g_s8b.fn_collect_ship_acts || !g_s8b.fn_filter_order_acts ||
        !g_s8b.fn_hybrid_arr_dtor   || g_s8b.va_vtbl_hybrid_ptr_array == 0u) {
        return true; // conservative fallback to orig_0x00e10e30
    }

    const uint32_t* const ship_handles = *reinterpret_cast<const uint32_t* const*>(fb + s8b_rva::kFleetShipsDataOff);
    if (ship_handles == nullptr) {
        return false;
    }

    constexpr int32_t kInlineCap = 64;
    void* inline_buf[kInlineCap]{};
    S8bPdxHybridPtrArray arr{};
    arr.vtable     = g_s8b.va_vtbl_hybrid_ptr_array;
    arr.data       = inline_buf;
    arr.capacity   = kInlineCap;
    arr.size       = 0;
    arr.inline_buf = inline_buf;

    void* p_arr = &arr;
    const uint8_t* const ship_pool = g_s8b.p_ship_pool ? *g_s8b.p_ship_pool : nullptr;
    void* const null_ship = g_s8b.p_null_ship ? *g_s8b.p_null_ship : nullptr;

    for (int32_t i = 0; i < ship_cnt; ++i) {
        void* const ship = resolve_pool_obj<s8b_rva::kShipHandleOff>(ship_pool, null_ship, ship_handles[i]);
        g_s8b.fn_collect_ship_acts(ship, &p_arr);
    }

    bool has_any = false;
    if (arr.size > 0) {
        S8bOrderFilterClosure closure{ order, fleet };
        void* p_closure = &closure;
        g_s8b.fn_filter_order_acts(&arr, &p_closure);
        has_any = (arr.size > 0);
    }

    g_s8b.fn_hybrid_arr_dtor(&arr);
    return has_any;
}

void __fastcall hk_s8b4b_auto_fleet_order_find_next_task(void* order, void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (order == nullptr || fleet == nullptr || ts->in_verify) {
        g_s8b.orig_auto_find_task(order, fleet);
        return;
    }

    void* const null_order  = g_s8b.p_null_fleet_order ? *g_s8b.p_null_fleet_order : nullptr;
    void* const null_galobj = g_s8b.p_null_galobj ? *g_s8b.p_null_galobj : nullptr;
    void* const null_country = g_s8b.p_null_country ? *g_s8b.p_null_country : nullptr;
    if (null_order == nullptr || !g_s8b.fn_fleet_is_busy ||
        !g_s8b.fn_find_auto_survey || !g_s8b.fn_find_auto_build || !g_s8b.fn_find_auto_explore) {
        ++ts->auto_order_fallbacks;
        g_s8b.orig_auto_find_task(order, fleet);
        return;
    }

    auto* const ob = static_cast<uint8_t*>(order);
    const auto* const fb = static_cast<const uint8_t*>(fleet);

    // Step 1 (0x00e1173d..0x00e117aa): Resolve fleet's current/destination star system.
    const int32_t move_state = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetMoveStateOff);
    const uint32_t sys_h = (move_state == 4)
        ? *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetDestSysHandleOff)
        : *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetCurSysHandleOff);
    const uint8_t* const gal_pool = g_s8b.p_galobj_pool ? *g_s8b.p_galobj_pool : nullptr;
    void* const fleet_sys = resolve_pool_obj<s8b_rva::kGalObjHandleOff>(gal_pool, null_galobj, sys_h);

    if (!eval_vtable_bool_slot<1>(fleet_sys)) {
        // 0x00e117a0..0x00e117a9: 0x00e116c0 immediately returns g_pNullFleetOrder!
        const uint16_t flags_70 = *reinterpret_cast<const uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff);
        if ((flags_70 & 0x0400u) != 0u || g_s8b.fn_fleet_is_busy(fleet) != 0u) {
            *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff) = null_order;
            ++ts->auto_order_invalid_sys_skips;
            if (should_verify_now(ts)) {
                verify_s8b4b_noop_skip(ts, order, fleet, "S8B4b_invalid_sys_skip");
            }
            return;
        }
        // First-time fallback toast message transition (bit 10: 0 -> 1): let orig handle toast.
        ++ts->auto_order_fallbacks;
        g_s8b.orig_auto_find_task(order, fleet);
        return;
    }

    // Step 2: Check if this ship + order has ANY enabled CScriptedAction.
    // For 100% of regular Science & Construction ships, this is false (0 actions),
    // allowing us to bypass 0x0060e050 (galaxy BFS), colony scan/sort, and 1,000
    // calls to 0x0060f110 -> CMoveToSystemOrder::CanExecute (0x00da1740)!
    if (fleet_order_has_enabled_scripted_actions(order, fleet)) {
        ++ts->auto_order_fallbacks;
        g_s8b.orig_auto_find_task(order, fleet);
        return;
    }

    ++ts->auto_order_bfs_bypass_hits;

    // Step 3 (0x00e116f4..0x00e1173d & 0x00e12406..0x00e124b0):
    // Resolve owner_country and run the exact 3 fallback order finders in vanilla order.
    const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetOwnerHandleOff);
    const uint8_t* const country_pool = g_s8b.p_country_pool ? *g_s8b.p_country_pool : nullptr;
    void* const owner_country = resolve_pool_obj<s8b_rva::kCountryHandleOff>(country_pool, null_country, owner_h);

    const uint16_t flags_70 = *reinterpret_cast<const uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff);
    void* cand_order = null_order;
    bool  cand_valid = false;

    if ((flags_70 & 0x0380u) != 0u) {
        const uint8_t b7 = static_cast<uint8_t>((flags_70 >> 7) & 1u);
        const uint8_t b8 = static_cast<uint8_t>((flags_70 >> 8) & 1u);
        const uint8_t b9 = static_cast<uint8_t>((flags_70 >> 9) & 1u);
        cand_order = g_s8b.fn_find_auto_survey(owner_country, fleet, b7, b8, b9);
        cand_valid = eval_vtable_bool_slot<7>(cand_order);
    }

    if (!cand_valid && (flags_70 & 0x003fu) != 0u) {
        cand_order = g_s8b.fn_find_auto_build(order, fleet);
        cand_valid = eval_vtable_bool_slot<7>(cand_order);
    }

    if (!cand_valid && (flags_70 & 0x0040u) != 0u) {
        cand_order = g_s8b.fn_find_auto_explore(owner_country, fleet, null_galobj);
        cand_valid = eval_vtable_bool_slot<7>(cand_order);
    }

    if (!cand_valid) {
        cand_order = null_order;
    }

    // Step 4 (0x00e10e5b..0x00e11136): Commit new inner sub-order or handle idle fallback.
    *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff) = cand_order;

    if (cand_valid) {
        void* cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
        const uintptr_t* const cvt = *reinterpret_cast<const uintptr_t* const*>(cur);
        const auto fn_can_exec = reinterpret_cast<OrderCanExecVfnFn>(cvt[20]); // +0xa0
        if (fn_can_exec(cur, fleet, nullptr) != 0u) {
            cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
            const uintptr_t* const vt_a = *reinterpret_cast<const uintptr_t* const*>(cur);
            reinterpret_cast<OrderFleetActionVfnFn>(vt_a[9])(cur, fleet); // +0x48

            cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
            const uintptr_t* const vt_b = *reinterpret_cast<const uintptr_t* const*>(cur);
            reinterpret_cast<OrderFleetActionVfnFn>(vt_b[11])(cur, fleet); // +0x58

            *reinterpret_cast<uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff) &= static_cast<uint16_t>(0xFBFFu);
            ++ts->auto_order_suborders_started;
            return;
        }

        // CanExecute failed (0x00e10eac..0x00e10eea): delete rejected candidate and reset to null_order.
        cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
        if (eval_vtable_bool_slot<7>(cur)) {
            cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
            if (eval_vtable_bool_slot<7>(cur)) {
                cur = *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff);
                if (cur != nullptr) {
                    const uintptr_t* const dvt = *reinterpret_cast<const uintptr_t* const*>(cur);
                    reinterpret_cast<OrderScalarDtorVfnFn>(dvt[0])(cur, 1u);
                }
                *reinterpret_cast<void**>(ob + s8b_rva::kOrderInnerSubOrderOff) = null_order;
            }
        }
        return;
    }

    // No work available anywhere in galaxy (cand_valid == false):
    const uint16_t cur_flags = *reinterpret_cast<const uint16_t*>(ob + s8b_rva::kAutoOrderFlagsOff);
    if ((cur_flags & 0x0400u) != 0u) {
        if (should_verify_now(ts)) {
            verify_s8b4b_noop_skip(ts, order, fleet, "S8B4b_no_work_steady_skip");
        }
        return;
    }

    if (g_s8b.fn_fleet_is_busy(fleet) != 0u) {
        if (should_verify_now(ts)) {
            verify_s8b4b_noop_skip(ts, order, fleet, "S8B4b_fleet_busy_skip");
        }
        return;
    }

    // One-time transition where bit 10 (0x0400) flips 0 -> 1 and emits the UI toast notification.
    ++ts->auto_order_fallbacks;
    g_s8b.orig_auto_find_task(order, fleet);
}

// ============================================================================
// Detour 4 (S8B4a): CFleet::UpdateOrdersSerial (0x00d81680)
// ============================================================================

void verify_s8b4a_skip(S8bThreadState* ts, void* fleet, const char* tag) {
    const auto* fb = static_cast<const uint8_t*>(fleet);
    void* const    ord_before = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const int32_t  q_before   = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetQueuedOrdersCntOff);
    const uint32_t fl_before  = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    void* const    sub_before = ord_before
        ? *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(ord_before) + s8b_rva::kOrderInnerSubOrderOff)
        : nullptr;
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_orders(fleet);
    ts->in_verify = false;

    void* const    ord_after = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    const int32_t  q_after   = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetQueuedOrdersCntOff);
    const uint32_t fl_after  = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    void* const    sub_after = ord_after
        ? *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(ord_after) + s8b_rva::kOrderInnerSubOrderOff)
        : nullptr;
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (ord_after == ord_before) &&
                    (q_after == q_before) &&
                    (fl_after == fl_before) &&
                    (sub_after == sub_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, tag, fleet, rng_before, rng_after);
}

void __fastcall hk_s8b4a_fleet_update_orders_serial(void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (fleet == nullptr || ts->in_verify) {
        g_s8b.orig_orders(fleet);
        return;
    }

    const auto* fb = static_cast<const uint8_t*>(fleet);
    void* const order = *reinterpret_cast<void* const*>(fb + s8b_rva::kFleetCurrentOrderOff);
    if (order == nullptr) {
        ++ts->orders_active_runs;
        g_s8b.orig_orders(fleet);
        return;
    }

    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(order);
    if (vtbl == nullptr) {
        ++ts->orders_active_runs;
        g_s8b.orig_orders(fleet);
        return;
    }

    const uintptr_t fn_vt7 = vtbl[7]; // +0x38: CFleetOrder::IsValid()

    // 1. Idle fleet fast-skip (~70-80% of all 15,139 galaxy fleets: stations, starbases, idle fleets):
    //    When order->vt[7] == ret_false (e.g. g_pNullFleetOrder *0x03358200) and [fleet + 0x2e4] == 0,
    //    0x00d81680..0x00d816bf calls vt[7] TWICE and jumps straight to 0x00d818a8 (ret)!
    if (fn_vt7 == g_s8b.va_ret_false) {
        const int32_t queued_cnt = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetQueuedOrdersCntOff);
        if (queued_cnt == 0) {
            ++ts->orders_idle_skips;
            if (should_verify_now(ts)) {
                verify_s8b4a_skip(ts, fleet, "S8B4a_idle_order_skip");
            }
            return;
        }
        ++ts->orders_active_runs;
        g_s8b.orig_orders(fleet);
        return;
    }

    // 2. Active valid order devirtualized steady-state fast-skips:
    if (fn_vt7 == g_s8b.va_ret_true) {
        const auto* ob = static_cast<const uint8_t*>(order);
        const uintptr_t fn_vt13 = vtbl[13]; // +0x68: DailyUpdate(order, fleet)

        // 2A. Ongoing orders whose DailyUpdate (vt[13]) is ret_void (0x001726a0):
        //     e.g. Sleep/Wait orders, MIA return orders, and ongoing passive orders.
        if (fn_vt13 == g_s8b.va_ret_void) {
            const uintptr_t fn_vt21 = vtbl[21]; // +0xa8: ShouldCancel(order, fleet, 0)
            const uintptr_t fn_vt22 = vtbl[22]; // +0xb0: IsFinished(order, fleet)

            bool cancel_known_false = false;
            if (fn_vt21 == g_s8b.va_ret_false) {
                cancel_known_false = true;
            } else if (fn_vt21 == g_s8b.va_sleep_should_cancel && fn_vt21 != 0u) {
                // 0x00e2e4b0: cmp qword ptr [rcx + 0x28], -0x186a0; sete al
                cancel_known_false = (*reinterpret_cast<const int64_t*>(ob + s8b_rva::kSleepOrderCancelValOff) != -s8b_rva::kFixedPointOne);
            } else if (fn_vt21 == g_s8b.va_flag_should_cancel && fn_vt21 != 0u) {
                // 0x00dfa040: cmp byte ptr [rcx + 0x11], 0; sete al
                cancel_known_false = (ob[s8b_rva::kFlagOrderActiveByteOff] != 0u);
            }

            if (cancel_known_false) {
                bool finished_known_false = false;
                if (fn_vt22 == g_s8b.va_ret_false) {
                    finished_known_false = true;
                } else if (fn_vt22 == g_s8b.va_mia_is_finished && fn_vt22 != 0u) {
                    // 0x00e37350: returns false iff ((fleet_flags >> 5) & 1) != 0 && [fleet + 0x1078] == 6
                    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
                    const int32_t  mia_st = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetMiaSubStateOff);
                    finished_known_false = (((fflags >> 5) & 1u) != 0u) && (mia_st == 6);
                } else if (fn_vt22 == g_s8b.va_sleep_is_finished && fn_vt22 != 0u) {
                    const uint8_t* const gs = g_s8b.p_game_state ? *g_s8b.p_game_state : nullptr;
                    if (gs != nullptr) {
                        const int32_t cur_ticks = *reinterpret_cast<const int32_t*>(gs + s8b_rva::kGameStateDateTicksOff);
                        const int32_t end_ticks = *reinterpret_cast<const int32_t*>(ob + s8b_rva::kSleepOrderEndDateOff);
                        finished_known_false = !s8b_eval_sleep_order_is_finished(end_ticks, cur_ticks);
                    }
                }

                if (finished_known_false) {
                    ++ts->orders_noop_steady_skips;
                    if (should_verify_now(ts)) {
                        verify_s8b4a_skip(ts, fleet, "S8B4a_noop_steady_order_skip");
                    }
                    return;
                }
            }
        }

        // 2B. Off-period idle CAutoFleetOrder (vt == 0x025c88a8, inner sub-order == g_pNullFleetOrder):
        //     0x00e11160 (0x00e11234..0x00e1128f) only retries 0x00e10e30 when
        //     (total_days % period) == ((fleet_handle & 0x00FFFFFF) % period).
        if (reinterpret_cast<uintptr_t>(vtbl) == g_s8b.va_vtbl_auto_fleet_order &&
            g_s8b.va_vtbl_auto_fleet_order != 0u) {
            const void* const inner = *reinterpret_cast<const void* const*>(ob + s8b_rva::kOrderInnerSubOrderOff);
            if (inner != nullptr) {
                const uintptr_t* const ivt = *reinterpret_cast<const uintptr_t* const*>(inner);
                if (ivt != nullptr && ivt[7] == g_s8b.va_ret_false) {
                    const int32_t period = g_s8b.p_auto_retry_period ? *g_s8b.p_auto_retry_period : 0;
                    const uint8_t* const gs = g_s8b.p_game_state ? *g_s8b.p_game_state : nullptr;
                    if (period >= 2 && gs != nullptr) {
                        const int32_t raw_ticks = *reinterpret_cast<const int32_t*>(gs + s8b_rva::kGameStateDateTicksOff);
                        const S8bDateInfo& d = get_cached_date(ts, raw_ticks);
                        const int32_t fleet_slot = static_cast<int32_t>(
                            *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetHandleOff) & s8b_rva::kHandleIndexMask);
                        // Exact C++ signed remainder matching x64 `cdq; idiv dword ptr [0x0335a87c]`:
                        if ((d.total_days % period) != (fleet_slot % period)) {
                            ++ts->orders_auto_retry_skips;
                            if (should_verify_now(ts)) {
                                verify_s8b4a_skip(ts, fleet, "S8B4a_auto_order_retry_skip");
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    ++ts->orders_active_runs;
    g_s8b.orig_orders(fleet);
}

// ============================================================================
// Detour 6 (S8B5): CFleet::UpdateHullBalanceSerial (0x00da6560)
// ============================================================================

void verify_s8b5_skip(S8bThreadState* ts, void* fleet) {
    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int64_t  dmg_before = *reinterpret_cast<const int64_t*>(fb + s8b_rva::kFleetTotalHullDamageOff);
    const int32_t  cnt_before = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);
    const uint32_t flg_before = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);

    const void* ship0_ptr = nullptr;
    int64_t ship0_hull_before = 0;
    if (cnt_before > 0) {
        const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(fb + s8b_rva::kFleetShipsDataOff);
        const uint8_t* const ship_pool = g_s8b.p_ship_pool ? *g_s8b.p_ship_pool : nullptr;
        void* const null_ship = g_s8b.p_null_ship ? *g_s8b.p_null_ship : nullptr;
        if (handles != nullptr && ship_pool != nullptr) {
            ship0_ptr = resolve_pool_obj<s8b_rva::kShipHandleOff>(ship_pool, null_ship, handles[0]);
            if (ship0_ptr != nullptr && ship0_ptr != null_ship) {
                ship0_hull_before = *reinterpret_cast<const int64_t*>(
                    static_cast<const uint8_t*>(ship0_ptr) + s8b_rva::kShipCurHullOff);
            }
        }
    }
    const uint32_t rng_before = read_global_rng_count();

    ts->in_verify = true;
    g_s8b.orig_hull_balance(fleet);
    ts->in_verify = false;

    const int64_t  dmg_after = *reinterpret_cast<const int64_t*>(fb + s8b_rva::kFleetTotalHullDamageOff);
    const int32_t  cnt_after = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);
    const uint32_t flg_after = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    const int64_t  ship0_hull_after = (ship0_ptr != nullptr)
        ? *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(ship0_ptr) + s8b_rva::kShipCurHullOff)
        : 0;
    const uint32_t rng_after = read_global_rng_count();

    const bool ok = (dmg_after == dmg_before) &&
                    (cnt_after == cnt_before) &&
                    (flg_after == flg_before) &&
                    (ship0_hull_after == ship0_hull_before) &&
                    (rng_after == rng_before);
    report_verify_result(ok, "S8B5_hull_balance_skip", fleet, rng_before, rng_after);
}

void __fastcall hk_s8b5_fleet_update_hull_balance(void* fleet) {
    S8bThreadState* const ts = get_s8b_thread_state();
    if (fleet == nullptr || ts->in_verify) {
        g_s8b.orig_hull_balance(fleet);
        return;
    }

    if (s8b_should_skip_hull_balance(fleet)) {
        ++ts->hull_balance_fast_skips;
        if (should_verify_now(ts)) {
            verify_s8b5_skip(ts, fleet);
        }
        return;
    }

    ++ts->hull_balance_active_runs;
    g_s8b.orig_hull_balance(fleet);
}

void bind_default_exe_pointers(uintptr_t base) noexcept {
    if (base == 0u) return;

    g_s8b.p_game_state             = reinterpret_cast<uint8_t* const*>(base + s8b_rva::kS8bGblGameState);
    g_s8b.p_ship_pool              = reinterpret_cast<const uint8_t* const*>(base + s8b_rva::kS8bGblShipPool);
    g_s8b.p_null_ship              = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullShip);
    g_s8b.p_fleet_pool             = reinterpret_cast<const uint8_t* const*>(base + s8b_rva::kS8bGblFleetPool);
    g_s8b.p_null_fleet             = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullFleet);
    g_s8b.p_null_fleet_order       = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullFleetOrder);
    g_s8b.p_null_leader_slot       = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullLeaderSlotEntry);
    g_s8b.p_country_pool           = reinterpret_cast<const uint8_t* const*>(base + s8b_rva::kS8bGblCountryPool);
    g_s8b.p_null_country           = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullCountry);
    g_s8b.p_galobj_pool            = reinterpret_cast<const uint8_t* const*>(base + s8b_rva::kS8bGblGalObjPool);
    g_s8b.p_null_galobj            = reinterpret_cast<void* const*>(base + s8b_rva::kS8bGblNullGalObj);
    g_s8b.p_scripted_action_db     = reinterpret_cast<const uint8_t* const*>(base + s8b_rva::kS8bGblScriptedActionDB);
    g_s8b.p_auto_retry_period      = reinterpret_cast<const int32_t*>(base + s8b_rva::kS8bGblAutoOrderRetryPeriod);
    g_s8b.p_global_rng_count       = reinterpret_cast<const uint32_t*>(base + s8b_rva::kS8bGblGlobalRngCount);

    g_s8b.va_ret_false             = base + s8b_rva::kS8bStubRetFalse;
    g_s8b.va_ret_true              = base + s8b_rva::kS8bStubRetTrue;
    g_s8b.va_ret_void              = base + s8b_rva::kS8bStubRetVoid;
    g_s8b.va_vtbl_auto_fleet_order = base + s8b_rva::kS8bVtblAutoFleetOrder;
    g_s8b.va_vtbl_hybrid_ptr_array = base + s8b_rva::kS8bVtblHybridPtrArray;
    g_s8b.va_sleep_should_cancel   = base + s8b_rva::kS8bFnSleepOrderShouldCancel;
    g_s8b.va_sleep_is_finished     = base + s8b_rva::kS8bFnSleepOrderIsFinished;
    g_s8b.va_mia_is_finished       = base + s8b_rva::kS8bFnMiaOrderIsFinished;
    g_s8b.va_flag_should_cancel    = base + s8b_rva::kS8bFnFlagOrderShouldCancel;

    g_s8b.fn_fleet_is_busy         = reinterpret_cast<FleetIsBusyOrInvalidFn>(base + s8b_rva::kS8bFnFleetIsBusyOrInvalid);
    g_s8b.fn_collect_ship_acts     = reinterpret_cast<CollectShipActsFn>(base + s8b_rva::kS8bFnCollectShipScriptedActs);
    g_s8b.fn_filter_order_acts     = reinterpret_cast<FilterOrderActsFn>(base + s8b_rva::kS8bFnFilterOrderScriptedActs);
    g_s8b.fn_hybrid_arr_dtor       = reinterpret_cast<HybridPtrArrayDtorFn>(base + s8b_rva::kS8bFnHybridPtrArrayDtor);
    g_s8b.fn_find_auto_survey      = reinterpret_cast<FindAutoSurveyOrderFn>(base + s8b_rva::kS8bFnFindAutoSurveyOrder);
    g_s8b.fn_find_auto_build       = reinterpret_cast<FindAutoBuildOrderFn>(base + s8b_rva::kS8bFnFindAutoBuildOrder);
    g_s8b.fn_find_auto_explore     = reinterpret_cast<FindAutoExploreOrderFn>(base + s8b_rva::kS8bFnFindAutoExploreOrder);
}

} // namespace

// ============================================================================
// Pure Testable Kernels
// ============================================================================

S8bDateInfo s8b_calc_date_info(int32_t raw_date_ticks) noexcept {
    // Bit-exact hardware mirror of GetDayOfYear (0x00a68870), GetYear (0x00a688f0),
    // and UpdateLeaderMonthlyExp's day-of-month calculation (0x00d82a99..0x00d82acc).
    const int32_t edx_diff = static_cast<int32_t>(
        static_cast<uint32_t>(raw_date_ticks) - static_cast<uint32_t>(s8b_rva::kDateEpochHoursOffset));

    const int32_t mul24_hi = static_cast<int32_t>(
        (static_cast<int64_t>(edx_diff) * 0x2aaaaaabLL) >> 32);
    const int32_t sar2 = mul24_hi >> 2;
    const int32_t total_days = static_cast<int32_t>(
        static_cast<uint32_t>(sar2) + (static_cast<uint32_t>(sar2) >> 31));

    constexpr int64_t kMagic360 = static_cast<int64_t>(static_cast<int32_t>(0xb60b60b7u));
    const int32_t mul360_hi = static_cast<int32_t>(
        (static_cast<int64_t>(total_days) * kMagic360) >> 32);
    const int32_t sum_pos = static_cast<int32_t>(
        static_cast<uint32_t>(total_days) + static_cast<uint32_t>(mul360_hi));
    const int32_t sar8_pos = sum_pos >> 8;
    int32_t year = static_cast<int32_t>(
        static_cast<uint32_t>(sar8_pos) + (static_cast<uint32_t>(sar8_pos) >> 31));

    if (total_days < 0) {
        const int32_t neg_days = static_cast<int32_t>(0u - static_cast<uint32_t>(total_days));
        const int32_t neg_hi = static_cast<int32_t>(
            (static_cast<int64_t>(neg_days) * kMagic360) >> 32);
        const int32_t sum_neg = static_cast<int32_t>(
            static_cast<uint32_t>(neg_hi) + static_cast<uint32_t>(neg_days));
        const int32_t sar8_neg = sum_neg >> 8;
        const int32_t q_neg = static_cast<int32_t>(
            static_cast<uint32_t>(sar8_neg) + (static_cast<uint32_t>(sar8_neg) >> 31));
        const int32_t prod_neg = static_cast<int32_t>(
            static_cast<uint32_t>(q_neg) * 360u);
        if (neg_days != prod_neg) {
            year = static_cast<int32_t>(static_cast<uint32_t>(year) - 1u);
        }
    }

    const int32_t day_of_year = static_cast<int32_t>(
        static_cast<uint32_t>(total_days) - static_cast<uint32_t>(year) * 360u);

    uint32_t month_q = 0u;
    if (day_of_year >= 30) {
        month_q = static_cast<uint32_t>(
            (static_cast<uint64_t>(static_cast<uint32_t>(day_of_year)) * 0x88888889ULL) >> 36);
    }
    const int32_t month_base = (static_cast<int32_t>(month_q) > 0)
        ? static_cast<int32_t>(month_q * 30u)
        : 0;
    const int32_t day_of_month = static_cast<int32_t>(
        static_cast<uint32_t>(day_of_year) - static_cast<uint32_t>(month_base));

    S8bDateInfo out{};
    out.total_days   = total_days;
    out.year         = year;
    out.day_of_year  = day_of_year;
    out.day_of_month = day_of_month;
    out.is_day_2     = (day_of_month == 1);
    return out;
}

bool s8b_eval_sleep_order_is_finished(int32_t end_date_ticks, int32_t cur_date_ticks) noexcept {
    // Exact mirror of 0x00e2e1d0..0x00e2e20c
    const int32_t diff = static_cast<int32_t>(
        static_cast<uint32_t>(end_date_ticks) - static_cast<uint32_t>(cur_date_ticks));
    const int32_t hi = static_cast<int32_t>((static_cast<int64_t>(diff) * 0x2aaaaaabLL) >> 32);
    const int32_t sar2 = hi >> 2;
    const int32_t days = static_cast<int32_t>(
        static_cast<uint32_t>(sar2) + (static_cast<uint32_t>(sar2) >> 31));
    int64_t fp = static_cast<int64_t>(days) * s8b_rva::kFixedPointOne;
    if (fp < 0) {
        fp = 0;
    }
    return fp < s8b_rva::kFixedPointOne;
}

bool s8b_should_skip_hull_balance(const void* fleet) noexcept {
    if (fleet == nullptr) return false;
    const auto* fb = static_cast<const uint8_t*>(fleet);

    // 1. Single-ship or empty fleets (0x00da65c3: cmp dword ptr [rcx + 0x32c], 1; jle ret)
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetShipsCntOff);
    if (ship_cnt <= 1) {
        return true;
    }

    // 2. Undamaged / below hull-balance threshold (0x00da65d0..0x00da65e5)
    const int64_t base_cnt  = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetHullBalanceBaseCntOff));
    const int64_t threshold = base_cnt * s8b_rva::kFixedPointOne;
    const int64_t hull_dmg  = *reinterpret_cast<const int64_t*>(fb + s8b_rva::kFleetTotalHullDamageOff);
    if (hull_dmg <= threshold) {
        return true;
    }

    // 3. Hyperjumping (0x00da65b6: cmp dword ptr [rcx + 0x690], 4; je ret)
    const int32_t move_state = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetMoveStateOff);
    if (move_state == 4) {
        return true;
    }

    // 4. Missing In Action / MIA (0x00da65a5..0x00da65b0: ((flags >> 5) & 1) != 0)
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(fb + s8b_rva::kFleetFlagsOff);
    if (((flags >> 5) & 1u) != 0u) {
        return true;
    }

    // 5. Active combat (0x00da6588..0x00da659f: [combat_ptr + 0x32c] != 0 && [fleet + 0x7b4] != 0)
    const int32_t combat_flag = *reinterpret_cast<const int32_t*>(fb + s8b_rva::kFleetCombatFlagOff);
    if (combat_flag != 0) {
        const uint8_t* const combat_fleet = *reinterpret_cast<const uint8_t* const*>(fb + s8b_rva::kFleetCombatFleetPtrOff);
        if (combat_fleet != nullptr &&
            *reinterpret_cast<const int32_t*>(combat_fleet + s8b_rva::kFleetShipsCntOff) != 0) {
            return true;
        }
    }

    return false;
}

uint64_t parse_s8b_verify_limit(const wchar_t* value) noexcept {
    if (value == nullptr) return 0u;
    while (*value == L' ' || *value == L'\t') {
        ++value;
    }
    if (*value == L'\0') return 0u;
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 ||
        _wcsicmp(value, L"off") == 0 || _wcsicmp(value, L"no") == 0) {
        return 0u;
    }
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 || _wcsicmp(value, L"yes") == 0 ||
        _wcsicmp(value, L"all") == 0) {
        return UINT64_MAX;
    }
    wchar_t* endp = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) return 0u;
    return static_cast<uint64_t>(parsed);
}

void configure_s8b_test_mock_env(const S8bTestMockEnv* env) noexcept {
    if (env == nullptr) {
        bind_default_exe_pointers(g_s8b.exe_base);
        return;
    }
    g_s8b.p_game_state             = env->p_game_state;
    g_s8b.p_ship_pool              = env->p_ship_pool;
    g_s8b.p_null_ship              = env->p_null_ship;
    g_s8b.p_fleet_pool             = env->p_fleet_pool;
    g_s8b.p_null_fleet             = env->p_null_fleet;
    g_s8b.p_null_fleet_order       = env->p_null_fleet_order;
    g_s8b.p_null_leader_slot       = env->p_null_leader_slot;
    g_s8b.p_country_pool           = env->p_country_pool;
    g_s8b.p_null_country           = env->p_null_country;
    g_s8b.p_galobj_pool            = env->p_galobj_pool;
    g_s8b.p_null_galobj            = env->p_null_galobj;
    g_s8b.p_scripted_action_db     = env->p_scripted_action_db;
    g_s8b.p_auto_retry_period      = env->p_auto_retry_period;
    g_s8b.p_global_rng_count       = env->p_global_rng_count;

    g_s8b.va_ret_false             = env->va_ret_false;
    g_s8b.va_ret_true              = env->va_ret_true;
    g_s8b.va_ret_void              = env->va_ret_void;
    g_s8b.va_vtbl_auto_fleet_order = env->va_vtbl_auto_fleet_order;
    g_s8b.va_vtbl_hybrid_ptr_array = env->va_vtbl_hybrid_ptr_array;
    g_s8b.va_sleep_should_cancel   = env->va_sleep_should_cancel;
    g_s8b.va_sleep_is_finished     = env->va_sleep_is_finished;
    g_s8b.va_mia_is_finished       = env->va_mia_is_finished;
    g_s8b.va_flag_should_cancel    = env->va_flag_should_cancel;

    g_s8b.fn_fleet_is_busy         = reinterpret_cast<FleetIsBusyOrInvalidFn>(env->fn_fleet_is_busy);
    g_s8b.fn_collect_ship_acts     = reinterpret_cast<CollectShipActsFn>(env->fn_collect_ship_acts);
    g_s8b.fn_filter_order_acts     = reinterpret_cast<FilterOrderActsFn>(env->fn_filter_order_acts);
    g_s8b.fn_hybrid_arr_dtor       = reinterpret_cast<HybridPtrArrayDtorFn>(env->fn_hybrid_arr_dtor);
    g_s8b.fn_find_auto_survey      = reinterpret_cast<FindAutoSurveyOrderFn>(env->fn_find_auto_survey);
    g_s8b.fn_find_auto_build       = reinterpret_cast<FindAutoBuildOrderFn>(env->fn_find_auto_build);
    g_s8b.fn_find_auto_explore     = reinterpret_cast<FindAutoExploreOrderFn>(env->fn_find_auto_explore);
}

// ============================================================================
// Verify Table, Telemetry Aggregation & Module Lifecycle
// ============================================================================

size_t get_s8b_fleet_serial_verify_table(const S8bFleetSerialVerifyEntry** out_entries) noexcept {
    if (out_entries != nullptr) {
        *out_entries = kS8bVerifyTable;
    }
    return sizeof(kS8bVerifyTable) / sizeof(kS8bVerifyTable[0]);
}

S8bFleetSerialStatsSnapshot get_s8b_fleet_serial_stats() noexcept {
    S8bFleetSerialStatsSnapshot snap{};
    snap.enabled           = g_s8b.enabled;
    snap.installed         = g_s8b.installed;
    snap.fast_teb_tls      = g_s8b.fast_teb_tls;
    snap.hooks_ok          = g_s8b.hooks_ok;
    snap.hooks_failed      = g_s8b.hooks_failed;
    snap.verify_limit      = g_s8b.verify_limit;
    snap.verify_checks     = g_s8b.verify_checks.load(std::memory_order_relaxed);
    snap.verify_mismatches = g_s8b.verify_mismatches.load(std::memory_order_relaxed);

    auto accumulate = [&](const S8bThreadState& s) noexcept {
        snap.leader_exp_day_skips         += s.leader_exp_day_skips;
        snap.leader_exp_day2_null_skips   += s.leader_exp_day2_null_skips;
        snap.leader_exp_active_runs       += s.leader_exp_active_runs;

        snap.bombard_fast_skips           += s.bombard_fast_skips;
        snap.bombard_active_runs          += s.bombard_active_runs;

        snap.follow_fast_skips            += s.follow_fast_skips;
        snap.follow_active_runs           += s.follow_active_runs;

        snap.orders_idle_skips            += s.orders_idle_skips;
        snap.orders_noop_steady_skips     += s.orders_noop_steady_skips;
        snap.orders_auto_retry_skips      += s.orders_auto_retry_skips;
        snap.orders_active_runs           += s.orders_active_runs;

        snap.auto_order_bfs_bypass_hits   += s.auto_order_bfs_bypass_hits;
        snap.auto_order_invalid_sys_skips += s.auto_order_invalid_sys_skips;
        snap.auto_order_suborders_started += s.auto_order_suborders_started;
        snap.auto_order_fallbacks         += s.auto_order_fallbacks;

        snap.hull_balance_fast_skips      += s.hull_balance_fast_skips;
        snap.hull_balance_active_runs     += s.hull_balance_active_runs;
    };

    if (g_s8b.threads != nullptr) {
        const LONG n = g_s8b.thread_count;
        const uint32_t bound = (n <= 0)
            ? 0u
            : (static_cast<uint32_t>(n) < kMaxS8bThreads ? static_cast<uint32_t>(n) : kMaxS8bThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            accumulate(g_s8b.threads[i]);
        }
    }
    accumulate(g_s8b.fallback_tls);
    return snap;
}

void reset_s8b_fleet_serial_stats() noexcept {
    auto clear_slot = [](S8bThreadState& s) noexcept {
        s.cached_date_valid            = false;
        s.leader_exp_day_skips         = 0;
        s.leader_exp_day2_null_skips   = 0;
        s.leader_exp_active_runs       = 0;
        s.bombard_fast_skips           = 0;
        s.bombard_active_runs          = 0;
        s.follow_fast_skips            = 0;
        s.follow_active_runs           = 0;
        s.orders_idle_skips            = 0;
        s.orders_noop_steady_skips     = 0;
        s.orders_auto_retry_skips      = 0;
        s.orders_active_runs           = 0;
        s.auto_order_bfs_bypass_hits   = 0;
        s.auto_order_invalid_sys_skips = 0;
        s.auto_order_suborders_started = 0;
        s.auto_order_fallbacks         = 0;
        s.hull_balance_fast_skips      = 0;
        s.hull_balance_active_runs     = 0;
    };

    if (g_s8b.threads != nullptr) {
        const LONG n = g_s8b.thread_count;
        const uint32_t bound = (n <= 0)
            ? 0u
            : (static_cast<uint32_t>(n) < kMaxS8bThreads ? static_cast<uint32_t>(n) : kMaxS8bThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            clear_slot(g_s8b.threads[i]);
        }
    }
    clear_slot(g_s8b.fallback_tls);
    g_s8b.verify_checks.store(0u, std::memory_order_relaxed);
    g_s8b.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s8b.verify_logs_emitted.store(0u, std::memory_order_relaxed);
}

OptModuleResult init_s8b_fleet_serial(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s8b_fleet_serial";

    g_s8b.enabled          = false;
    g_s8b.installed        = false;
    g_s8b.hooks_ok         = 0;
    g_s8b.hooks_failed     = 0;
    g_s8b.exe_base         = ctx.exe_base;
    g_s8b.log_fn           = ctx.log_fn;
    g_s8b.verify_checks.store(0u, std::memory_order_relaxed);
    g_s8b.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s8b.verify_logs_emitted.store(0u, std::memory_order_relaxed);
    g_s8b.fallback_tls     = S8bThreadState{};

    if (!mts_env_bool(L"MTS_OPT_S8B_FLEET_SERIAL", true)) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S8B_FLEET_SERIAL=0)");
        return res;
    }

    g_s8b.opt_leader_exp   = mts_env_bool(L"MTS_OPT_S8B_LEADER_EXP", true);
    g_s8b.opt_bombard      = mts_env_bool(L"MTS_OPT_S8B_BOMBARDMENT", true);
    g_s8b.opt_follow       = mts_env_bool(L"MTS_OPT_S8B_FOLLOW", true);
    g_s8b.opt_orders       = mts_env_bool(L"MTS_OPT_S8B_ORDERS", true);
    g_s8b.opt_hull_balance = mts_env_bool(L"MTS_OPT_S8B_HULL_BALANCE", true);

    if (!g_s8b.opt_leader_exp && !g_s8b.opt_bombard && !g_s8b.opt_follow &&
        !g_s8b.opt_orders && !g_s8b.opt_hull_balance) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (all S8B sub-gates=0)");
        return res;
    }

    wchar_t verify_buf[64]{};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S8_DAILY_VERIFY", verify_buf, 64u);
    g_s8b.verify_limit = (vlen > 0u && vlen < 64u) ? parse_s8b_verify_limit(verify_buf) : 0u;

    g_s8b.enabled = true;
    res.enabled   = true;

    if (ctx.exe_base == 0u) {
        res.hooks_failed   = 1u;
        g_s8b.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "failed: exe_base == 0");
        return res;
    }

    // Initialize fast TEB TLS telemetry & per-tick date cache slots
    if (g_s8b.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s8b.tls_idx = TlsAlloc();
        g_s8b.fast_teb_tls = probe_fast_teb_tls(g_s8b.tls_idx);
    }
    if (g_s8b.threads == nullptr) {
        void* const raw = _aligned_malloc(sizeof(S8bThreadState) * kMaxS8bThreads, alignof(S8bThreadState));
        if (raw != nullptr) {
            std::memset(raw, 0, sizeof(S8bThreadState) * kMaxS8bThreads);
            g_s8b.threads = static_cast<S8bThreadState*>(raw);
        }
    }
    g_s8b.thread_count = 0;
    if (g_s8b.tls_idx != TLS_OUT_OF_INDEXES) {
        TlsSetValue(g_s8b.tls_idx, nullptr);
    }

    bind_default_exe_pointers(ctx.exe_base);
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_hook = [&](const char* name, uint32_t rva, void* detour, void** out_orig, const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, ctx.exe_base + rva, detour, out_orig, sig, sig_len)) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    };

    if (g_s8b.opt_leader_exp) {
        install_hook(
            "S8B1_FleetUpdateLeaderMonthlyExp",
            s8b_rva::kS8bFleetUpdateLeaderMonthlyExp,
            reinterpret_cast<void*>(&hk_s8b1_fleet_update_leader_monthly_exp),
            reinterpret_cast<void**>(&g_s8b.orig_leader_exp),
            kSigS8bFleetUpdateLeaderMonthlyExp,
            sizeof(kSigS8bFleetUpdateLeaderMonthlyExp));
    }
    if (g_s8b.opt_bombard) {
        install_hook(
            "S8B2_FleetUpdateBombardment",
            s8b_rva::kS8bFleetUpdateBombardment,
            reinterpret_cast<void*>(&hk_s8b2_fleet_update_bombardment),
            reinterpret_cast<void**>(&g_s8b.orig_bombard),
            kSigS8bFleetUpdateBombardment,
            sizeof(kSigS8bFleetUpdateBombardment));
    }
    if (g_s8b.opt_follow) {
        install_hook(
            "S8B3_FleetUpdateFollowFleet",
            s8b_rva::kS8bFleetUpdateFollowFleet,
            reinterpret_cast<void*>(&hk_s8b3_fleet_update_follow_fleet),
            reinterpret_cast<void**>(&g_s8b.orig_follow),
            kSigS8bFleetUpdateFollowFleet,
            sizeof(kSigS8bFleetUpdateFollowFleet));
    }
    if (g_s8b.opt_orders) {
        install_hook(
            "S8B4a_FleetUpdateOrdersSerial",
            s8b_rva::kS8bFleetUpdateOrdersSerial,
            reinterpret_cast<void*>(&hk_s8b4a_fleet_update_orders_serial),
            reinterpret_cast<void**>(&g_s8b.orig_orders),
            kSigS8bFleetUpdateOrdersSerial,
            sizeof(kSigS8bFleetUpdateOrdersSerial));
        install_hook(
            "S8B4b_AutoFleetOrderFindNextTask",
            s8b_rva::kS8bAutoFleetOrderFindNextTask,
            reinterpret_cast<void*>(&hk_s8b4b_auto_fleet_order_find_next_task),
            reinterpret_cast<void**>(&g_s8b.orig_auto_find_task),
            kSigS8bAutoFleetOrderFindNextTask,
            sizeof(kSigS8bAutoFleetOrderFindNextTask));
    }
    if (g_s8b.opt_hull_balance) {
        install_hook(
            "S8B5_FleetUpdateHullBalance",
            s8b_rva::kS8bFleetUpdateHullBalance,
            reinterpret_cast<void*>(&hk_s8b5_fleet_update_hull_balance),
            reinterpret_cast<void**>(&g_s8b.orig_hull_balance),
            kSigS8bFleetUpdateHullBalance,
            sizeof(kSigS8bFleetUpdateHullBalance));
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s8b.orig_leader_exp    = nullptr;
        g_s8b.orig_bombard       = nullptr;
        g_s8b.orig_follow        = nullptr;
        g_s8b.orig_orders        = nullptr;
        g_s8b.orig_auto_find_task= nullptr;
        g_s8b.orig_hull_balance  = nullptr;
        g_s8b.opt_leader_exp     = false;
        g_s8b.opt_bombard        = false;
        g_s8b.opt_follow         = false;
        g_s8b.opt_orders         = false;
        g_s8b.opt_hull_balance   = false;
        res.hooks_ok             = 0u;
    }

    res.installed      = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_s8b.installed    = res.installed;
    g_s8b.hooks_ok     = res.hooks_ok;
    g_s8b.hooks_failed = res.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "hooks=%u/%u teb_tls=%u verify=%s",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        g_s8b.fast_teb_tls ? 1u : 0u,
        g_s8b.verify_limit > 0u ? "on" : "off");

    s8b_logf("[opt_s8b_fleet_serial] %s\n", res.summary);
    return res;
}

void shutdown_s8b_fleet_serial(bool process_terminating) {
    if (!g_s8b.enabled) return;

    if (!process_terminating) {
        if (g_s8b.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s8b.tls_idx);
            g_s8b.tls_idx      = TLS_OUT_OF_INDEXES;
            g_s8b.fast_teb_tls = false;
        }
        if (g_s8b.threads != nullptr) {
            _aligned_free(g_s8b.threads);
            g_s8b.threads = nullptr;
        }
        g_s8b.thread_count = 0;
    }

    g_s8b.enabled   = false;
    g_s8b.installed = false;
}

void append_s8b_fleet_serial_json(char* buf, size_t buf_cap, size_t* pos) {
    const S8bFleetSerialStatsSnapshot s = get_s8b_fleet_serial_stats();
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
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"leader_exp_day_skips\": %llu, "
        "\"leader_exp_day2_null_skips\": %llu, "
        "\"leader_exp_active_runs\": %llu, "
        "\"bombard_fast_skips\": %llu, "
        "\"bombard_active_runs\": %llu, "
        "\"follow_fast_skips\": %llu, "
        "\"follow_active_runs\": %llu, "
        "\"orders_idle_skips\": %llu, "
        "\"orders_noop_steady_skips\": %llu, "
        "\"orders_auto_retry_skips\": %llu, "
        "\"orders_active_runs\": %llu, "
        "\"auto_order_bfs_bypass_hits\": %llu, "
        "\"auto_order_invalid_sys_skips\": %llu, "
        "\"auto_order_suborders_started\": %llu, "
        "\"auto_order_fallbacks\": %llu, "
        "\"hull_balance_fast_skips\": %llu, "
        "\"hull_balance_active_runs\": %llu, "
        "\"verify_enabled\": %s, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.leader_exp_day_skips),
        static_cast<unsigned long long>(s.leader_exp_day2_null_skips),
        static_cast<unsigned long long>(s.leader_exp_active_runs),
        static_cast<unsigned long long>(s.bombard_fast_skips),
        static_cast<unsigned long long>(s.bombard_active_runs),
        static_cast<unsigned long long>(s.follow_fast_skips),
        static_cast<unsigned long long>(s.follow_active_runs),
        static_cast<unsigned long long>(s.orders_idle_skips),
        static_cast<unsigned long long>(s.orders_noop_steady_skips),
        static_cast<unsigned long long>(s.orders_auto_retry_skips),
        static_cast<unsigned long long>(s.orders_active_runs),
        static_cast<unsigned long long>(s.auto_order_bfs_bypass_hits),
        static_cast<unsigned long long>(s.auto_order_invalid_sys_skips),
        static_cast<unsigned long long>(s.auto_order_suborders_started),
        static_cast<unsigned long long>(s.auto_order_fallbacks),
        static_cast<unsigned long long>(s.hull_balance_fast_skips),
        static_cast<unsigned long long>(s.hull_balance_active_runs),
        s.verify_limit > 0u ? "true" : "false",
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::s8
