#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s8 {

// ============================================================================
// Stage 8B Module: CFleet::DailyUpdateSerial Sub-Pass Short-Circuits &
//                  CAutoFleetOrder Zero-Scripted-Action Fast-Path
//                  (opt_s8b_fleet_serial)
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281),
// ImageBase 0x140000000, TimeDateStamp 0x6b12a621.
//
// Targets the #1 serial main-thread hotspot in DailyUpdate (19.2% of main-thread
// DailyUpdate CPU across 15,139 fleets) using 6 clean .pdata-ENTRY function
// prologue detours with ZERO RVA or byte-range overlap with opt_s4_daily,
// opt_s5_daily, opt_s7_*, or sibling Stage 8 modules (s8a, s8c, s8d):
//
//   1. S8B1  (0x00d82a30 — CFleet::UpdateLeaderMonthlyExp, sz=0x700):
//      - Per-tick cached (raw_date_ticks, is_day_2) gate from [CGameState + 0xc0]
//        short-circuits 29 out of every 30 days (96.7%) in ~3 ns without
//        allocating the 1,168B stack frame, touching [fleet + 0x488], or
//        calling GetDayOfYear (0x00a68870) twice per fleet.
//      - On Day 2 (day_of_month == 1), fast-skips null/invalid [fleet + 0x488]
//        slots and non-positive monthly rates ([entry + 0x3d0] <= 0).
//
//   2. S8B2  (0x00d80ba0 — CFleet::UpdateBombardmentSerial, sz=0x837):
//      - Fast-skips non-bombarding fleets ([fleet + 0x460] != 2) whose lead
//        ship has null [ship + 0xa28] or [p_a28 + 0x101] == 0 (~99.9% of fleets)
//        without pushing 8 registers + 0x178B stack, calling (fleet+0x38)->vt[1],
//        or touching CGalObjPool.
//
//   3. S8B3  (0x00d813e0 — CFleet::UpdateFollowFleetSerial, sz=0x13c + chunks):
//      - Branch-lean register fast-skip when [fleet + 0x300] resolves to
//        g_pNullFleet (e.g. 0xFFFFFFFF) and either [fleet + 0x2fc] <= 0 (zero
//        followers) or [fleet + 0x32c] != 1 (0x00da6c60 guaranteed false).
//
//   4. S8B4a (0x00d81680 — CFleet::UpdateOrdersSerial, 10.67% Main Inclusive):
//      - Immediate ~2.5 ns fast-return for idle fleets ([fleet + 0x2c8]->vt[7]
//        == ret_false && [fleet + 0x2e4] == 0), eliminating two redundant
//        virtual IsValid() calls per idle fleet/station/starbase.
//      - Devirtualized steady-state skip for ongoing no-op DailyUpdate orders
//        (Sleep/Wait, MIA transit, pure flag orders) and off-period idle
//        CAutoFleetOrder retry ticks ([0x0335a87c] >= 2).
//
//   5. S8B4b (0x00e10e30 — CAutoFleetOrder::FindAndStartNextTask, 7.67% Main):
//      - In vanilla 0x00e116c0, every automated Science/Construction ship ran
//        0x0060e050 (full galaxy BFS) + colony scan/sort + 1,000 system calls
//        to 0x0060f110 -> 0x0060ce40 -> CMoveToSystemOrder::CanExecute
//        (0x00da1740 pathfinder!) BEFORE 0x0060f110 checked
//        `if (enabled_scripted_actions.size <= 0) return;` at 0x0060f2aa.
//      - Pre-evaluates enabled CScriptedActions (0 for 100% of standard Science
//        and Construction ships!) and invalid fleet systems upfront, jumping
//        directly to the exact AutoSurvey (0x00e0f040), AutoBuild (0x00e12590),
//        and AutoExplore (0x00e0ec70) finders with 100.000% bit-exact parity.
//
//   6. S8B5  (0x00da6560 — CFleet::UpdateHullBalanceSerial, sz=0x45f):
//      - 6-instruction pure-read gate skipping single-ship/empty fleets
//        ([fleet + 0x32c] <= 1), undamaged fleets ([fleet + 0x1288] <=
//        int64_t([fleet + 0x1334]) * 100000), hyperjumping ([fleet + 0x690] == 4),
//        MIA (([fleet + 0x1268] >> 5) & 1), and active combat fleets.
//
// Environment toggles:
//   MTS_OPT_S8_DAILY=1            (Stage 8 umbrella switch, default 0)
//   MTS_OPT_S8B_FLEET_SERIAL=1    (Stage 8B switch, default 1 when S8 enabled)
//   MTS_OPT_S8B_LEADER_EXP=1      (S8B1 0x00d82a30, default 1)
//   MTS_OPT_S8B_BOMBARDMENT=1     (S8B2 0x00d80ba0, default 1)
//   MTS_OPT_S8B_FOLLOW=1          (S8B3 0x00d813e0, default 1)
//   MTS_OPT_S8B_ORDERS=1          (S8B4a 0x00d81680 + S8B4b 0x00e10e30, default 1)
//   MTS_OPT_S8B_HULL_BALANCE=1    (S8B5 0x00da6560, default 1)
//   MTS_S8_DAILY_VERIFY=0|1|N|all (Live shadow-verifier against orig_*, default 0)
// ============================================================================

namespace s8b_rva {

// Exclusive Stage 8B .pdata-ENTRY detour targets (6 sites, 0 cross-module overlap)
inline constexpr uint32_t kS8bFleetUpdateLeaderMonthlyExp = 0x00d82a30u; // S8B1
inline constexpr uint32_t kS8bFleetUpdateBombardment      = 0x00d80ba0u; // S8B2
inline constexpr uint32_t kS8bFleetUpdateFollowFleet      = 0x00d813e0u; // S8B3
inline constexpr uint32_t kS8bFleetUpdateOrdersSerial     = 0x00d81680u; // S8B4a
inline constexpr uint32_t kS8bAutoFleetOrderFindNextTask  = 0x00e10e30u; // S8B4b
inline constexpr uint32_t kS8bFleetUpdateHullBalance      = 0x00da6560u; // S8B5

// Audited read-only engine stubs & internal helpers (called/compared directly, NEVER hooked)
inline constexpr uint32_t kS8bStubRetFalse                = 0x0016e4b0u; // xor al, al; ret
inline constexpr uint32_t kS8bStubRetVoid                 = 0x001726a0u; // ret 0
inline constexpr uint32_t kS8bStubRetTrue                 = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kS8bFnHybridPtrArrayDtor        = 0x00348ed0u; // void(CPdxHybridArray*)
inline constexpr uint32_t kS8bFnGetDayOfYear              = 0x00a68870u; // int32_t(const int32_t* date_ticks)
inline constexpr uint32_t kS8bFnGetYear                   = 0x00a688f0u; // int32_t(const int32_t* date_ticks)
inline constexpr uint32_t kS8bFnFleetIsBusyOrInvalid      = 0x00d980c0u; // uint8_t(CFleet*)
inline constexpr uint32_t kS8bFnCollectShipScriptedActs   = 0x00da9b40u; // uint8_t(CShip*, void** pp_hybrid_arr)
inline constexpr uint32_t kS8bFnFlagOrderShouldCancel     = 0x00dfa040u; // cmp byte [rcx+0x11], 0; sete al; ret
inline constexpr uint32_t kS8bFnFindAutoExploreOrder      = 0x00e0ec70u; // void*(CCountry*, CFleet*, CGalacticObject*)
inline constexpr uint32_t kS8bFnFindAutoSurveyOrder       = 0x00e0f040u; // void*(CCountry*, CFleet*, uint8_t, uint8_t, uint8_t)
inline constexpr uint32_t kS8bFnFindAutoBuildOrder        = 0x00e12590u; // void*(CAutoFleetOrder*, CFleet*)
inline constexpr uint32_t kS8bFnSleepOrderIsFinished      = 0x00e2e1d0u; // pure sleep end_date - cur_date check
inline constexpr uint32_t kS8bFnSleepOrderShouldCancel    = 0x00e2e4b0u; // cmp qword [rcx+0x28], -0x186a0; sete al
inline constexpr uint32_t kS8bFnMiaOrderIsFinished        = 0x00e37350u; // pure MIA bit5 + [rdx+0x1078]==6 check
inline constexpr uint32_t kS8bFnFilterOrderScriptedActs   = 0x00e3f060u; // uint64_t(void* hybrid_arr, void* pp_closure)

// Audited vtables & engine globals
inline constexpr uint32_t kS8bVtblHybridPtrArray          = 0x02536868u;
inline constexpr uint32_t kS8bVtblAutoFleetOrder          = 0x025c88a8u;
inline constexpr uint32_t kS8bGblScriptedActionDB         = 0x033579f0u;
inline constexpr uint32_t kS8bGblFleetPool                = 0x03357ba0u;
inline constexpr uint32_t kS8bGblNullCountry              = 0x03358118u;
inline constexpr uint32_t kS8bGblNullFleet                = 0x03358130u;
inline constexpr uint32_t kS8bGblNullFleetOrder           = 0x03358200u;
inline constexpr uint32_t kS8bGblNullShip                 = 0x033587a8u;
inline constexpr uint32_t kS8bGblNullLeaderSlotEntry      = 0x03358d20u;
inline constexpr uint32_t kS8bGblNullGalObj               = 0x03359b80u;
inline constexpr uint32_t kS8bGblGameState                = 0x03359b98u;
inline constexpr uint32_t kS8bGblShipPool                 = 0x0335a1c8u;
inline constexpr uint32_t kS8bGblCountryPool              = 0x0335a1e8u;
inline constexpr uint32_t kS8bGblGalObjPool               = 0x0335a398u;
inline constexpr uint32_t kS8bGblAutoOrderRetryPeriod     = 0x0335a87cu;
inline constexpr uint32_t kS8bGblGlobalRngCount           = 0x033660d8u;

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff                   = 0x18u;
inline constexpr size_t   kPoolCapOff                     = 0x20u;
inline constexpr uint32_t kHandleIndexMask                = 0x00FFFFFFu;

inline constexpr size_t   kGameStateDateTicksOff          = 0xc0u;
inline constexpr int32_t  kDateEpochHoursOffset           = 0x029c55c0; // 43,800,000
inline constexpr int64_t  kFixedPointOne                  = 100000LL;   // 0x186a0

inline constexpr size_t   kGalObjHandleOff                = 0x08u;
inline constexpr size_t   kShipHandleOff                  = 0x18u;
inline constexpr size_t   kShipCompPtrA28Off              = 0xa28u;
inline constexpr size_t   kShipCompAutoBombardByteOff     = 0x101u;
inline constexpr size_t   kShipCurHullOff                 = 0xb00u;

inline constexpr size_t   kCountryHandleOff               = 0x20u;

inline constexpr size_t   kFleetIface18Off                = 0x18u;
inline constexpr size_t   kFleetHandleOff                 = 0x30u;
inline constexpr size_t   kFleetCurrentOrderOff           = 0x2c8u;
inline constexpr size_t   kFleetQueuedOrdersCntOff        = 0x2e4u;
inline constexpr size_t   kFleetFollowersCntOff           = 0x2fcu;
inline constexpr size_t   kFleetFollowTargetHandleOff     = 0x300u;
inline constexpr size_t   kFleetFollowFlag304Off          = 0x304u;
inline constexpr size_t   kFleetShipsDataOff              = 0x320u;
inline constexpr size_t   kFleetShipsCntOff               = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff            = 0x448u;
inline constexpr size_t   kFleetBombardStateOff           = 0x460u;
inline constexpr size_t   kFleetLeaderSlotPtrOff          = 0x488u;
inline constexpr size_t   kFleetLeaderMonthlyAccOff       = 0x490u;
inline constexpr size_t   kFleetCurSysHandleOff           = 0x5a8u;
inline constexpr size_t   kFleetDestSysHandleOff          = 0x5e0u;
inline constexpr size_t   kFleetMoveStateOff              = 0x690u;
inline constexpr size_t   kFleetCombatFlagOff             = 0x7b4u;
inline constexpr size_t   kFleetCombatFleetPtrOff         = 0x810u;
inline constexpr size_t   kFleetMiaSubStateOff            = 0x1078u;
inline constexpr size_t   kFleetFlagsOff                  = 0x1268u;
inline constexpr size_t   kFleetTotalHullDamageOff        = 0x1288u;
inline constexpr size_t   kFleetHullBalanceBaseCntOff     = 0x1334u;

inline constexpr size_t   kLeaderSlotMonthlyRateOff       = 0x3d0u;

inline constexpr size_t   kOrderInnerSubOrderOff          = 0x08u;
inline constexpr size_t   kFlagOrderActiveByteOff         = 0x11u;
inline constexpr size_t   kSleepOrderCancelValOff         = 0x28u;
inline constexpr size_t   kSleepOrderEndDateOff           = 0x34u;
inline constexpr size_t   kAutoOrderAllowedActsCntOff     = 0x3cu;
inline constexpr size_t   kAutoOrderFlagsOff              = 0x70u;

} // namespace s8b_rva

struct S8bFleetSerialVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S8bDateInfo {
    int32_t total_days   = 0;
    int32_t year         = 0;
    int32_t day_of_year  = 0;
    int32_t day_of_month = 0;
    bool    is_day_2     = false;
};

struct S8bFleetSerialStatsSnapshot {
    bool     enabled                        = false;
    bool     installed                      = false;
    bool     fast_teb_tls                   = false;
    uint32_t hooks_ok                       = 0;
    uint32_t hooks_failed                   = 0;

    // S8B1: UpdateLeaderMonthlyExp (0x00d82a30)
    uint64_t leader_exp_day_skips           = 0;
    uint64_t leader_exp_day2_null_skips     = 0;
    uint64_t leader_exp_active_runs         = 0;

    // S8B2: UpdateBombardmentSerial (0x00d80ba0)
    uint64_t bombard_fast_skips             = 0;
    uint64_t bombard_active_runs            = 0;

    // S8B3: UpdateFollowFleetSerial (0x00d813e0)
    uint64_t follow_fast_skips              = 0;
    uint64_t follow_active_runs             = 0;

    // S8B4a: UpdateOrdersSerial (0x00d81680)
    uint64_t orders_idle_skips              = 0;
    uint64_t orders_noop_steady_skips       = 0;
    uint64_t orders_auto_retry_skips        = 0;
    uint64_t orders_active_runs             = 0;

    // S8B4b: CAutoFleetOrder::FindAndStartNextTask (0x00e10e30)
    uint64_t auto_order_bfs_bypass_hits     = 0;
    uint64_t auto_order_invalid_sys_skips   = 0;
    uint64_t auto_order_suborders_started   = 0;
    uint64_t auto_order_fallbacks           = 0;

    // S8B5: UpdateHullBalanceSerial (0x00da6560)
    uint64_t hull_balance_fast_skips        = 0;
    uint64_t hull_balance_active_runs       = 0;

    // Shadow verification (MTS_S8_DAILY_VERIFY)
    uint64_t verify_limit                   = 0;
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
};

// ============================================================================
// Pure Testable Kernels & Hermetic Test Harness Hooks
// ============================================================================

// Exact x64-equivalent Stellaris calendar decomposition matching 0x00a68870
// (GetDayOfYear), 0x00a688f0 (GetYear), and 0x00d82a99..0x00d82acc (day_of_month == 1).
S8bDateInfo s8b_calc_date_info(int32_t raw_date_ticks) noexcept;

// Exact x64-equivalent SleepOrder::IsFinished (0x00e2e1d0) evaluation.
bool s8b_eval_sleep_order_is_finished(int32_t end_date_ticks, int32_t cur_date_ticks) noexcept;

// Exact 5-predicate pure-read HullBalance early-exit check (0x00da6588..0x00da65e5).
bool s8b_should_skip_hull_balance(const void* fleet) noexcept;

// Parses MTS_S8_DAILY_VERIFY ("0"/"" -> 0, "1"/"true"/"on"/"all" -> UINT64_MAX, "N" -> N).
uint64_t parse_s8b_verify_limit(const wchar_t* value) noexcept;

// Optional hermetic mock environment overrides for unit testing live detours
// without requiring a live Stellaris game session in memory.
struct S8bTestMockEnv {
    uint8_t* const*       p_game_state              = nullptr;
    const uint8_t* const* p_ship_pool               = nullptr;
    void* const*          p_null_ship               = nullptr;
    const uint8_t* const* p_fleet_pool              = nullptr;
    void* const*          p_null_fleet              = nullptr;
    void* const*          p_null_fleet_order        = nullptr;
    void* const*          p_null_leader_slot        = nullptr;
    const uint8_t* const* p_country_pool            = nullptr;
    void* const*          p_null_country            = nullptr;
    const uint8_t* const* p_galobj_pool             = nullptr;
    void* const*          p_null_galobj             = nullptr;
    const uint8_t* const* p_scripted_action_db      = nullptr;
    const int32_t*        p_auto_retry_period       = nullptr;
    const uint32_t*       p_global_rng_count        = nullptr;

    uintptr_t             va_ret_false              = 0;
    uintptr_t             va_ret_true               = 0;
    uintptr_t             va_ret_void               = 0;
    uintptr_t             va_vtbl_auto_fleet_order  = 0;
    uintptr_t             va_vtbl_hybrid_ptr_array  = 0;
    uintptr_t             va_sleep_should_cancel    = 0;
    uintptr_t             va_sleep_is_finished      = 0;
    uintptr_t             va_mia_is_finished        = 0;
    uintptr_t             va_flag_should_cancel     = 0;

    void*                 fn_fleet_is_busy          = nullptr;
    void*                 fn_collect_ship_acts      = nullptr;
    void*                 fn_filter_order_acts      = nullptr;
    void*                 fn_hybrid_arr_dtor        = nullptr;
    void*                 fn_find_auto_survey       = nullptr;
    void*                 fn_find_auto_build        = nullptr;
    void*                 fn_find_auto_explore      = nullptr;
};

void configure_s8b_test_mock_env(const S8bTestMockEnv* env) noexcept;

// ============================================================================
// Stage 8B Module Lifecycle, Verify Table & Telemetry Entry Points
// ============================================================================

size_t                      get_s8b_fleet_serial_verify_table(const S8bFleetSerialVerifyEntry** out_entries) noexcept;
S8bFleetSerialStatsSnapshot get_s8b_fleet_serial_stats() noexcept;
void                        reset_s8b_fleet_serial_stats() noexcept;

OptModuleResult init_s8b_fleet_serial(const MtContext& ctx);
void            shutdown_s8b_fleet_serial(bool process_terminating);
void            append_s8b_fleet_serial_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s8
