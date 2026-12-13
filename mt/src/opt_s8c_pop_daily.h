#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace mts {
namespace s8 {

// ============================================================================
// Stage 8C DailyUpdate Slice 3 (`opt_s8c_pop_daily`):
//   CPopGroup::DailyUpdateSerial (0x0073cb50, 11.83% of DailyUpdate Main Thread)
//   + CPopGroup::DailyPrePass2   (0x0073c720,  5.79% of Active-Worker CPU)
//   Steady-State Zero-Virtual-Call & Zero-RFO Fast-Paths
//
// Audited against Stellaris Corona Borealis v4.6.2 (9281),
//   TimeDateStamp = 0x6b12a621, ImageBase = 0x140000000.
//
// Two surgical, 100.000% bit-exact top-level .pdata detours (ZERO RVA or byte
// overlap with Stages 3A-7 and sibling Stage 8 slices s8a/s8b/s8d):
//
//   1. S8C1_PopGroupDailySerial (0x0073cb50):
//      Eliminates four compounding per-PopGroup daily serial bottlenecks:
//        a) Dead 0x0073cfa0 (CPopGroup::GetOwnerCountry) elimination:
//           Vanilla unconditionally calls 0x0073cfa0(pg) at 0x0073ce2e
//           (traversing CColonyPool -> 0x00deb860 -> CPlanet::vt[11] ->
//           CCountryPool) on 100% of pop groups every day, even though `rbx`
//           is ONLY read inside `if (([scratch + 0x274] >> 6) & 1)` at
//           0x0073cebd (< 0.2% of pop-days).
//        b) Devirtualized `(scratch + 0x250)->vt[7]()` & `[scratch + 0x270]`
//           order inversion:
//           Vanilla calls `(scratch + 0x250)->vt[7]()` (`0x001cad30`: pure
//           `lea rax, [rcx - 0x18]; ret`) on 100% of pop groups before testing
//           `[scratch + 0x270] > 0`. Guarded devirtualization checks
//           `[scratch + 0x270] > 0 && [scratch + 0x24c] > 0` in 2 loads with
//           zero indirect calls.
//        c) Inline zero-virtual-call steady-state demographic table validation
//           for `0x00747870(pg, pg + 0x2b0)` (`CPopProportionTable<SJobKey16>`)
//           and `0x007477d0(pg)` (`CPopProportionTable<uint32_t>` at `pg+0x1f0`),
//           plus `0x00747610(pg)` empty-job fast skip when `[scratch+0x30]==0`:
//           When all entries have `amount > 0`, valid `CPopJob` / `CJobType`
//           keys (guarded-devirtualized against `0x001c9600`, `0x0016e4b0`,
//           `0x001cbad0` with 1-slot job-handle memoization across `+0x2b0`
//           and `+0x1f0`), and `sum(amounts) == pg->m_nPopAmount` (`[pg+0x3d0]`),
//           both `0x00747870` and `0x007477d0` perform ZERO memory writes and
//           return immediately.
//        d) Staggered 30-day `bit 7`-only (`0x0080`) fast path:
//           Even on the 1-in-30 day when `bit 7` of `[scratch + 0x274]` fires
//           (`0x0073ca60` + `0x0073c630`) while `bit 6 == 0`, executes the
//           exact table copy + inline steady-state check without calling dead
//           `0x0073cfa0` (`GetOwnerCountry`).
//
//   2. S8C2_PopGroupDailyPrePass2 (0x0073c720):
//      Eliminates redundant work and false-sharing RFO writes across 12+
//      worker threads during `0x0034acf0 -> 0x003a3810`:
//        a) O(1) stratum rank pre-gate (`[pg->m_pCategory + 0x9b8] > *0x0335a480`)
//           skipping `CColonyPool` + `[colony + 0x10e8]` linear scan +
//           `0x007486f0` (`GetOwnerCountry` + `CSpeciesPool` + `0x008d8990`
//           `GetSpeciesRights` + `0x002d4bc0` `ModifierValueLookup(0xae)`)
//           immediately for non-slave-eligible strata (Rulers / Gestalts).
//        b) Lock-free per-thread tick-stamped `(date_ticks, colony_h)` &
//           `(date_ticks, country)` Slaver-Guilds cache (in fast TEB TLS):
//           Resolves `owner_country` and checks `country->m_Modifier[0xae] <= 0`
//           (`country_pop_enslaved_mult`) ONCE per colony/country per thread
//           per day, eliminating `0x007486f0` + `0x008d8990` + `[colony+0x10e8]`
//           scans for 99%+ of Worker/Specialist pop groups in non-Slaver-Guilds
//           empires while running exact `0x007486f0` whenever `mult_fp > 0`.
//        c) Empty-table fast skips for `0x0073c630(pg + 0x390, scratch + 0x1f0)`
//           and `0x008882e0(pg + 0x420)` (`[pg + 0x434] <= 0`), plus Zero-RFO
//           read-before-write discipline on `[pg + 0x3ac]`, `[pg + 0x860]`,
//           `[pg + 0x868]`, and `[pg + 0x188]`.
//
// Environment toggles:
//   MTS_OPT_S8_DAILY=1            (Stage 8 master switch)
//   MTS_OPT_S8_DAILY_POP=1        (S8C slice switch, default = master; alias MTS_OPT_S8C_POP_DAILY)
//   MTS_OPT_S8C_SERIAL=1          (S8C1 0x0073cb50 hook toggle, default 1)
//   MTS_OPT_S8C_PREPASS2=1        (S8C2 0x0073c720 hook toggle, default 1)
//   MTS_S8_DAILY_VERIFY=0|1|N     (live bit-exact shadow verification against orig_*)
// ============================================================================

namespace pop_daily_rva {

// Hooked top-level .pdata function entry RVAs (2 clean 5B-stolen prologues)
inline constexpr uint32_t kPopGroupDailySerial          = 0x0073cb50u; // S8C1
inline constexpr uint32_t kPopGroupDailyPrePass2        = 0x0073c720u; // S8C2

// Audited internal Stellaris helpers (called directly, NEVER hooked by S8C)
inline constexpr uint32_t kModNodePropagateDirty        = 0x002d2d30u;
inline constexpr uint32_t kModNodeMgrEnqueueDirty       = 0x002d3fc0u;
inline constexpr uint32_t kModifierValueLookup          = 0x002d4bc0u; // chains cleanly if hooked by opt_daily
inline constexpr uint32_t kCopyPopModHash390            = 0x0073c630u;
inline constexpr uint32_t kCopyJobCatTable              = 0x0073ca60u;
inline constexpr uint32_t kGetPopGroupOwnerCountry      = 0x0073cfa0u;
inline constexpr uint32_t kClearNonWorkingPopJobs       = 0x00747610u;
inline constexpr uint32_t kSyncPopJobCounts1f0          = 0x007477d0u;
inline constexpr uint32_t kSyncPopJobCatCounts2b0       = 0x00747870u;
inline constexpr uint32_t kCalcSlaverGuildsEnslaved     = 0x007486f0u;
inline constexpr uint32_t kTickPopTimedModifiers420     = 0x008882e0u;
inline constexpr uint32_t kPlanetGetCoordObj            = 0x00deb860u;

// Audited known vtable target method RVAs (for guarded devirtualization)
inline constexpr uint32_t kVtRetFalse                   = 0x0016e4b0u; // xor al, al; ret
inline constexpr uint32_t kVtRetTrue                    = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kVtScratch250GetArr           = 0x001cad30u; // lea rax, [rcx - 0x18]; ret
inline constexpr uint32_t kVtJobTypeIsValid             = 0x001cbad0u; // cmp byte ptr [rcx + 0x71], 0; sete al; ret
inline constexpr uint32_t kVtPropTableGetKeys           = 0x002a0270u; // lea rax, [rcx + 0x28]; ret
inline constexpr uint32_t kVtTable1f0IsJobHandleValid   = 0x00737070u;
inline constexpr uint32_t kVtTable2b0IsJobKey16Valid    = 0x007375e0u;

// Audited Stellaris v4.6.2 globals
inline constexpr uint32_t kPopDailyScratchPtr           = 0x02a357e0u; // SPopDailyScratch* (0x278B stride)
inline constexpr uint32_t kPopDailyScratchCnt           = 0x02a357ecu; // int32_t initialized count
inline constexpr uint32_t kParallelForGuardFlag         = 0x02a42688u; // uint8_t g_bInParallelBlock
inline constexpr uint32_t kNullJobTypePtr               = 0x03357d38u; // CJobType* sentinel (unemployed key +0x08)
inline constexpr uint32_t kNullCountryPtr               = 0x03358118u;
inline constexpr uint32_t kNullPopJobPtr                = 0x03358858u;
inline constexpr uint32_t kNullPopGroupPtr              = 0x03358888u;
inline constexpr uint32_t kModNodeManagerPtr            = 0x03359b78u;
inline constexpr uint32_t kNullColonyPtr                = 0x03359b88u;
inline constexpr uint32_t kGameStatePtr                 = 0x03359b98u;
inline constexpr uint32_t kPopGroupPoolPtr              = 0x0335a1d0u;
inline constexpr uint32_t kCountryPoolPtr               = 0x0335a1e8u;
inline constexpr uint32_t kPopJobPoolPtr                = 0x0335a210u;
inline constexpr uint32_t kColonyPoolPtr                = 0x0335a388u;
inline constexpr uint32_t kSlaveEligibleMaxRankI32      = 0x0335a480u; // int32_t max category rank for 0x007486f0
inline constexpr uint32_t kGlobalRngCount               = 0x033660d8u; // uint32_t monotonic GlobalRNG counter

// Modifier ID queried on CCountry::m_Modifier (+0x3670) by 0x007486f0 @ 0x00748861
inline constexpr int32_t  kModCountryPopEnslavedMultId  = 0x000000ae;

// Verified CEntityPool & object sizes/offsets
inline constexpr size_t   kPoolSlotsOff                 = 0x18u;
inline constexpr size_t   kPoolCapOff                   = 0x20u;
inline constexpr size_t   kGameStateDateTicksOff        = 0x0c0u;

inline constexpr size_t   kPopGroupByteSize             = 0x870u; // verified @ 0x001f0e0d
inline constexpr size_t   kPopDailyScratchStride        = 0x278u; // verified @ 0x002fc193 / 0x0034e847

// Verified CPopGroup offsets
inline constexpr size_t   kPgVtableSubObjOff            = 0x008u;
inline constexpr size_t   kPgHandleOff                  = 0x010u;
inline constexpr size_t   kPgModNodeOff                 = 0x018u;
inline constexpr size_t   kPgModNodeIdOff               = 0x020u; // int32_t (-1 = unregistered)
inline constexpr size_t   kPgModNodeDirtyOff            = 0x120u; // uint8_t
inline constexpr size_t   kPgFlagsOff                   = 0x188u; // uint16_t
inline constexpr size_t   kPgSpeciesHandleOff           = 0x198u; // uint32_t
inline constexpr size_t   kPgCategoryPtrOff             = 0x1a0u; // const uint8_t* (+0x9b8 int32_t rank)
inline constexpr size_t   kPgColonyHandleOff            = 0x1a8u; // uint32_t
inline constexpr size_t   kPgJobTable1f0Off             = 0x1f0u; // CPopProportionTable<uint32_t>
inline constexpr size_t   kPgJob1f0AmtsDataOff          = 0x200u; // int32_t*
inline constexpr size_t   kPgJob1f0AmtsSizeOff          = 0x20cu; // int32_t
inline constexpr size_t   kPgJob1f0KeysDataOff          = 0x220u; // uint32_t*
inline constexpr size_t   kPgJob1f0KeysSizeOff          = 0x22cu; // int32_t
inline constexpr size_t   kPgJobCatTable2b0Off          = 0x2b0u; // CPopProportionTable<SJobKey16>
inline constexpr size_t   kPgJob2b0AmtsDataOff          = 0x2c0u; // int32_t*
inline constexpr size_t   kPgJob2b0AmtsSizeOff          = 0x2ccu; // int32_t
inline constexpr size_t   kPgJob2b0KeysDataOff          = 0x2e0u; // SJobKey16* (16B stride)
inline constexpr size_t   kPgJob2b0KeysSizeOff          = 0x2ecu; // int32_t
inline constexpr size_t   kPgHash370Off                 = 0x370u; // hash table #1 (+0x380 int32_t count)
inline constexpr size_t   kPgHash370CountOff            = 0x380u; // int32_t
inline constexpr size_t   kPgHash390Off                 = 0x390u; // hash table #2 (+0x3a0 int32_t count, +0x3ac float lf)
inline constexpr size_t   kPgHash390CountOff            = 0x3a0u; // int32_t
inline constexpr size_t   kPgHash390LoadFactorOff       = 0x3acu; // uint32_t (float bits)
inline constexpr size_t   kPgPopAmountOff               = 0x3d0u; // int32_t
inline constexpr size_t   kPgTimedMods420Off            = 0x420u; // CPdxArray<STimedPopMod> (0x28B stride)
inline constexpr size_t   kPgTimedMods420SizeOff        = 0x434u; // int32_t
inline constexpr size_t   kPgCachedStat0Off             = 0x840u; // int64_t (happiness)
inline constexpr size_t   kPgCachedStat1Off             = 0x848u; // int64_t
inline constexpr size_t   kPgCachedStat2Off             = 0x850u; // int64_t
inline constexpr size_t   kPgCachedStat3Off             = 0x858u; // int64_t
inline constexpr size_t   kPgCachedStat4Off             = 0x860u; // int64_t
inline constexpr size_t   kPgCachedStat5Off             = 0x868u; // int64_t

// Verified SPopDailyScratch (0x278B) offsets
inline constexpr size_t   kScratchStat0Off              = 0x000u; // int64_t
inline constexpr size_t   kScratchStat1Off              = 0x008u; // int64_t
inline constexpr size_t   kScratchStat2Off              = 0x010u; // int64_t
inline constexpr size_t   kScratchStat3Off              = 0x018u; // int64_t
inline constexpr size_t   kScratchStat4Off              = 0x020u; // int64_t
inline constexpr size_t   kScratchStat5Off              = 0x028u; // int64_t
inline constexpr size_t   kScratchCanWorkJobsOff        = 0x030u; // uint8_t
inline constexpr size_t   kScratchJobCat50Off           = 0x050u;
inline constexpr size_t   kScratchJobCat110Off          = 0x110u;
inline constexpr size_t   kScratchHash1d0Off            = 0x1d0u;
inline constexpr size_t   kScratchHash1f0Off            = 0x1f0u;
inline constexpr size_t   kScratchHash1f0CountOff       = 0x200u; // int32_t
inline constexpr size_t   kScratchHash1f0LoadFactorOff  = 0x20cu; // uint32_t (float bits)
inline constexpr size_t   kScratchShiftedArrSizeOff     = 0x24cu; // int32_t ([0x238 + 0x14])
inline constexpr size_t   kScratchShiftedSubObj250Off   = 0x250u; // vtable 0x0252e078 (vt[7] = 0x001cad30)
inline constexpr size_t   kScratchShiftedPopCountOff    = 0x270u; // int32_t
inline constexpr size_t   kScratchDirtyMaskOff          = 0x274u; // uint16_t

// Bitmask of [scratch + 0x274] consumed by 0x0073cb50:
//   bit 0 (0x01) | bit 3 (0x08) | bit 5 (0x20) | bit 6 (0x40) | bit 7 (0x80) = 0x00E9
//   (Note: bits 1=0x02, 2=0x04, 4=0x10, 8=0x100 belong to 0x0073c720 PrePass2 and are never read by 0x0073cb50!)
inline constexpr uint16_t kSerialDirtyAllMask           = 0x00E9u;
inline constexpr uint16_t kSerialDirtyBit7Only          = 0x0080u;
inline constexpr uint16_t kSerialDirtyBit6Faction       = 0x0040u;

// Verified CColony, CPopJob, CJobType, CPopCategory & CCountry offsets
inline constexpr size_t   kColonyVtableSubObjOff        = 0x008u;
inline constexpr size_t   kColonyHandleOff              = 0x010u;
inline constexpr size_t   kColonySlaveSpeciesDataOff    = 0x10e8u; // 0x0CB stride: [+0x04 int32_t cnt, +0x08 uint32_t sp_h]
inline constexpr size_t   kColonySlaveSpeciesCountOff   = 0x10f4u; // int32_t
inline constexpr size_t   kColonyCoordOff               = 0x10f8u; // uint64_t / void*

inline constexpr size_t   kPopJobHandleOff              = 0x008u;  // uint32_t (vtable at +0x00)
inline constexpr size_t   kJobTypeInvalidFlagOff        = 0x071u;  // uint8_t (0 == valid in 0x001cbad0)
inline constexpr size_t   kPopCategoryRankOff           = 0x9b8u;  // int32_t

inline constexpr size_t   kCountryVtableSubObjOff       = 0x018u;
inline constexpr size_t   kCountryHandleOff             = 0x020u;  // uint32_t
inline constexpr size_t   kCountryModifierOff           = 0x3670u; // CModifier
inline constexpr size_t   kCountryModIdsDataOff         = 0x3680u; // const int32_t*
inline constexpr size_t   kCountryModIdsCountOff        = 0x368cu; // int32_t

} // namespace pop_daily_rva

// ============================================================================
// Static Signature Verification Table (for PE64 & verify_all.py checks)
// ============================================================================
struct S8cPopDailyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s8c_pop_daily_verify_table(const S8cPopDailyVerifyEntry** out_entries) noexcept;

// ============================================================================
// Telemetry Snapshot & Hermetic Test Harness
// ============================================================================
struct S8cPopDailyStatsSnapshot {
    bool     enabled                          = false;
    bool     installed                        = false;
    bool     fast_teb_tls                     = false;
    uint32_t hooks_ok                         = 0;
    uint32_t hooks_failed                     = 0;
    uint64_t verify_limit                     = 0;

    // S8C1 (0x0073cb50 CPopGroup::DailyUpdateSerial) counters
    uint64_t serial_calls                     = 0;
    uint64_t serial_invalid_colony_skips      = 0;
    uint64_t serial_nonworking_empty_skips    = 0;
    uint64_t serial_nonworking_clears         = 0;
    uint64_t serial_steady_fast_skips         = 0;
    uint64_t serial_bit7_fast_commits         = 0;
    uint64_t serial_partial_table_resyncs     = 0;
    uint64_t serial_owner_country_elided      = 0;
    uint64_t serial_vt250_elided              = 0;
    uint64_t serial_rare_dirty_fallbacks      = 0;

    // S8C2 (0x0073c720 CPopGroup::DailyPrePass2) counters
    uint64_t prepass2_calls                   = 0;
    uint64_t prepass2_rank_slaver_skips       = 0;
    uint64_t prepass2_cached_noslaver_skips   = 0;
    uint64_t prepass2_active_slaver_evals     = 0;
    uint64_t prepass2_empty_hash_skips        = 0;
    uint64_t prepass2_empty_timed_mod_skips   = 0;
    uint64_t prepass2_rfo_writes_avoided      = 0;

    // Live shadow verification (MTS_S8_DAILY_VERIFY)
    uint64_t verify_checks                    = 0;
    uint64_t verify_mismatches                = 0;
};

S8cPopDailyStatsSnapshot get_s8c_pop_daily_stats() noexcept;
void                     reset_s8c_pop_daily_state_for_test() noexcept;

// Hermetic test environment enabling mt/test/test_s8c_pop_daily.cpp to test all
// steady-state fast paths, individual dirty bits (0, 3, 5, 6, 7, [rsi+0x270]>0,
// [rsi+0x30]==0), invalid colony early exit, PrePass2 slaver-guilds rank/country
// caching, multi-thread fast TEB TLS, and shadow-verifier mismatch detection
// end-to-end without requiring a live stellaris.exe process.
struct S8cPopDailyTestEnv {
    const void*     game_state_ptr            = nullptr;
    const void*     colony_pool_ptr           = nullptr;
    void*           null_colony_ptr           = nullptr;
    const void*     pop_job_pool_ptr          = nullptr;
    void*           null_pop_job_ptr          = nullptr;
    const void*     country_pool_ptr          = nullptr;
    void*           null_country_ptr          = nullptr;
    const void*     null_job_type_ptr         = nullptr;
    void*           mod_node_mgr_ptr          = nullptr;
    const uint8_t*  parallel_guard_flag_ptr   = nullptr;
    const uint32_t* global_rng_cnt_ptr        = nullptr;
    int32_t         slave_eligible_max_rank   = 1;
    bool            enable_serial             = true;
    bool            enable_prepass2           = true;
    uint64_t        verify_limit              = 0;

    // Optional known function VAs for testing guarded devirtualization in hermetic mode
    uintptr_t       va_vt_ret_true            = 0;
    uintptr_t       va_vt_ret_false           = 0;
    uintptr_t       va_vt_scratch250_get_arr  = 0;
    uintptr_t       va_vt_jobtype_is_valid    = 0;
    uintptr_t       va_vt_proptable_get_keys  = 0;
    uintptr_t       va_vt_table1f0_key_valid  = 0;
    uintptr_t       va_vt_table2b0_key_valid  = 0;

    using PopDailyFn             = void     (__fastcall*)(void* pop_group, void* scratch);
    using ClearNonWorkingJobsFn  = void     (__fastcall*)(void* pop_group);
    using SyncJobCounts1f0Fn     = void     (__fastcall*)(void* pop_group);
    using SyncJobCatCounts2b0Fn  = void     (__fastcall*)(void* pop_group, void* table_2b0);
    using CopyTableFn            = void*    (__fastcall*)(void* dst, const void* src);
    using ModNodePropDirtyFn     = void     (__fastcall*)(void* mod_node, uint32_t mask);
    using ModMgrEnqueueDirtyFn   = void     (__fastcall*)(void* mgr, int32_t node_id, uint32_t type_id);
    using ModValueLookupFn       = int64_t* (__fastcall*)(const void* mod, int64_t* out_val, int32_t mod_id);
    using TickTimedModsFn        = uint8_t  (__fastcall*)(void* timed_arr);
    using CalcSlaverGuildsFn     = uint8_t  (__fastcall*)(void* pop_group, int32_t cur_slave_cnt);
    using PlanetGetCoordObjFn    = void*    (__fastcall*)(uint64_t coord_val);

    PopDailyFn             orig_daily_serial         = nullptr;
    PopDailyFn             orig_daily_prepass2       = nullptr;

    ClearNonWorkingJobsFn  fn_clear_nonworking_jobs  = nullptr;
    SyncJobCounts1f0Fn     fn_sync_job_counts_1f0    = nullptr;
    SyncJobCatCounts2b0Fn  fn_sync_job_cat_2b0       = nullptr;
    CopyTableFn            fn_copy_job_cat_table     = nullptr;
    CopyTableFn            fn_copy_hash_390          = nullptr;
    ModNodePropDirtyFn     fn_modnode_prop_dirty     = nullptr;
    ModMgrEnqueueDirtyFn   fn_modmgr_enqueue_dirty   = nullptr;
    ModValueLookupFn       fn_mod_value_lookup       = nullptr;
    TickTimedModsFn        fn_tick_timed_mods        = nullptr;
    CalcSlaverGuildsFn     fn_calc_slaver_guilds     = nullptr;
    PlanetGetCoordObjFn    fn_planet_get_coord       = nullptr;
};

void configure_s8c_pop_daily_test_env(const S8cPopDailyTestEnv* env) noexcept;
void test_invoke_pop_group_daily_serial(void* pop_group, void* scratch) noexcept;
void test_invoke_pop_group_daily_prepass2(void* pop_group, void* scratch) noexcept;

// ============================================================================
// Stage 8C Module Lifecycle Entry Points (namespace mts::s8)
// ============================================================================
OptModuleResult init_s8c_pop_daily(const MtContext& ctx);
void            shutdown_s8c_pop_daily(bool process_terminating);
void            append_s8c_pop_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace s8
} // namespace mts
