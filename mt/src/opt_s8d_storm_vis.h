#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>
#include <windows.h>

namespace mts::s8 {

// ============================================================================
// Stage 8D DailyUpdate Sub-Module (opt_s8d_storm_vis):
//   1. Cosmic Storm Daily Pipeline (0x00f42cb0 / 0x00ec8790 — 10.50% Main CPU)
//   2. Country / Visibility Pass 5 & Pass 6 (0x00362fd0 / 0x00363190 / 0x007c1910 — 5.33% Main CPU)
//
// Audited against Stellaris Corona Borealis v4.6.2 (9281),
//   TimeDateStamp = 0x6b12a621, ImageBase = 0x140000000.
//
// Root-Cause Disassembly Findings:
//   [A] Why 0x00f42cb0 -> 0x00ec8790 burned 10.50% of DailyUpdate Main-Thread CPU:
//       1. Inside 0x00ec8790 (CCosmicStorm::DailyUpdate), after executing the storm's
//          daily scripted effect ([type+0x628]->vt[+0x50]), lines 0x00ec8a91..0x00ec9153
//          run a nested O(Storms * StormSystems * Countries) loop on the single Main Thread.
//          For every country with [c+0x361c] != 0 that explored the system, 0x00ec8c1e calls
//          0x00bbb8c0 (CCountryBorders::GetBorderDistanceInHops(&c->m_Borders, sys, _, 0)) —
//          an unhooked sibling of S7M6's 0x00bbb420 / 0x00bbbb30.
//          0x00bbb8c0 loops over BOTH border system lists ([borders+0x28..+0x34] AND
//          [borders+0x58..+0x64], e.g. 250+ owned systems) and calls 0x0083cc10
//          (GetSystemDistanceHopsWithBypasses) for EVERY (owned_sys, storm_sys) pair —
//          triggering 30,000+ separate BFS searches per day on the Main Thread (and
//          thrashing opt_ai's 8-slot source LRU 100% of the time when |owned_sys| > 8).
//       2. Inside 0x00ec9630 -> 0x00ecac20 -> 0x00768650 (CSpatialObject::CollectSystemsInRadius),
//          every active moving storm scans ALL N galaxy stars via CEntityPool + indirect
//          virtual (star+0x28)->vt[1]() calls + full 128-bit 0x003aa8f0 distance-squared
//          calls with O(K^2) linear deduplication on m_AffectedSystems.
//       3. When 0 storms / 0 influence fields / 0 aftermath zones are active, 0x00f42cb0,
//          0x00f45990, and 0x00f49700 still allocate 4 KiB _chkstk frames and flush all
//          per-thread CLogger parallel buffers (0x01d0b0c0) twice per day.
//
//   [B] Why 0x0034a230 -> 0x00363190 -> 0x007c1910 burned 5.33% Main CPU (4.33% Self):
//       1. Static coarse chunking (grain = N / (3*T)) + heap task futures in 0x00363190
//          caused severe straggler skew (~1,000x cost ratio between an 80-colony multicultural
//          empire and 60+ 0-colony primitives/fauna), leaving the Main Thread spinning idle
//          at 0x003632b0..0x003632ca (call 0x00171de0) for the entire duration of the heaviest
//          empire.
//       2. Inside 0x007c1910:
//          - 0x007ac860 -> 0x007cbde0 (CCountry::GetUniqueSpecies, unhooked by S7M1) walks
//            all colonies * pop_groups (e.g. 4,000 CPopGroups) with O(PopGroups * UniqueSpecies)
//            linear scans, 4,000 CSpecies pool lookups, 4,000 virtual IsValid() calls, and
//            _chkstk VLA + std::rotate.
//          - 0x007ac860 -> 0x0062db70 (CGameRules::SpeciesHasHappiness) allocates a 1,264-byte
//            frame and constructs/destroys THREE 368-byte CEventScope objects (0x00429770 /
//            0x002d0040 / 0x002cfa00) for EVERY unique species/subspecies every single day.
//          - 0x0081f770 (CalcStarbaseAndStationUsage) resolves CCountry* from g_CountryPool on
//            every station across 200-500 border systems instead of O(1) owner-handle compare.
//       3. Pass 5 (0x00362fd0 -> 0x0082a640) resolved all 920+ galaxy bypasses and called
//          virtual bp->vt[1]() separately for all ~188 countries (172,000+ vcalls/day).
//
// Ten surgical, 100.000% bit-exact detours (0 RVA collisions across all Stages 3A-8):
//   - S8D1a (0x00f42cb0): CCosmicStormManager::DailyUpdate O(1) empty fast-skip
//   - S8D1b (0x00f45990): CCosmicStormInfluenceFieldManager::DailyUpdate O(1) empty fast-skip
//   - S8D1c (0x00f49700): CCosmicStormAftermathManager::DailyUpdate O(1) empty fast-skip
//   - S8D1d (0x00768650): CSpatialObject::CollectSystemsInRadius L1 SoA star cache + bbox + O(1) gen dedup
//   - S8D1e (0x00bbb8c0): CCountryBorders::GetBorderDistanceInHops Multi-Source CSR BFS O(1) table
//   - S8D2a (0x00362fd0): Pass5_Dispatch galaxy-once sorted bypass pre-filter + unchanged fast-path + pool
//   - S8D2b (0x00363190): Pass6_Dispatch LPT dynamic single-item work-stealing across topology-aware pool
//   - S8D2c (0x007cbde0): CCountry::GetUniqueSpecies O(1) TLS gen-stamped dedup + prefetch
//   - S8D2d (0x0062db70): CGameRules::SpeciesHasHappiness reusable TLS 3-scope chain + direct rule eval
//   - S8D2e (0x0081f770): CCountry::CalcStarbaseAndStationUsage O(1) handle-compare + prefetch
// ============================================================================

namespace s8d_rva {

// 10 Exclusive Hook Targets (all verified .pdata BeginAddress entries, 0 overlaps)
inline constexpr uint32_t kCosmicStormMgrDaily       = 0x00f42cb0u; // S8D1a
inline constexpr uint32_t kStormInflFieldMgrDaily    = 0x00f45990u; // S8D1b
inline constexpr uint32_t kStormAftermathMgrDaily    = 0x00f49700u; // S8D1c
inline constexpr uint32_t kSpatialCollectRadius      = 0x00768650u; // S8D1d
inline constexpr uint32_t kGetBorderDistanceInHops   = 0x00bbb8c0u; // S8D1e
inline constexpr uint32_t kPass5Dispatch             = 0x00362fd0u; // S8D2a
inline constexpr uint32_t kPass6Dispatch             = 0x00363190u; // S8D2b
inline constexpr uint32_t kCountryGetUniqueSpecies   = 0x007cbde0u; // S8D2c
inline constexpr uint32_t kRulesSpeciesHasHappiness  = 0x0062db70u; // S8D2d
inline constexpr uint32_t kCountryCalcStarbaseUsage  = 0x0081f770u; // S8D2e

// Read-only audited internal Stellaris helpers (called/compared directly, NEVER hooked)
inline constexpr uint32_t kPdxArrayU32InsertRange    = 0x0021d6c0u;
inline constexpr uint32_t kGalObjGetCoordVt1         = 0x002d1d20u; // lea rax, [rcx + 0x4a0]; ret
inline constexpr uint32_t kFnRetTrue                 = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kFnRetFalse                = 0x0016e4b0u; // xor al, al; ret
inline constexpr uint32_t kGetGlobalHopMatrix        = 0x00b4fc00u;
inline constexpr uint32_t kLoggerSingletonGetter     = 0x01d0b8e0u;
inline constexpr uint32_t kTlsSlotGetter             = 0x01d0aac0u;
inline constexpr uint32_t kCountryPass5Update        = 0x0082a640u;
inline constexpr uint32_t kCountryPass6Update        = 0x007c1910u;
inline constexpr uint32_t kEventScopeCtor            = 0x00429770u;
inline constexpr uint32_t kScopeVecDestroy           = 0x002d0040u;
inline constexpr uint32_t kScopeExtraFree            = 0x002cfa00u;
inline constexpr uint32_t kGetGameRuleEntry          = 0x0064bb90u;
inline constexpr uint32_t kMegaGetOwner              = 0x008b4490u;

// Audited Stellaris v4.6.2 globals
inline constexpr uint32_t kGameStatePtr              = 0x03359b98u;
inline constexpr uint32_t kAppPtr                    = 0x0335a3d8u;
inline constexpr uint32_t kGalObjPoolPtr             = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr             = 0x03359b80u;
inline constexpr uint32_t kCountryPoolPtr            = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtr            = 0x03358118u;
inline constexpr uint32_t kPlanetPoolPtr             = 0x0335a388u;
inline constexpr uint32_t kNullPlanetPtr             = 0x03359b88u;
inline constexpr uint32_t kPopGroupPoolPtr           = 0x0335a1d0u;
inline constexpr uint32_t kNullPopGroupPtr           = 0x03358888u;
inline constexpr uint32_t kSpeciesPoolPtr            = 0x0335a1e0u;
inline constexpr uint32_t kNullSpeciesPtr            = 0x033580a8u;
inline constexpr uint32_t kBypassPoolPtr             = 0x0335a228u;
inline constexpr uint32_t kNullBypassPtr             = 0x03359050u;
inline constexpr uint32_t kStationPoolPtr            = 0x0335a1f0u;
inline constexpr uint32_t kNullStationPtr            = 0x03358f30u;
inline constexpr uint32_t kMegaPoolPtr               = 0x0335a1f8u;
inline constexpr uint32_t kNullMegaPtr               = 0x03358fd8u;
inline constexpr uint32_t kGlobalHopMatrix           = 0x02a7dac8u; // CTriangularMatrix<uint16_t>
inline constexpr uint32_t kScriptProfilerFlag        = 0x0339b42bu;
inline constexpr uint32_t kLoggerSingletonObj        = 0x02adc1d0u;
inline constexpr uint32_t kScopeVtable               = 0x0255ddb8u;
inline constexpr uint32_t kScopeVecVtable            = 0x025294c8u;

// Verified struct field offsets
inline constexpr size_t   kPoolSlotsOff              = 0x18u;
inline constexpr size_t   kPoolCapOff                = 0x20u;
inline constexpr size_t   kPoolMaxIdOff              = 0x24u;

inline constexpr size_t   kGameStateDateTicksOff     = 0x0c0u;
inline constexpr size_t   kGameStateSysDataOff       = 0x380u;
inline constexpr size_t   kGameStateSysCntOff        = 0x38cu;
inline constexpr size_t   kGameStateAllBpDataOff     = 0x578u;
inline constexpr size_t   kGameStateAllBpCntOff      = 0x584u;

// Storm managers (CCosmicStormManager, InfluenceFieldMgr, AftermathMgr)
inline constexpr size_t   kStormMgrActiveDataOff     = 0x40u;
inline constexpr size_t   kStormMgrActiveCntOff      = 0x4cu;
inline constexpr size_t   kStormMgrTempDataOff       = 0x58u;
inline constexpr size_t   kStormMgrTempCntOff        = 0x64u;

// App -> GfxStormManager chain (0x00f42ea7..0x00f42eb9 -> 0x014fbd20)
inline constexpr size_t   kAppGfxRootOff             = 0x198u;
inline constexpr size_t   kGfxRootSub70Off           = 0x70u;
inline constexpr size_t   kGfxSub70StormMgrOff       = 0x130u;
inline constexpr size_t   kGfxStormMgrCntOff         = 0x14u;

// CSpatialObject subobject (storm + 0x50 passed to 0x00768650)
inline constexpr size_t   kSpatialSysArrOff          = 0x128u; // PdxArray<uint32_t> (+8 data, +10 cap, +14 size)
inline constexpr size_t   kSpatialCoordXOff          = 0x148u;
inline constexpr size_t   kSpatialCoordYOff          = 0x150u;
inline constexpr size_t   kSpatialCoordZOff          = 0x158u;
inline constexpr size_t   kSpatialCoordU32Off        = 0x160u;
inline constexpr size_t   kSpatialCoordB0Off         = 0x164u;
inline constexpr size_t   kSpatialCoordB1Off         = 0x165u;
inline constexpr size_t   kSpatialRadiusOff          = 0x168u;

// CGalacticObject
inline constexpr size_t   kGalObjHandleOff           = 0x08u;
inline constexpr size_t   kGalObjCoordIfaceOff       = 0x28u;
inline constexpr size_t   kGalObjCoordObjOff         = 0x4c8u; // +0x08 x, +0x10 y
inline constexpr size_t   kGalObjStationsDataOff     = 0x5d0u;
inline constexpr size_t   kGalObjStationsCntOff      = 0x5dcu;
inline constexpr size_t   kGalObjMegasDataOff        = 0x630u;
inline constexpr size_t   kGalObjMegasCntOff         = 0x63cu;
inline constexpr size_t   kGalObjHyperDataOff        = 0x650u;
inline constexpr size_t   kGalObjHyperCntOff         = 0x65cu;
inline constexpr size_t   kHyperlaneStride           = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff        = 0x08u;
inline constexpr size_t   kGalObjBpDataOff           = 0x670u;
inline constexpr size_t   kGalObjBpCntOff            = 0x67cu;

// CBypass
inline constexpr size_t   kBypassHandleOff           = 0x08u;
inline constexpr size_t   kBypassConnDataOff         = 0x40u;
inline constexpr size_t   kBypassConnCntOff          = 0x4cu;
inline constexpr size_t   kBypassSystemOff           = 0x78u;

// CTriangularMatrix<uint16_t> (0x02a7dac8)
inline constexpr size_t   kTriMatValuesDataOff       = 0x08u;
inline constexpr size_t   kTriMatValuesSizeOff       = 0x14u;
inline constexpr size_t   kTriMatRowOffDataOff       = 0x20u;
inline constexpr size_t   kTriMatRowOffSizeOff       = 0x2cu;

// CCountryBorders (country + 0x3360)
inline constexpr size_t   kBordersCountryPtrOff      = 0x00u;
inline constexpr size_t   kBordersList1DataOff       = 0x28u;
inline constexpr size_t   kBordersList1CntOff        = 0x34u;
inline constexpr size_t   kBordersList2DataOff       = 0x58u;
inline constexpr size_t   kBordersList2CntOff        = 0x64u;

// CCountry
inline constexpr size_t   kCountryIface18Off         = 0x18u;
inline constexpr size_t   kCountryHandleOff          = 0x20u;
inline constexpr size_t   kCountrySensorDirty88Off   = 0x88u;
inline constexpr size_t   kCountryBpAccessDataOff    = 0x1d0u;
inline constexpr size_t   kCountryBpAccessCntOff     = 0x1dcu;
inline constexpr size_t   kCountryColoniesDataOff    = 0x2b80u;
inline constexpr size_t   kCountryColoniesCntOff     = 0x2b8cu;
inline constexpr size_t   kCountryRelCntOff          = 0x3064u;
inline constexpr size_t   kCountryBorderAllSysDataOff= 0x33a0u;
inline constexpr size_t   kCountryBorderAllSysCntOff = 0x33acu;
inline constexpr size_t   kCountryUsableBpDataOff    = 0x3978u;
inline constexpr size_t   kCountryUsableBpCntOff     = 0x3984u;
inline constexpr size_t   kCountryTempUsableBpCntOff = 0x399cu;

// CPlanet / CPopGroup / CSpecies
inline constexpr size_t   kEntityHandle10Off         = 0x10u;
inline constexpr size_t   kEntitySubObj08Off         = 0x08u;
inline constexpr size_t   kPlanetPopGroupsDataOff    = 0x20u;
inline constexpr size_t   kPlanetPopGroupsCntOff     = 0x2cu;
inline constexpr size_t   kPopGroupSpeciesHandleOff  = 0x198u;
inline constexpr size_t   kPopGroupPopAmountOff      = 0x3d0u;

// Station / Megastructure
inline constexpr size_t   kStationHandleOff          = 0x08u;
inline constexpr size_t   kStationClassPtrOff        = 0x178u;
inline constexpr size_t   kStationOwnerHandleOff     = 0x1d0u;
inline constexpr size_t   kStationClassUsageOff      = 0x2658u;
inline constexpr size_t   kMegaHandleOff             = 0x08u;
inline constexpr size_t   kMegaTypePtrOff            = 0x890u;
inline constexpr size_t   kMegaTypeUsageOff          = 0x318u;

// GameRules
inline constexpr size_t   kRuleMgrTableOff           = 0x30u;
inline constexpr int32_t  kRuleIdSpeciesHasHappiness = 0x24;

// Constants
inline constexpr int64_t  kFixedOne                  = 100000LL;
inline constexpr uint16_t kUnreachableHops           = 0xFFFFu;
inline constexpr int32_t  kMaxGalaxyNodes            = 16384;
inline constexpr uint32_t kMaxCountrySlots           = 2048u;

} // namespace s8d_rva

// ============================================================================
// Static Signature Verification Table
// ============================================================================
struct S8DStormVisVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s8d_storm_vis_verify_table(const S8DStormVisVerifyEntry** out_entries) noexcept;

// ============================================================================
// Pure Core Data Structures & Algorithms (shared with test_s8d_storm_vis.cpp)
// ============================================================================

// Exact 128-bit Stellaris CFixedPoint multiply/square matching 0x003aa8f0 & 0x007686e0.
int64_t s8d_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t s8d_coord_dist_sq_exact(int64_t dx, int64_t dy) noexcept;

struct S8DStarCoordEntry {
    uint32_t handle   = 0;
    uint32_t pool_idx = 0;
    int64_t  x        = 0;
    int64_t  y        = 0;
};

// Pure spatial radius collector matching 0x00768650 bit-for-bit (preserves existing
// items in inout_handles, deduplicates by handle/pool_idx, appends new stars with
// dist_sq < radius_sq in exact galaxy array order).
void s8d_collect_stars_in_radius_pure(
    const S8DStarCoordEntry* stars,
    size_t                   num_stars,
    int64_t                  center_x,
    int64_t                  center_y,
    int64_t                  radius_fp,
    std::vector<uint32_t>&   inout_handles,
    uint64_t*                out_bbox_rejects = nullptr);

struct S8DDirectedEdge {
    int32_t src = -1;
    int32_t dst = -1;
};

struct S8DTriangularHopsView {
    const uint16_t* values           = nullptr;
    int32_t         values_size      = 0;
    const uint32_t* row_offsets      = nullptr;
    int32_t         row_offsets_size = 0;
};

struct S8DBorderHopsTable {
    uint64_t              base_epoch      = 0;
    uint64_t              bp_epoch        = 0;
    uint64_t              sources_hash    = 0;
    uint64_t              ub_hash         = 0;
    int32_t               num_nodes       = 0;
    bool                  bypass_active   = false;
    bool                  all_invalid_src = false;
    bool                  unsupported     = false;
    std::vector<uint16_t> hops;
};

// Pure Multi-Source CSR + matrix fallback hops solver matching 0x00bbb8c0 (mode_flag == 0).
bool s8d_solve_border_hops_table_pure(
    int32_t                        num_nodes,
    const uint32_t*                base_row_ptr,
    const uint32_t*                base_edge_to,
    const std::vector<S8DDirectedEdge>& bypass_edges,
    const S8DTriangularHopsView*   hop_mat,
    const std::vector<int32_t>&    valid_sources,
    bool                           bypass_active,
    S8DBorderHopsTable*            out);

struct S8DValidBypassEntry {
    uint32_t handle = 0;
    uint32_t idx    = 0;
};

// Pure Pass-5 unchanged usable-bypass check (returns true iff country's accessible
// subset of pre-sorted `sorted_valid_bypasses` equals `cur_usable[0..cur_usable_cnt)`).
bool s8d_pass5_usable_bypasses_unchanged_pure(
    const S8DValidBypassEntry* sorted_valid_bypasses,
    size_t                     num_valid_bypasses,
    const uint8_t*             access_bytes,
    int32_t                    access_len,
    const uint32_t*            cur_usable,
    int32_t                    cur_usable_cnt) noexcept;

// Pure LPT ordering for Pass 6 countries (descending weight, tie-broken ascending index).
void s8d_build_pass6_lpt_order_pure(
    const uint32_t*       weights,
    int32_t               begin,
    int32_t               end,
    std::vector<int32_t>& out_order,
    size_t*               out_nonzero_count = nullptr);

// Pure topology-aware worker count & affinity selection (testable across all 3 CPU classes).
struct S8DPoolTopologyPlan {
    uint32_t total_threads = 1u;
    uint64_t affinity_mask = 0ULL;
};

S8DPoolTopologyPlan s8d_plan_worker_topology(
    const MtContext& ctx,
    int              env_threads_override) noexcept;

// Pure worker-pool stress self-test.
bool run_s8d_worker_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// ============================================================================
// Telemetry Snapshot & Hermetic Test Harness
// ============================================================================
struct S8DStormVisStats {
    bool     enabled                       = false;
    bool     installed                     = false;
    uint32_t hooks_ok                      = 0;
    uint32_t hooks_failed                  = 0;
    uint32_t worker_threads                = 0;
    bool     fast_teb_tls                  = false;
    bool     verify_enabled                = false;

    // S8D1: Cosmic Storm Daily Pipeline
    uint64_t storm_mgr_calls               = 0;
    uint64_t storm_mgr_empty_skips         = 0;
    uint64_t storm_mgr_active_runs         = 0;
    uint64_t storm_field_empty_skips       = 0;
    uint64_t storm_field_active_runs       = 0;
    uint64_t storm_aftermath_empty_skips   = 0;
    uint64_t storm_aftermath_active_runs   = 0;

    uint64_t spatial_radius_calls          = 0;
    uint64_t spatial_radius_fast           = 0;
    uint64_t spatial_radius_bbox_rejects   = 0;
    uint64_t spatial_radius_fallbacks      = 0;
    uint64_t star_coord_cache_refreshes    = 0;

    uint64_t border_hops_calls             = 0;
    uint64_t border_hops_fast              = 0;
    uint64_t border_hops_tls_hits          = 0;
    uint64_t border_hops_table_builds      = 0;
    uint64_t border_hops_empty_max         = 0;
    uint64_t border_hops_fallbacks         = 0;

    // S8D2: Country / Visibility Pass 5 & Pass 6
    uint64_t pass5_batches                 = 0;
    uint64_t pass5_countries_unchanged     = 0;
    uint64_t pass5_countries_updated       = 0;
    uint64_t pass6_batches                 = 0;
    uint64_t pass6_countries_dispatched    = 0;

    uint64_t unique_species_calls          = 0;
    uint64_t unique_species_fast           = 0;
    uint64_t unique_species_empty          = 0;
    uint64_t unique_species_fallbacks      = 0;

    uint64_t species_happiness_calls       = 0;
    uint64_t species_happiness_fast        = 0;
    uint64_t species_happiness_invalid     = 0;
    uint64_t species_happiness_fallbacks   = 0;

    uint64_t starbase_usage_calls          = 0;
    uint64_t starbase_usage_fast           = 0;
    uint64_t starbase_usage_fallbacks      = 0;

    // Shadow verification (MTS_S8_DAILY_VERIFY=1)
    uint64_t verify_checks                 = 0;
    uint64_t verify_mismatches             = 0;
};

S8DStormVisStats get_s8d_storm_vis_stats() noexcept;
void             reset_s8d_storm_vis_stats_for_test() noexcept;

// Hermetic test-harness configuration so unit tests exercise the live production
// detours and MTS_S8_DAILY_VERIFY=1 shadow verifiers against synthetic pools.
struct S8DTestEnv {
    void*    game_state_ptr                = nullptr;
    void*    app_ptr                       = nullptr;
    void*    gal_obj_pool_ptr              = nullptr;
    void*    null_gal_obj_ptr              = nullptr;
    void*    country_pool_ptr              = nullptr;
    void*    null_country_ptr              = nullptr;
    void*    planet_pool_ptr               = nullptr;
    void*    null_planet_ptr               = nullptr;
    void*    pop_group_pool_ptr            = nullptr;
    void*    null_pop_group_ptr            = nullptr;
    void*    species_pool_ptr              = nullptr;
    void*    null_species_ptr              = nullptr;
    void*    bypass_pool_ptr               = nullptr;
    void*    null_bypass_ptr               = nullptr;
    void*    station_pool_ptr              = nullptr;
    void*    null_station_ptr              = nullptr;
    void*    mega_pool_ptr                 = nullptr;
    void*    null_mega_ptr                 = nullptr;
    void*    global_hop_matrix_ptr         = nullptr;
    void*    logger_singleton_obj          = nullptr;
    uint8_t  script_profiler_on            = 0;
    bool     verify_mode                   = false;

    using StormMgrDailyFn       = void     (__fastcall*)(void* mgr);
    using SpatialCollectFn      = void     (__fastcall*)(void* spatial_subobj, const void* coord, int64_t radius_fp);
    using GetBorderHopsFn       = int32_t  (__fastcall*)(void* borders, void* target_sys, void* r8, uint8_t mode_flag);
    using PassDispatchFn        = void     (__fastcall*)(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9);
    using GetUniqueSpeciesFn    = int32_t  (__fastcall*)(const void* country, int32_t max_out, void** out_species, int32_t* out_counts);
    using SpeciesHasHappinessFn = uint8_t  (__fastcall*)(void* rule_mgr, void* species, uint32_t country_h, uint32_t planet_h, uintptr_t a5);
    using CalcStarbaseUsageFn   = int64_t* (__fastcall*)(const void* country, int64_t* out_val);
    using PdxInsertRangeU32Fn   = void     (__fastcall*)(void* arr, int32_t idx, const uint32_t* src, int32_t cnt);
    using GetGlobalHopFn        = uint16_t (__fastcall*)(void* unused_rcx, const void* sys_a, const void* sys_b);
    using LoggerGetFn           = uint8_t* (__fastcall*)();
    using TlsSlotGetFn          = uint8_t* (__fastcall*)(void* logger_obj);
    using CountryPass5Fn        = void     (__fastcall*)(void* country);
    using CountryPass6Fn        = void     (__fastcall*)(void* country, const uint32_t* rng_table_1000, int64_t idx);
    using EventScopeCtorFn      = void*    (__fastcall*)(void* scope);
    using ScopeVecDestroyFn     = void     (__fastcall*)(void* vec);
    using ScopeExtraFreeFn      = void     (__fastcall*)(void* extra);
    using GetGameRuleEntryFn    = void*    (__fastcall*)(void* rule_table, int32_t rule_id);
    using MegaGetOwnerFn        = void*    (__fastcall*)(void* mega);

    StormMgrDailyFn       orig_storm_mgr_daily       = nullptr;
    StormMgrDailyFn       orig_storm_field_daily     = nullptr;
    StormMgrDailyFn       orig_storm_aftermath_daily = nullptr;
    SpatialCollectFn      orig_spatial_collect       = nullptr;
    GetBorderHopsFn       orig_get_border_hops       = nullptr;
    PassDispatchFn        orig_pass5_dispatch        = nullptr;
    PassDispatchFn        orig_pass6_dispatch        = nullptr;
    GetUniqueSpeciesFn    orig_get_unique_species    = nullptr;
    SpeciesHasHappinessFn orig_species_happiness     = nullptr;
    CalcStarbaseUsageFn   orig_calc_starbase_usage   = nullptr;

    PdxInsertRangeU32Fn   fn_pdx_insert_range_u32    = nullptr;
    GetGlobalHopFn        fn_get_global_hop          = nullptr;
    LoggerGetFn           fn_logger_get              = nullptr;
    TlsSlotGetFn          fn_tls_slot                = nullptr;
    CountryPass5Fn        fn_country_pass5           = nullptr;
    CountryPass6Fn        fn_country_pass6           = nullptr;
    EventScopeCtorFn      fn_event_scope_ctor        = nullptr;
    ScopeVecDestroyFn     fn_scope_vec_dtor          = nullptr;
    ScopeExtraFreeFn      fn_scope_extra_free        = nullptr;
    GetGameRuleEntryFn    fn_get_game_rule_entry     = nullptr;
    MegaGetOwnerFn        fn_mega_get_owner          = nullptr;
};

void     configure_s8d_test_env(const S8DTestEnv* env, uint32_t pool_threads = 4u) noexcept;
void     test_invoke_cosmic_storm_mgr_daily(void* mgr) noexcept;
void     test_invoke_storm_field_mgr_daily(void* mgr) noexcept;
void     test_invoke_storm_aftermath_mgr_daily(void* mgr) noexcept;
void     test_invoke_spatial_collect_radius(void* spatial_subobj, const void* coord, int64_t radius_fp) noexcept;
int32_t  test_invoke_get_border_distance_in_hops(void* borders, void* target_sys, void* r8, uint8_t mode_flag) noexcept;
void     test_invoke_pass5_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) noexcept;
void     test_invoke_pass6_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) noexcept;
int32_t  test_invoke_country_get_unique_species(const void* country, int32_t max_out, void** out_species, int32_t* out_counts) noexcept;
uint8_t  test_invoke_rules_species_has_happiness(void* rule_mgr, void* species, uint32_t country_h, uint32_t planet_h, uintptr_t a5 = 0) noexcept;
int64_t* test_invoke_country_calc_starbase_usage(const void* country, int64_t* out_val) noexcept;

// ============================================================================
// Stage 8D Sub-Module Lifecycle Entry Points (namespace mts::s8)
// ============================================================================
OptModuleResult init_s8d_storm_vis(const MtContext& ctx);
void            shutdown_s8d_storm_vis(bool process_terminating);
void            append_s8d_storm_vis_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s8
