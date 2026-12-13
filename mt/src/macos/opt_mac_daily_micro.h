#pragma once

#include "mac_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::mac {

// ============================================================================
// Stage M3B: macOS arm64 Daily/Micro Galaxy Caches & Fast Math
// Target: Stellaris v4.6.2 (9281) thin/universal arm64 slice
//         LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2
// ============================================================================
//
// Audited arm64 Kernels & Detours (12 LC_FUNCTION_STARTS entries, 0 overlaps):
//   1. S4D3a (0x00dd434c): CTerraIncognita::HasExploredSystem
//      - L1D-resident (<20 KB) epoch + ARM NEON content-validated O(1) dense
//        per-country bitset + generation-verified handle lookup (supports
//        sparse system IDs > num_sys and mid-tick array mutation invalidation).
//   2. S4D3b (0x00dd4414): CTerraIncognita::AddExploredSystem
//      - Bumps atomic release/acquire mutation epoch on explored-array insert.
//   3. S4D3c (0x002889cc): CCountry::CanSeeFleet
//      - Skips empty reveal-system Robin-Hood probes, hyperjump stack frames,
//        and GetCloakDetection probes on non-cloaked fleets (99%+ of fleets).
//   4. S4D3d (0x0025ca40): CCountry::UpdateSensorVisibility (SensorVisOuter)
//      - Thread-local pass bracket enabling O(1) bitset hits across 5,000 stars.
//   5. D4    (0x002619b4): CCountry::UpdateSystemAccessCache
//      - Per-owner 6-pass HasAccessTo (0x00291688, bits 0x100..0x2000) stack
//        memoization (~100x call reduction), O(1) generation-stamped blocked &
//        restricted system tables, hoisted FOW/sensor checks, and prefetching.
//   6. D1a   (0x00c4a104): SectorHopBFS_StrictSector
//   7. D1b   (0x00c4a858): SectorHopBFS_AllowUnassigned
//      - Replaces 140 KB ___chkstk_darwin allocation + zeroing + binary-heap A*
//        with O(1) self/predicate/hop-matrix early-reject + sparse-handle-safe
//        (gal_pool->max_id + 1) generation-stamped FIFO BFS.
//   8. M2a   (0x0272efa4): CFixedPoint::Sin_QuarterTurn
//      - 157,081-entry alignas(128) quarter-turn LUT replacing 12 sequential
//        64-bit hardware sdiv/udiv divides across Sin_QuarterTurn / Sin / Cos.
//   9. M2b   (0x012d8960): CShip::UpdateMove
//  10. M2c   (0x012d3434): CShip::CopyBackShadow
//      - Zero-write stationary ship fast-path (avoids 2x 80 B shadow copies &
//        128 B cache-line dirties on ~90% stationary ships) + non-combat
//        order-check short-circuit.
//  11. S4M4a (0x024d3e50): CRandom::GenerateBatch
//      - 4x2 unrolled ARM NEON stateless counter-PRNG batch generator matching
//        0x02735370 bit-for-bit without 53,680 serial GenerateSingle calls.
//  12. S4M4b (0x00844a80): CGameState::UpdateShipParallel_Range
//      - Hoists Mach-O TLV debug-slot lookup once per range, skips 99.4%
//        out-of-combat ships in O(1), and passes const SCombatTargetCache*
//        zero-copy without 7x CPdxArray deep-copy/free per ship.
//
// Environment toggles:
//   MTS_OPT_DAILY_MICRO=1       (master switch, default 1)
//   MTS_OPT_DAILY=1             (all daily hooks, default 1)
//   MTS_OPT_MICRO=1             (all micro hooks, default 1)
//   MTS_OPT_DAILY_SENSOR=1      (S4D3a..d, default 1)
//   MTS_OPT_DAILY_ACCESS=1      (D4, default 1)
//   MTS_OPT_DAILY_SECTOR=1      (D1a/b, default 1)
//   MTS_OPT_MICRO_SIN=1         (M2a, default 1)
//   MTS_OPT_MICRO_MOVE=1        (M2b/c, default 1)
//   MTS_OPT_MICRO_SHIPPAR=1     (S4M4a/b, default 1)
//   MTS_DAILY_VERIFY=1          (shadow-verify daily detours vs trampolines)
//   MTS_MICRO_VERIFY=1          (shadow-verify micro detours vs trampolines)
// ============================================================================

namespace mac_dm_off {

// Verified arm64 globals (RVA == file_offset == unslid_vmaddr - 0x100000000)
inline constexpr uintptr_t kCountryPoolPtr           = 0x035a9f68u; // CEntityPool<CCountry>*
inline constexpr uintptr_t kNullCountryPtr           = 0x035a9f70u; // CCountry* null sentinel
inline constexpr uintptr_t kShipPoolPtr              = 0x035aa480u; // CEntityPool<CShip>*
inline constexpr uintptr_t kNullShipPtr              = 0x035aa488u; // CShip* null sentinel
inline constexpr uintptr_t kFleetPoolPtr             = 0x035aa650u; // CEntityPool<CFleet>*
inline constexpr uintptr_t kNullFleetPtr             = 0x035aa658u; // CFleet* null sentinel
inline constexpr uintptr_t kNullGalObjPtr            = 0x035aa760u; // CGalacticObject* null sentinel
inline constexpr uintptr_t kGalObjPoolPtr            = 0x035aa848u; // CEntityPool<CGalacticObject>*
inline constexpr uintptr_t kStarbasePoolPtr          = 0x035ab7d0u; // CEntityPool<CStarbase>*
inline constexpr uintptr_t kNullStarbasePtr          = 0x035ab7d8u; // CStarbase* null sentinel
inline constexpr uintptr_t kGlobalHopMatrixBase      = 0x035afea0u; // g_HopMatrix
inline constexpr uintptr_t kGlobalHopValuesPtr       = 0x035afef0u; // uint16_t* (+0x50)
inline constexpr uintptr_t kGlobalHopRowOffPtr       = 0x035aff08u; // uint32_t* (+0x68)
inline constexpr uintptr_t kGlobalHopRowOffSize      = 0x035aff14u; // int32_t   (+0x74)
inline constexpr uintptr_t kStaticShipPtrArr         = 0x035b63a0u; // CPdxArray<CShip*>
inline constexpr uintptr_t kRandomForbiddenGlobal    = 0x035c651cu; // uint8_t g_bRandomForbidden
inline constexpr uintptr_t kDebugThreadSlotTlv       = 0x035d3260u; // tlv_descriptor for CPdxDebugTracker slot*
inline constexpr uintptr_t kRulesGlobalsBase         = 0x035ea750u; // returned by 0x00113ce4
inline constexpr uintptr_t kFowOverrideByte          = 0x035ea7ccu; // uint8_t (+0x7c)
inline constexpr uintptr_t kInstantSnapByte          = 0x035ea7d7u; // uint8_t (+0x87)
inline constexpr uintptr_t kExploreEnabledByte       = 0x035ea7dau; // uint8_t (+0x8a)
inline constexpr uintptr_t kTurnRateDivisorGlobal    = 0x035eded8u; // int64_t turn smooth divisor
inline constexpr uintptr_t kGlobalFowModeInt         = 0x035eea00u; // int32_t (1 == FOW active)
inline constexpr uintptr_t kGameStatePtr             = 0x035f81f8u; // CGameState*
inline constexpr uintptr_t kRngCounterGlobal         = 0x03600450u; // uint32_t g_rng_counter
inline constexpr uintptr_t kRngSeedGlobal            = 0x03600454u; // uint32_t g_rng_seed
inline constexpr uintptr_t kSuppressMainWarnGlobal   = 0x03600458u; // uint8_t
inline constexpr uintptr_t kLogRngGlobal             = 0x03600459u; // uint8_t g_bLogRandom
inline constexpr uintptr_t kRecordRngHistoryGlobal   = 0x0360045bu; // uint8_t g_bRecordRandomHistory
inline constexpr uintptr_t kRngCounterShadowGlobal   = 0x036004ccu; // uint32_t g_rng_counter_shadow
inline constexpr uintptr_t kFleetCombatBuffMap       = 0x0362a6b8u; // Robin-Hood map (no vtable on arm64!)

// Verified arm64 internal game helpers (called directly, NEVER hooked)
inline constexpr uintptr_t kHelperCountryHasAccessTo = 0x00291688u; // uint8_t(country*, int32_t, owner*, out*)
inline constexpr uintptr_t kHelperCountryGetSysVis   = 0x00289c78u; // int32_t(country*, sys*)
inline constexpr uintptr_t kHelperRecordUnseenSys    = 0x0057d130u; // void(arr*, sys*)
inline constexpr uintptr_t kHelperSysHasHostile      = 0x005e23b8u; // uint8_t(sys*, country*, uint32_t, uint32_t)
inline constexpr uintptr_t kHelperShipMoveFormation  = 0x012d79b8u; // void(ship*, pos*, ang*, dir*, spd*)
inline constexpr uintptr_t kHelperShipMicroParBody   = 0x012d34b4u; // void(ship*, uint32_t, const cache*)
inline constexpr uintptr_t kHelperSetDebugLoopIdx    = 0x02745dd8u; // void(int64_t idx)
inline constexpr uintptr_t kHelperIsMainThread       = 0x0279c210u; // uint8_t()
inline constexpr uintptr_t kHelperPdxMalloc          = 0x02bdba54u; // void*(size_t)

// Verified arm64 vtables for empty SCombatTargetCache (0xB0 bytes)
inline constexpr uintptr_t kVtPdxArrayU32            = 0x0329a688u; // 0x0329a678 + 0x10
inline constexpr uintptr_t kVtPdxArrayTarget1        = 0x0333f868u; // 0x0333f858 + 0x10
inline constexpr uintptr_t kVtPdxArrayTarget2        = 0x0333f8b0u; // 0x0333f8a0 + 0x10

// Verified arm64 CEntityPool & object struct offsets
inline constexpr size_t kPoolSlotsOff                = 0x18u;
inline constexpr size_t kPoolCapOff                  = 0x20u;
inline constexpr size_t kPoolMaxIdOff                = 0x24u;

inline constexpr size_t kTerraExploredDataOff        = 0x50u;
inline constexpr size_t kTerraExploredCountOff       = 0x5cu;

inline constexpr size_t kGameStateSysDataOff         = 0x360u;
inline constexpr size_t kGameStateSysCountOff        = 0x36cu;
inline constexpr size_t kGameStateGalMgrPtrOff       = 0x730u;
inline constexpr size_t kGalMgrMaxSysIdOff           = 0x107cu;

inline constexpr size_t kGalObjHandleOff             = 0x08u;
inline constexpr size_t kGalObjSectorOff             = 0x63cu;  // arm64 (+0x63c vs MSVC +0x644)
inline constexpr size_t kGalObjHyperlanesDataOff     = 0x648u;  // arm64 (+0x648 vs MSVC +0x650)
inline constexpr size_t kGalObjHyperlanesCountOff    = 0x654u;  // arm64 (+0x654 vs MSVC +0x65c)
inline constexpr size_t kGalObjStarbaseHandleOff     = 0x1388u; // arm64 (+0x1388 vs MSVC +0x12f8)
inline constexpr size_t kGalObjOwnerHandleOff        = 0x1628u; // arm64 (+0x1628 vs MSVC +0x1598)
inline constexpr size_t kHyperlaneStride             = 0x20u;
inline constexpr size_t kHyperlaneTargetOff          = 0x08u;

inline constexpr size_t kStarbaseHandleOff           = 0x20u;
inline constexpr size_t kStarbaseTypePtrOff          = 0x320u;  // arm64 (+0x320 vs MSVC +0x338)
inline constexpr size_t kStarbaseTypeFlagsOff        = 0x70u;   // arm64 (+0x70 vs MSVC +0x80)

inline constexpr size_t kCountryHandleOff            = 0x20u;
inline constexpr size_t kCountryVisDataOff           = 0x60u;
inline constexpr size_t kCountryVisCountOff          = 0x6cu;
inline constexpr size_t kCountryRestrictDataOff      = 0xe0u;
inline constexpr size_t kCountryRestrictCountOff     = 0xecu;
inline constexpr size_t kCountrySysAccessArrOff      = 0x1f8u;  // vtable +0x1f8, data +0x200, cap +0x208, size +0x20c
inline constexpr size_t kCountryRevealBucketsOff     = 0x1ea0u;
inline constexpr size_t kCountryRevealCountOff       = 0x1ea8u;
inline constexpr size_t kCountryBlockedDataOff       = 0x2b48u; // arm64 (+0x2b48 vs MSVC +0x2c10)
inline constexpr size_t kCountryBlockedCountOff      = 0x2b54u;
inline constexpr size_t kCountryRelFlagsDataOff      = 0x2bd8u; // arm64 direct relation flags array
inline constexpr size_t kCountryRelFlagsCountOff     = 0x2be4u;
inline constexpr size_t kCountryTerraIncognitaPtrOff = 0x2c00u; // arm64 (+0x2c00 vs MSVC +0x2cc8)
inline constexpr size_t kCountryTypePtrOff           = 0x2e10u; // arm64 (+0x2e10 vs MSVC +0x2f28)
inline constexpr size_t kCountryUnseenSysArrOff      = 0x3940u;

inline constexpr size_t kFleetHandleOff              = 0x30u;
inline constexpr size_t kFleetShipCountOff           = 0x32cu;
inline constexpr size_t kFleetOwnerHandleOff         = 0x438u;  // arm64 (+0x438 vs MSVC +0x448)
inline constexpr size_t kFleetSysHandleOff           = 0x590u;  // arm64 (+0x590 vs MSVC +0x5a8)
inline constexpr size_t kFleetStateEnumOff           = 0x678u;  // arm64 (0x4f8 + 0x180 = 0x678)
inline constexpr size_t kFleetCombatEmbeddedOff      = 0x780u;  // arm64 (+0x780 vs MSVC +0x798)
inline constexpr size_t kFleetCombatActiveIntOff     = 0x79cu;  // 0x780 + 0x1c
inline constexpr size_t kFleetCombatFleetPtrOff      = 0x7f8u;  // 0x780 + 0x78
inline constexpr size_t kFleetFlagsOff               = 0x11c8u; // arm64 (+0x11c8 vs MSVC +0x1268)
inline constexpr size_t kFleetCloakByteOff           = 0x11c9u; // bit 5 == bit 13 of +0x11c8
inline constexpr size_t kFleetDisabledCountOff       = 0x12a0u; // arm64 (+0x12a0 vs MSVC +0x1340)

inline constexpr size_t kShipHandleOff               = 0x18u;
inline constexpr size_t kShipFlagsU16Off             = 0x558u;  // bits 0x120 = skip move
inline constexpr size_t kShipMaxTurnOff              = 0x900u;
inline constexpr size_t kShipBehaviorPtrOff          = 0xa70u;  // behavior[0xe8], behavior[0xe9]
inline constexpr size_t kShipFleetHandleOff          = 0xaa0u;  // arm64 (+0xaa0 vs MSVC +0xa58)
inline constexpr size_t kShipTgtXOff                 = 0xad0u;
inline constexpr size_t kShipTgtYOff                 = 0xad8u;
inline constexpr size_t kShipTgtZOff                 = 0xae0u;
inline constexpr size_t kShipTgtSysOff               = 0xae8u;
inline constexpr size_t kShipTgtF0Off                = 0xaecu;
inline constexpr size_t kShipTgtF1Off                = 0xaedu;
inline constexpr size_t kShipCurXOff                 = 0xaf8u;
inline constexpr size_t kShipCurYOff                 = 0xb00u;
inline constexpr size_t kShipCurZOff                 = 0xb08u;
inline constexpr size_t kShipCurSysOff               = 0xb10u;
inline constexpr size_t kShipCurF0Off                = 0xb14u;
inline constexpr size_t kShipCurF1Off                = 0xb15u;
inline constexpr size_t kShipCurSpeedOff             = 0xb18u;
inline constexpr size_t kShipCurDirXOff              = 0xb20u;
inline constexpr size_t kShipCurDirYOff              = 0xb28u;
inline constexpr size_t kShipCurAngleOff             = 0xb30u;
inline constexpr size_t kShipCurExtraU32Off          = 0xb38u;
inline constexpr size_t kShipTgtAngleOff             = 0xb40u;
inline constexpr size_t kShipShadowPosOff            = 0x1318u;
inline constexpr size_t kShipShadowXOff              = 0x1320u;
inline constexpr size_t kShipShadowYOff              = 0x1328u;
inline constexpr size_t kShipShadowZOff              = 0x1330u;
inline constexpr size_t kShipShadowSysOff            = 0x1338u;
inline constexpr size_t kShipShadowF0Off             = 0x133cu;
inline constexpr size_t kShipShadowF1Off             = 0x133du;
inline constexpr size_t kShipShadowSpeedOff          = 0x1340u;
inline constexpr size_t kShipShadowAngleOff          = 0x1348u;
inline constexpr size_t kShipShadowDirOff            = 0x1350u;
inline constexpr size_t kShipShadowExtraU32Off       = 0x1360u;
inline constexpr size_t kShipShadowDirtyByteOff      = 0x1370u; // 0xaf8 + 0x878

} // namespace mac_dm_off

// Fixed-point constants verified against stellaris_arm64 __TEXT,__const (0x03024788..0x03024920)
inline constexpr int64_t  kMacFixedScale      = 100000LL; // 0x186a0
inline constexpr int64_t  kMacFixedPiHalfMax  = 157080LL; // 0x26598
inline constexpr int64_t  kMacFixedTwoPiMod   = 628319LL; // 0x9965f
inline constexpr int64_t  kMacFixedPiFold     = 314159LL; // 0x4cb2f
inline constexpr int64_t  kMacFixedPiWrap     = 314200LL; // 0x4cb58 (@ 0x03024900)
inline constexpr int64_t  kMacFixedTwoPiWrap  = 628400LL; // 0x996b0 (@ 0x03024908)
inline constexpr size_t   kMacSinLutSize      = 157081u;
inline constexpr uint16_t kMacUnreachableHops = 0xFFFFu;

struct MacDailyMicroHookSpec {
    const char* name;
    uintptr_t   rva;
    uint8_t     expected_sig[12];
};

size_t get_mac_daily_micro_hook_specs(const MacDailyMicroHookSpec** out_specs) noexcept;

// ============================================================================
// Pure Core Kernels (exposed for white-box M1 Pro unit & fuzz testing)
// ============================================================================

struct MacSectorBfsEnv {
    const uint8_t*  gal_pool             = nullptr;
    const void*     null_gal             = nullptr;
    const uint16_t* hop_values           = nullptr;
    const uint32_t* hop_row_offsets      = nullptr;
    int32_t         hop_row_offsets_size = 0;
};

uint16_t mac_sector_hop_bfs_core(
    const MacSectorBfsEnv& env,
    const void*            src,
    const void*            dst,
    uint16_t*              out_err,
    uint32_t               country_id,
    uint32_t               allowed_sector_id,
    uint16_t               max_jumps,
    bool                   allow_unassigned,
    uint64_t*              stat_self_hit    = nullptr,
    uint64_t*              stat_pred_reject = nullptr,
    uint64_t*              stat_lb_reject   = nullptr,
    uint64_t*              stat_bfs_run     = nullptr,
    uint64_t*              stat_nodes_vis   = nullptr) noexcept;

// S4D3 O(1) L1D explored-system bitset/handle cache + NEON content validator
uint32_t mac_neon_contains_u32(const uint32_t* arr, int32_t count, uint32_t target) noexcept;
uint64_t mac_neon_hash_u32_array(const uint32_t* arr, int32_t count) noexcept;
uint32_t mac_explored_cache_lookup(const void* terra_incognita, uint32_t sys_handle) noexcept;
void     mac_explored_cache_notify_mutated() noexcept;
void     mac_explored_cache_enter_pass() noexcept;
void     mac_explored_cache_exit_pass() noexcept;
void     mac_explored_cache_reset_tls() noexcept;

// Exact CFixedPoint math & Sin_QuarterTurn LUT
int64_t  mac_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t  mac_fixed_div_exact(int64_t num, int64_t den) noexcept;
int64_t  mac_sin_quarter_taylor_exact(int64_t x) noexcept;
void     mac_build_sin_quarter_lut(int32_t* out_lut) noexcept;
int64_t  mac_fixed_sin_lut(int64_t angle, const int32_t* lut) noexcept;
int64_t  mac_fixed_cos_lut(int64_t angle, const int32_t* lut) noexcept;
int64_t  mac_isqrt64_exact(int64_t n) noexcept;
int64_t  mac_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle,
                                      int64_t max_turn, int64_t two_pi,
                                      int64_t turn_divisor) noexcept;
void     mac_normalize_angle_to_dir_exact(int64_t angle, const int32_t* lut,
                                          int64_t* out_dx, int64_t* out_dy) noexcept;
bool     mac_ship_is_stationary_exact(const uint8_t* ship, const int32_t* sin_lut) noexcept;

// Exact CRandom stateless counter-PRNG + ARM NEON 4x2 batch generator & Robin-Hood combat map probe
uint32_t       mac_crandom_eval_exact(uint32_t seed, uint32_t counter) noexcept;
void           mac_crandom_generate_batch_neon(uint32_t seed, uint32_t counter0,
                                               uint32_t* out_buf, uint32_t count) noexcept;
uint32_t       mac_fnv1a_u32(uint32_t key) noexcept;
const uint8_t* mac_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id) noexcept;

// ============================================================================
// Telemetry Snapshot
// ============================================================================
struct MacDailyMicroStats {
    bool     enabled                  = false;
    bool     installed                = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;

    uint64_t explored_calls           = 0;
    uint64_t explored_o1_hits         = 0;
    uint64_t explored_builds          = 0;
    uint64_t explored_neon_scans      = 0;
    uint64_t explored_mutations       = 0;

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

    uint64_t daily_verify_checks      = 0;
    uint64_t daily_verify_mismatches  = 0;
    uint64_t micro_verify_checks      = 0;
    uint64_t micro_verify_mismatches  = 0;
};

MacDailyMicroStats get_mac_daily_micro_stats() noexcept;

// ============================================================================
// Shared Module Lifecycle Entrypoints (mac_module.h contract)
// ============================================================================
MacModuleStatus init_opt_mac_daily_micro(const MacContext& ctx);
void            shutdown_opt_mac_daily_micro();

} // namespace mts::mac
