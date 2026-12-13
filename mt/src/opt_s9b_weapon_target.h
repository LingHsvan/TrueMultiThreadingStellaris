#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s9 {

// ============================================================================
// Stage 9B Sub-Module: L2-Resident (< 512 KB) Flat ShipTargetHotTable &
// Hoisted Weapon Target-Selection Pipeline (`opt_s9b_weapon_target`)
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281), TimeDateStamp
// 0x6b12a621, SizeOfImage 0x03a68000, ImageBase 0x140000000.
//
// Motivation (2,172-snapshot X-Ray on massive_fleet_battle_v462.sav:
//   6,302 ships, ~18,000 weapons, ~5,250 enemy targets = ~95M evaluations/tick):
//   Call chain: 0x00dbcbb3 (CShip::MicroUpdateParallel) -> 0x0072b172
//   (CWeapon::MicroUpdateParallel) -> 0x00bb8dd0 (68.00% Worker Incl, 14.0%
//   Main Thread) -> 0x00bb9100 / 0x00bb920a (67.27% Worker Incl) ->
//   0x00bb95c0 (55.28% Worker Incl, 16.42% Worker Self), plus point-defense /
//   strike-craft selector 0x00bb8900 and target-cache entry builder 0x00bba0c0.
//
// Core Optimizations (100% Bit-Exact):
//   1. L2-Resident 64-Byte `ShipTargetHotEntry` Table (`< 512 KB` for 6,302
//      ships: 5,250 * 64B = 336 KB + 20.5 KB index = 356.5 KB):
//      Eliminates 95M+ random `g_pShipPool` -> scattered 5 KB `CShip*` heap
//      pointer chases across 31.5 MB of heap during read-only parallel phases
//      (`g_bInParallelBlock == 1`, keyed by `[CGameState + 0x08]` subtick
//      epoch + `g_rng_counter`). When `g_bInParallelBlock == 0` (serial phase),
//      reads live `CShip*` hull/shield/state directly so serial weapon updates
//      never observe stale dead-ship state.
//   2. Attacker & Weapon Invariant Hoisting + Fast Early-Rejects:
//      Hoists attacker `(pos_x, pos_y, heading)`, weapon `[min_range_sq,
//      max_range_sq]`, firing-arc `half_arc`, allowed `CShipSize*` list, and
//      a 4-slot `(vs_mod_id, target_flags) -> PrecomputedWpnProfile` cache
//      (calling `exe_base + 0x00dc4f30` 1-2 times per weapon instead of 5,250
//      times, seamlessly chaining into S9C's `0x00dc4f40` detour) outside the
//      5,250-candidate loop, rejecting out-of-range/invalid candidates from L2
//      before touching cold state.
//   3. Same-Ship Identical-Weapon Deterministic Result Sharing:
//      Shares `(best_type, best_handle)` across identical sibling weapons on
//      the same ship during `g_bInParallelBlock == 1` only when every input
//      (template, arc/section offset, sticky target, non-spread mode, view)
//      is provably 100% bit-identical (0 PRNG is consumed in target picking).
//   4. Zero-Alloc L1-Cached Point-Defense Selector (`0x00bb8900`) & Direct
//      Single-Pass Target-Cache Entry Builder (`0x00bba0c0`).
//   5. Issue #11 Memory Discipline: 0 bytes static PE `.tls` (dynamic
//      `TlsAlloc` + fast Win64 TEB `TlsSlots`), 0 bytes allocated in peacetime,
//      and 0 rebuilds on camera view changes.
// ============================================================================

namespace s9b_rva {

// Exclusive Stage 9B Detour Sites (4 primary .pdata ENTRY sites, 0 overlaps)
// Reserved Stage 9B window: {0x00bb8dd0, 0x00bb920a, 0x00bb95c0, 0x00bb8900,
// 0x00bba0c0, 0x00bba7eb, 0x00bbeb50}. Note 0x00bb920a and 0x00bba7eb are
// UNW_FLAG_CHAININFO inner-loop blocks intercepted via 0x00bb8dd0 & 0x00bba0c0.
inline constexpr uint32_t kS9bSelectWeaponTarget      = 0x00bb8dd0u; // S9B1: CWeaponTargetSelector::SelectTarget (wraps 0x00bb9100/0x00bb920a)
inline constexpr uint32_t kS9bEvalWeaponTargetScore   = 0x00bb95c0u; // S9B2: EvaluateWeaponTargetScore
inline constexpr uint32_t kS9bSelectPdTarget          = 0x00bb8900u; // S9B3: SelectNearestMissileOrStrikeCraft
inline constexpr uint32_t kS9bPopulateTargetCache     = 0x00bba0c0u; // S9B4: PopulateTargetCacheEntry (called by 0x00bba7eb & 0x00bb9da4)

// Read-only internal Stellaris helpers (called via exe_base + RVA; NEVER hooked here)
inline constexpr uint32_t kFnCalcWeaponRangeSq        = 0x0072a940u; // CalcWeaponRangeSq(int64_t out_min_max_sq[2], CShip* ship, CWeapon* wpn)
inline constexpr uint32_t kFnIsTargetInRangeAndArc    = 0x0072aa90u; // IsTargetInRangeAndArc(CWeapon* wpn, const int64_t min_max_sq[2], const CCoordinate* tgt) [S9C]
inline constexpr uint32_t kFnCheckShipInWeaponRange   = 0x00733e90u; // CheckFocusTargetInWeaponRange(CWeapon* wpn, CShip* ship, const CCoordinate* tgt)
inline constexpr uint32_t kFnAvgWeaponDamage          = 0x00730500u; // CalcAvgWeaponDamage(const SModifiedWpnStats* stats, int64_t* out_avg) [S9C]
inline constexpr uint32_t kFnResolveTargetObj         = 0x009b0730u; // ResolveTargetObject(int32_t type, uint32_t handle) -> ITargetable*
inline constexpr uint32_t kFnEvalExpectedWeaponDmg    = 0x00bb4ef0u; // EvalExpectedWeaponDmg(out*, const STargetAttr64*, const SModifiedWpnStats*, const int64_t resist[2], uint8_t use_rng) [S9C]
inline constexpr uint32_t kFnFillTargetAttr           = 0x00bb5ef0u; // FillTargetAttr(STargetAttr64* out, CShip* ship, uint16_t flags, int32_t vs_mod_id) [S9C]
inline constexpr uint32_t kFnGetWeaponCurTargetObj    = 0x00bba9e0u; // GetWeaponCurrentTargetObj(const CWeapon* wpn) -> ITargetable*
inline constexpr uint32_t kFnShipGetFleet             = 0x00dc4380u; // CShip::GetFleet(const CShip* ship) -> CFleet*
inline constexpr uint32_t kFnApplyShipWeaponMods      = 0x00dc4f30u; // ApplyShipWeaponMods(CShip* ship, SModifiedWpnStats* io_stats, const void* wctx, uint64_t mod_and_flags, const void* tmpl) [0x00dc4f40 S9C]
inline constexpr uint32_t kFnFixedAtan2               = 0x01d0fd00u; // CFixedPoint::Atan2(int64_t* out, const int64_t* y, const int64_t* x)

// Audited Stellaris v4.6.2 .data / .rdata globals
inline constexpr uint32_t kVtableCombatTarget         = 0x02528b70u; // SCombatTarget vtable (.rdata)
inline constexpr uint32_t kInParallelFlagGlobal       = 0x02a42688u; // uint8_t g_bInParallelBlock
inline constexpr uint32_t kNullTargetObjPtr           = 0x03357cb0u; // ITargetable* g_pNullTargetObj
inline constexpr uint32_t kFleetPoolPtr               = 0x03357ba0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullFleetPtr               = 0x03358130u; // CFleet* null sentinel
inline constexpr uint32_t kNullShipPtr                = 0x033587a8u; // CShip* null sentinel
inline constexpr uint32_t kNullStrikeCraftPtr         = 0x033587f0u; // CStrikeCraft* null sentinel
inline constexpr uint32_t kNullMissilePtr             = 0x03358c20u; // CMissile* null sentinel
inline constexpr uint32_t kGameStatePtrGlobal         = 0x03359b98u; // CGameState*
inline constexpr uint32_t kShipPoolPtr                = 0x0335a1c8u; // CEntityPool<CShip>*
inline constexpr uint32_t kMissilePoolPtr             = 0x0335a318u; // CEntityPool<CMissile>*
inline constexpr uint32_t kStrikeCraftPoolPtr         = 0x0335a320u; // CEntityPool<CStrikeCraft>*
inline constexpr uint32_t kRngCounterGlobal           = 0x033660d8u; // uint32_t g_rng_counter
inline constexpr uint32_t kFixedTwoPiGlobal           = 0x03367260u; // int64_t 2*pi fixed-point (628318)
inline constexpr uint32_t kSizeFactorCapGlobal        = 0x03396828u; // int64_t max size_damage_factor clamp
inline constexpr uint32_t kNoShieldScoreMultGlobal    = 0x03397da0u; // int64_t score multiplier when [ship + 0x5e8] <= 0
inline constexpr uint32_t kStickyTargetMultGlobal     = 0x03397e00u; // int64_t stickiness score multiplier
inline constexpr uint32_t kSpreadTargetMultGlobal     = 0x03397e10u; // int64_t spread-fire score multiplier

// Audited struct offsets (Stellaris v4.6.2)
inline constexpr size_t   kGameStateSubtickOff        = 0x0008u;     // uint32_t m_nSubTick (incremented every subtick @ 0x002ee34e)
inline constexpr size_t   kGameStateDateTicksOff      = 0x00c0u;     // uint32_t m_DateTicks

inline constexpr size_t   kPoolSlotsPtrOff            = 0x0018u;     // 16B slots: { uint64_t meta, T* ptr }
inline constexpr size_t   kPoolCapacityOff            = 0x0020u;     // uint32_t capacity

inline constexpr size_t   kShipHandleOff              = 0x0018u;     // uint32_t CShip::m_Handle
inline constexpr size_t   kShipTargetableOff          = 0x0020u;     // ITargetable / CMovable subobject
inline constexpr size_t   kShipFlags510Off            = 0x0510u;     // uint32_t flags (bit5/bit8 focus reject, bit15 spread)
inline constexpr size_t   kShipSectionMgrOff          = 0x0518u;     // section list provider (vfn[2] @ +0x10)
inline constexpr size_t   kShipShieldVal5e8Off        = 0x05e8u;     // int64_t checked `<= 0` in 0x00bb95c0 @ 0x00bb9972
inline constexpr size_t   kShipDesignIdxOff           = 0x0a44u;     // int32_t design entry index (stride 0x110)
inline constexpr size_t   kShipCurHullOff             = 0x0b00u;     // int64_t current hull checked in 0x00bb95c0 @ 0x00bb98de
inline constexpr size_t   kShipFocusTypeOff           = 0x0f00u;     // int32_t focus-fire target type
inline constexpr size_t   kShipFocusHandleOff         = 0x0f04u;     // uint32_t focus-fire target handle

inline constexpr size_t   kFleetEngagedArrDataOff     = 0x07a8u;     // 16B entries (+0x08 = uint32_t enemy_fleet_handle)
inline constexpr size_t   kFleetEngagedArrSizeOff     = 0x07b4u;     // int32_t engaged enemy fleet count
inline constexpr size_t   kFleetMissilesDataOff       = 0x0920u;     // uint32_t* incoming missile handles
inline constexpr size_t   kFleetMissilesSizeOff       = 0x092cu;     // int32_t incoming missile count
inline constexpr size_t   kFleetStrikeCraftDataOff    = 0x0940u;     // uint32_t* incoming strike-craft handles
inline constexpr size_t   kFleetStrikeCraftSizeOff    = 0x094cu;     // int32_t incoming strike-craft count
inline constexpr size_t   kFleetCombatFlagsOff        = 0x1268u;     // uint32_t fleet combat flags (bit 10 = in combat)

inline constexpr size_t   kProjHandleOff              = 0x0008u;     // uint32_t CMissile / CStrikeCraft handle
inline constexpr size_t   kProjAltShipHandleOff       = 0x0010u;     // uint32_t handle when targetable_type == 0
inline constexpr size_t   kProjTargetableOff          = 0x0018u;     // ITargetable subobject (+0x08 = int32_t type)

inline constexpr size_t   kWeaponCurTargetTypeOff     = 0x0018u;     // int32_t current sticky target type
inline constexpr size_t   kWeaponCurTargetIdOff       = 0x001cu;     // uint32_t current sticky target handle
inline constexpr size_t   kWeaponTemplateOff          = 0x0050u;     // CComponentTemplate*
inline constexpr size_t   kWeaponSectionOff           = 0x0058u;     // CShipSection* (+0x78 = int64_t heading_offset)
inline constexpr size_t   kWeaponShipRefOff           = 0x0060u;     // owner ref (+0x80 = uint32_t owner_ship_handle)
inline constexpr size_t   kWeaponHasArcOff            = 0x00c0u;     // uint8_t has_firing_arc

inline constexpr size_t   kTmplFlags88Off             = 0x0088u;     // uint32_t flags (bit 2 = allow fleet focus target)
inline constexpr size_t   kTmplSizeWeightsDataOff     = 0x08d8u;     // 64B entries (+0x30 = CShipSize*, +0x38 = int64_t bonus)
inline constexpr size_t   kTmplSizeWeightsSizeOff     = 0x08e4u;     // int32_t count
inline constexpr size_t   kTmplTargetModeOff          = 0x08f0u;     // int32_t targeting mode (0=sticky, 1=spread)
inline constexpr size_t   kTmplAccuracyOff            = 0x11a0u;     // int64_t base accuracy
inline constexpr size_t   kTmplTrackingOff            = 0x11a8u;     // int64_t base tracking
inline constexpr size_t   kTmplFiringArcOff           = 0x11b8u;     // int64_t firing arc angle
inline constexpr size_t   kTmplBaseStatsOff           = 0x11c0u;     // 132B SModifiedWpnStats template block (0x11c0..0x1244)
inline constexpr size_t   kTmplPdAllowedTypesOff      = 0x12c0u;     // CPdxArray<int32_t> (+0x08 data, +0x14 size)
inline constexpr size_t   kTmplWeaponRoleTypeOff      = 0x12d8u;     // uint8_t (2 = point defense, 4 = zero-dmg special)
inline constexpr size_t   kTmplAllowedSizesDataOff    = 0x12e8u;     // CShipSize* const*
inline constexpr size_t   kTmplAllowedSizesSizeOff    = 0x12f4u;     // int32_t count

inline constexpr int64_t  kFixedScale                 = 100000LL;    // 0x186a0 (1.0 in 5-decimal fixed point)
inline constexpr int64_t  kFixedHalf                  = 50000LL;     // 0x0c350 (0.5 in 5-decimal fixed point)
inline constexpr int64_t  kFixedNegOne                = -100000LL;   // 0xfffffffffffe7960 (-1.0 initial best score)
inline constexpr int64_t  kFixedPiWrap                = 314200LL;    // 0x4cb58
inline constexpr int64_t  kFixedHalfPiOff             = 157100LL;    // 0x265ac

} // namespace s9b_rva

// ============================================================================
// L2-Resident 64-Byte `ShipTargetHotEntry` (`< 512 KB` for 6,302 ships!)
// ============================================================================
inline constexpr uint8_t kS9bHotFlagHasShip         = 0x01u;
inline constexpr uint8_t kS9bHotFlagLeZero5e8       = 0x02u;
inline constexpr uint8_t kS9bHotFlagFastAttrExact   = 0x04u;
inline constexpr uint8_t kS9bHotFlagSizeFactorExact = 0x08u;

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct alignas(64) ShipTargetHotEntry {
    int64_t     pos_x;             // +0x00 (8B): [info + 0x10] target X coordinate
    int64_t     pos_y;             // +0x08 (8B): [info + 0x18] target Y coordinate
    const void* ship_size;         // +0x10 (8B): [info + 0x00] CShipSize*
    int64_t     cur_hull;          // +0x18 (8B): [ship + 0xb00] resolved hull (0 heap chases in loop!)
    int64_t     cur_shield;        // +0x20 (8B): [attr + 0x00] current shield
    int64_t     cur_armor;         // +0x28 (8B): [attr + 0x08] current armor
    int32_t     evasion_i32;       // +0x30 (4B): [attr + 0x28] evasion (exact when FastAttrExact)
    int32_t     weight_mult_i32;   // +0x34 (4B): [attr + 0x30] weight mult (exact when FastAttrExact)
    uint32_t    ship_handle;       // +0x38 (4B): [info + 0x38] target ship handle
    uint16_t    target_flags;      // +0x3c (2B): [attr + 0x3c] target bonus bitmask
    int8_t      size_factor_units; // +0x3e (1B): k in [0..127] when size_factor == k * 100000, else -1
    uint8_t     hot_flags;         // +0x3f (1B): kS9bHotFlag* bitmask
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif
static_assert(sizeof(ShipTargetHotEntry) == 64, "ShipTargetHotEntry must be exactly 64 bytes (1 cache line)");

// Exact Stellaris 16-byte SCombatTarget, 48-byte STargetListView, 64-byte STargetInfo64 / STargetAttr64
struct S9bCombatTarget {
    uintptr_t vtable; // +0x00: exe_base + 0x02528b70
    int32_t   type;   // +0x08: 0=Ship, 1=Missile, 2=StrikeCraft, 3=None
    uint32_t  handle; // +0x0c: entity handle (0xFFFFFFFFu when None)
};
static_assert(sizeof(S9bCombatTarget) == 16, "S9bCombatTarget must be 16 bytes");

struct S9bTargetListView {
    const int32_t* idx_begin;  // +0x00
    const int32_t* idx_end;    // +0x08
    const uint8_t* info_begin; // +0x10 (64B stride STargetInfo64)
    const uint8_t* info_end;   // +0x18
    const uint8_t* attr_begin; // +0x20 (64B stride STargetAttr64)
    const uint8_t* attr_end;   // +0x28
};
static_assert(sizeof(S9bTargetListView) == 48, "S9bTargetListView must be 48 bytes");

struct S9bModifiedWeaponStats {
    int64_t  min_dmg;            // +0x00 ([tmpl + 0x11c0] * dmg_mult)
    int64_t  delta_dmg;          // +0x08 ([tmpl + 0x11c8] * dmg_mult)
    int64_t  hull_mult;          // +0x10 ([tmpl + 0x11d0] * wctx[+0x08])
    int64_t  armor_mult;         // +0x18 ([tmpl + 0x11d8] * wctx[+0x10])
    int64_t  shield_mult;        // +0x20 ([tmpl + 0x11e0] * wctx[+0x18])
    int64_t  armor_pen;          // +0x28 (([tmpl + 0x11e8] + wctx[+0x20]) * wctx[+0x28])
    int64_t  shield_pen;         // +0x30 (([tmpl + 0x11f0] + wctx[+0x30]) * wctx[+0x38])
    int64_t  size_damage_factor; // +0x38 ([tmpl + 0x11f8])
    int64_t  extra_40;           // +0x40 ([tmpl + 0x1200])
    const uint8_t* special_tmpl; // +0x48 ([tmpl + 0x1208])
    uint64_t tail_qwords[6];     // +0x50..+0x7f ([tmpl + 0x1210..+0x123f])
    uint32_t tail_dword_80;      // +0x80 ([tmpl + 0x1240])
    uint32_t pad_84;             // +0x84
};
static_assert(sizeof(S9bModifiedWeaponStats) == 136, "S9bModifiedWeaponStats layout check");

// ============================================================================
// Verification Table Entry (for mt/verify_all.py & test_s9b_weapon_target)
// ============================================================================
struct VerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         expected_len;
    bool           is_code_patch;
};

struct S9bWeaponTargetStatsSnapshot {
    bool     enabled                     = false;
    bool     installed                   = false;
    bool     fast_teb_tls                = false;
    bool     verify_enabled              = false;
    uint32_t hooks_ok                    = 0;
    uint32_t hooks_failed                = 0;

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

    uint64_t verify_checks               = 0;
    uint64_t verify_mismatches           = 0;
};

// ============================================================================
// Required Stage 9B Public Sub-Module Interface (called by opt_s9_combat)
// ============================================================================
OptModuleResult init_s9b_weapon_target(const MtContext& ctx);
void            shutdown_s9b_weapon_target(bool process_terminating);
void            append_s9b_weapon_target_json(char* buf, size_t buf_cap, size_t* pos);

size_t                       get_s9b_weapon_target_verify_table(const VerifyEntry** out_entries) noexcept;
S9bWeaponTargetStatsSnapshot get_s9b_weapon_target_stats() noexcept;

// ============================================================================
// Pure Exact Math & Hermetic Unit-Test Harness Interface
// ============================================================================
int64_t s9b_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t s9b_avg_weapon_dmg_exact(int64_t min_dmg, int64_t delta_dmg) noexcept;
int64_t s9b_weapon_range_dist_sq_exact(int64_t dx, int64_t dy) noexcept;
int64_t s9b_euclid_dist_sq_exact(int64_t dx, int64_t dy) noexcept;
bool    s9b_check_firing_arc_exact(
    int64_t att_x, int64_t att_y, int64_t att_heading,
    int64_t tgt_x, int64_t tgt_y, int64_t section_heading_off,
    int64_t firing_arc, int64_t two_pi,
    int64_t* (__fastcall* fn_atan2)(int64_t* out, const int64_t* y, const int64_t* x)) noexcept;

struct S9bTestHarnessConfig {
    const uint8_t*        game_state          = nullptr;
    const uint8_t*        ship_pool           = nullptr;
    const void*           null_ship           = nullptr;
    const uint8_t*        fleet_pool          = nullptr;
    const void*           null_fleet          = nullptr;
    const uint8_t*        missile_pool        = nullptr;
    const void*           null_missile        = nullptr;
    const uint8_t*        strikecraft_pool    = nullptr;
    const void*           null_strikecraft    = nullptr;
    const void*           null_target_obj     = nullptr;
    const uint8_t*        p_in_parallel_flag  = nullptr;
    const uint32_t*       p_rng_counter       = nullptr;
    const int64_t*        p_fixed_two_pi      = nullptr;
    const int64_t*        p_size_factor_cap   = nullptr;
    const int64_t*        p_no_shield_mult    = nullptr;
    const int64_t*        p_sticky_mult       = nullptr;
    const int64_t*        p_spread_mult       = nullptr;
    uintptr_t             vtable_combat_tgt   = 0x142528b70ULL;
    uint64_t              verify_limit        = 0;

    int64_t* (__fastcall* fn_calc_range_sq)(int64_t* out_pair, const void* ship, const void* weapon) = nullptr;
    uint8_t  (__fastcall* fn_check_focus_range)(const void* weapon, const void* ship, const void* tgt_coord) = nullptr;
    void*    (__fastcall* fn_resolve_target_obj)(int32_t type, uint32_t handle) = nullptr;
    void*    (__fastcall* fn_get_wpn_cur_target)(const void* weapon) = nullptr;
    void*    (__fastcall* fn_ship_get_fleet)(const void* ship) = nullptr;
    void     (__fastcall* fn_apply_ship_wpn_mods)(
        const void* ship, S9bModifiedWeaponStats* io_stats, const void* wctx,
        uint64_t mod_and_flags, const void* tmpl) = nullptr;
    void*    (__fastcall* fn_fill_target_attr)(
        void* out_attr, const void* ship, uint16_t flags, int32_t vs_mod_id) = nullptr;
    int64_t* (__fastcall* fn_fixed_atan2)(int64_t* out, const int64_t* y, const int64_t* x) = nullptr;

    S9bCombatTarget* (__fastcall* orig_select_target)(
        const void* prev_holder, S9bCombatTarget* out_tgt, void* weapon,
        const void* wctx, const S9bTargetListView* view) = nullptr;
    int64_t* (__fastcall* orig_eval_score)(
        int64_t* out_score, void* weapon, const void* wctx,
        const void* info64, const void* attr64) = nullptr;
    S9bCombatTarget* (__fastcall* orig_select_pd)(
        S9bCombatTarget* out_tgt, const void* fleet, const void* att_coord,
        const void* allowed_types_arr) = nullptr;
    void (__fastcall* orig_populate_cache)(
        const void* ctx_ptr_ptr, void* unused_rdx, const int32_t* idx_ptr) = nullptr;
};

bool s9b_configure_test_harness(const S9bTestHarnessConfig& cfg) noexcept;
void s9b_reset_test_harness() noexcept;

// Direct production detour entry points exposed for unit & live-detour tests
S9bCombatTarget* __fastcall s9b_detour_select_weapon_target(
    const void* prev_holder, S9bCombatTarget* out_tgt, void* weapon,
    const void* wctx, const S9bTargetListView* view);
int64_t* __fastcall s9b_detour_eval_weapon_target_score(
    int64_t* out_score, void* weapon, const void* wctx,
    const void* info64, const void* attr64);
S9bCombatTarget* __fastcall s9b_detour_select_pd_target(
    S9bCombatTarget* out_tgt, const void* fleet, const void* att_coord,
    const void* allowed_types_arr);
void __fastcall s9b_detour_populate_target_cache(
    const void* ctx_ptr_ptr, void* unused_rdx, const int32_t* idx_ptr);

} // namespace mts::s9
