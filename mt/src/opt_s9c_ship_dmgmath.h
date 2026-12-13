#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s9 {

// ============================================================================
// Stage 9C Module: Ship Combat Damage Math, AVX2 Multi-ID Modifier Lookup &
//                  Weapon Range/Defense Devirtualization (opt_s9c_ship_dmgmath)
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281),
// ImageBase 0x140000000, TimeDateStamp 0x6b12a621.
//
// Accelerates the #1, #3, and #4 hottest self-CPU functions in the entire
// Stellaris v4.6.2 binary during late-game 6,302-ship fleet combat (>31% of
// total CPU cycles across all 12 threads) using 9 clean root .pdata-ENTRY
// detours with ZERO cross-module RVA or byte-range overlap:
//
//   1. S9C1 (0x00dc4f30 — CShip::ApplyWeaponModifiers, [0x00dc4f30..0x00dc54f0),
//      covering chained blocks 0x00dc4f40 / 0x00dc5390 / 0x00dc53e5; 14.28%+ CPU):
//      - Replaces 7 branch-mispredicting Clausewitz CFixedPoint multiplies
//        (|a| > 0xb504f333 = 30,370.00499 fallback!) with _mul128 exact 128-bit
//        product fast-path (`hi == (lo >> 63) -> lo / 100000`, with exact
//        Clausewitz hi/lo q/r fallback for >INT64_MAX products).
//      - Devirtualizes `(ship + 0x40)->vt[+0x90]` (0x001cadc0 -> `ship + 0xb88`).
//      - Replaces K+1 separate scalar O(N) CModifierNode scans over 60..150 ship
//        modifiers with a single-pass AVX2 8-wide multi-ID scan.
//      - Inlines S9C4 (`0x0071e6a0`) and fast-skips zero target-flag bitmasks.
//
//   2. S9C2 (0x00bb4ef0 — CombatRules::CalcWeaponDamage, [0x00bb4ef0..0x00bb5596),
//      covering chained block 0x00bb4f97; 8.35% total self CPU):
//      - Inlines 3-instruction exact average damage (`min + spread / 2`, 0x00730500)
//        and branch-free random roll (`0x00b26340`, preserving `0x01c3e010` RNG).
//      - Replaces all 8 CFixedPoint multiplies with `_mul128` exact math,
//        short-circuits downstream shield/armor/hull multiplies once remaining
//        damage reaches 0, and eliminates `.rdata` zero-pointer reloads.
//
//   3. S9C3 (0x0072aa90 — CWeaponComponent::IsTargetInRangeAndArc, 3.68% self,
//      9.52% worker inclusive):
//      - Devirtualizes `(ship + 0x20)->vt[+0x08]` (0x001cad60 -> `ship + 0xaa8`).
//      - Inlines `SVector2Fixed::LengthSquared` (0x003aa8f0) via `_mul128` and
//        eliminates wasted `100x` multiply + call when `|dx|<0x2710 && |dy|<0x2710`.
//      - Fast-passes 360-degree turret weapons (`comp[0xc0] == 0 || arc <= 0`)
//        without calling `0x0072abb0`.
//
//   4. S9C4 (0x0071e6a0 — CWeaponComponent::HasTag440bOrFlag, 1.87% self CPU):
//      - Devirtualizes `ret_false`/`ret_true` stubs on `[comp + 0x7f0]->vt[1]`
//        and short-circuits the `[comp + 0x838]` stride-0x48 scan whenever
//        `p7f0[0xef] != 0` (guaranteed false) or `p7f0[0xee] != 0` (guaranteed true).
//
//   5. S9C5 (0x00730500 — SWeaponDamageRange::GetAverageDamage, 1.23% self CPU):
//      - Exact algebraic collapse of 55-instruction CFixedPoint `/ 2.00000`
//        into `dmg_range[0] + (dmg_range[1] / 2)` (bit-identical across all int64).
//
//   6. S9C6 (0x00dc46a0 — CShip::CalcCombatDefenseStats, 1.83% self CPU):
//      - Devirtualizes `(ship + 0x40)->vt[+0x90]`, probes `CShipSectionTemplate`
//        Robin-Hood modifier map (`0x00e4be70`) with compile-time FNV-1a hashes
//        for IDs `0x2f` and `0x39`, and fuses 6 separate scalar `ship_mods`
//        scans into ONE single-pass AVX2 6-ID sweep.
//
//   7. S9C7 (0x00bb5ef0 — CombatRules::BuildTargetDefenseProfile):
//      - Eliminates duplicate `(ship + 0x518)->vt[+0x10]` and `(ship + 0x40)->vt[+0x90]`
//        virtual calls and fuses all 8 defense/evasion modifier IDs into a
//        single-pass AVX2 8-ID sweep.
//
//   8. S9C8 (0x00dc9b50 — CShip::IsCombatTargetAlive):
//      - Devirtualizes `(ship + 0x40)->vt[+0x308]` (`0x00dd1bc0`) into a direct
//        2-load check (`cur_hull > 0 && ((flags_510 & 8u) == 0)`).
//
//   9. S9C9 (0x00e49cd0 — CShipSectionTemplate::ApplySectionShipModMult, root
//      entry of 0x00e49d1d):
//      - Single-pass AVX2 2-ID modifier lookup + `_mul128` fixed-point multiply.
//
// Environment toggles:
//   MTS_OPT_S9_COMBAT=1           (Stage 9 umbrella switch, default 0)
//   MTS_OPT_S9C_SHIP_DMGMATH=1    (Stage 9C switch, default 1 when S9 enabled)
//   MTS_OPT_S9C_WEAPON_MODS=1     (S9C1 0x00dc4f30, default 1)
//   MTS_OPT_S9C_COMBAT_RULES=1    (S9C2 0x00bb4ef0, default 1)
//   MTS_OPT_S9C_RANGE_CHECK=1     (S9C3 0x0072aa90, default 1)
//   MTS_OPT_S9C_COMP_TAG=1        (S9C4 0x0071e6a0, default 1)
//   MTS_OPT_S9C_AVG_DMG=1         (S9C5 0x00730500, default 1)
//   MTS_OPT_S9C_SHIP_DEFENSE=1    (S9C6 0x00dc46a0 + S9C7 0x00bb5ef0 + S9C9 0x00e49cd0, default 1)
//   MTS_OPT_S9C_TARGET_ALIVE=1    (S9C8 0x00dc9b50, default 1)
//   MTS_S9_COMBAT_VERIFY=0|1|N|all (Live atomic-budgeted shadow verifier, default 0)
// ============================================================================

namespace s9c_rva {

// Exclusive Stage 9C root .pdata-ENTRY detour targets (9 sites, 0 overlap)
inline constexpr uint32_t kS9cShipApplyWeaponMods    = 0x00dc4f30u; // S9C1 (root of 0x00dc4f40)
inline constexpr uint32_t kS9cCombatCalcWeaponDamage = 0x00bb4ef0u; // S9C2 (root of 0x00bb4f97)
inline constexpr uint32_t kS9cCompIsTargetInRangeArc = 0x0072aa90u; // S9C3
inline constexpr uint32_t kS9cCompHasTag440bOrFlag   = 0x0071e6a0u; // S9C4
inline constexpr uint32_t kS9cCompGetAvgDamage       = 0x00730500u; // S9C5
inline constexpr uint32_t kS9cShipCalcDefenseStats   = 0x00dc46a0u; // S9C6
inline constexpr uint32_t kS9cCombatBuildTargetProf  = 0x00bb5ef0u; // S9C7
inline constexpr uint32_t kS9cShipIsTargetAlive      = 0x00dc9b50u; // S9C8
inline constexpr uint32_t kS9cSecTmplApplyModMult    = 0x00e49cd0u; // S9C9 (root of 0x00e49d1d)

// Audited read-only engine stubs & internal helpers (called/compared directly, NEVER hooked)
inline constexpr uint32_t kS9cStubRetFalse           = 0x0016e4b0u; // xor al, al; ret
inline constexpr uint32_t kS9cStubRetTrue            = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kS9cStubShipGetCoord       = 0x001cad60u; // lea rax, [rcx + 0xa88]; ret
inline constexpr uint32_t kS9cStubShipGetModNode     = 0x001cadc0u; // lea rax, [rcx + 0xb48]; ret
inline constexpr uint32_t kS9cFnShipIsDestroyed      = 0x00dd1bc0u; // ([rcx+0x4d0]&8) || [rcx+0xac0]<=0
inline constexpr uint32_t kS9cFnCompCheckFiringArc   = 0x0072abb0u; // uint8_t(void* comp, const void* coord)
inline constexpr uint32_t kS9cFnCRandomDrawInt       = 0x01c3e010u; // int32_t(const char* file, int32_t line)
inline constexpr uint32_t kS9cStrCombatRulesFile     = 0x025b66c0u; // "...combat_rules.cpp" (line 0x1db)

// Audited engine globals
inline constexpr uint32_t kS9cGblModifierDb          = 0x02a42d50u; // const uint8_t* g_pModifierDatabase
inline constexpr uint32_t kS9cGblShipClassModTable   = 0x02a44bd0u; // +0x29c / +0x2d8 int32_t[] tables
inline constexpr uint32_t kS9cGblNullShip            = 0x033587a8u; // void* g_pNullShip
inline constexpr uint32_t kS9cGblShipPool            = 0x0335a1c8u; // const uint8_t* g_pShipPool
inline constexpr uint32_t kS9cGblMaxSizeDmgFactor    = 0x03396828u; // int64_t g_MaxSizeDamageFactor

// Fixed-point & struct constants
inline constexpr int64_t  kS9cFixedScale             = 100000LL;    // 0x186a0
inline constexpr uint64_t kS9cDefaultVerifyBudget    = 262144ULL;   // Default budget for MTS_S9_COMBAT_VERIFY=1
inline constexpr int32_t  kS9cUnmappedSectionModId   = 0x25f;       // Sentinel returned by 0x00e4be70 on miss
inline constexpr uint32_t kS9cTag440b                = 0x440bu;

} // namespace s9c_rva

struct S9cShipDmgMathVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

// Exact 56-byte return buffer written by 0x00bb4ef0 (S9C2)
struct S9cDamageResult {
    uint8_t b0         = 0; // +0x00 (initialized to 1)
    uint8_t b1         = 0; // +0x01 (initialized to 0; set to 1 on immune/phase-out)
    uint8_t pad_02[6]  = {};
    int64_t hull_dmg   = 0; // +0x08
    int64_t armor_dmg  = 0; // +0x10
    int64_t shield_dmg = 0; // +0x18
    int64_t rem_dmg    = 0; // +0x20
    int64_t armor_raw  = 0; // +0x28
    int64_t shield_raw = 0; // +0x30
};
static_assert(sizeof(S9cDamageResult) == 0x38, "S9cDamageResult must be 56 bytes");

struct S9cTargetDefenseState {
    int64_t cur_shields      = 0; // +0x00
    int64_t cur_armor        = 0; // +0x08
    int64_t size_factor      = 0; // +0x10
    int64_t shield_hardening = 0; // +0x18
    int64_t armor_hardening  = 0; // +0x20
};

struct S9cResolvedWeaponStats {
    int64_t        min_dmg          = 0;       // +0x00
    int64_t        dmg_spread       = 0;       // +0x08
    int64_t        hull_mult        = 0;       // +0x10
    int64_t        armor_mult       = 0;       // +0x18
    int64_t        shield_mult      = 0;       // +0x20
    int64_t        armor_pen        = 0;       // +0x28
    int64_t        shield_pen       = 0;       // +0x30
    int64_t        size_damage_mult = 0;       // +0x38
    int64_t        reserved_40      = 0;       // +0x40
    const uint8_t* special_obj      = nullptr; // +0x48
};

struct S9cDamageReduction {
    int64_t flat_red = 0; // +0x00
    int64_t pct_red  = 0; // +0x08
};

struct S9cShipDmgMathStatsSnapshot {
    bool     enabled                  = false;
    bool     installed                = false;
    bool     has_avx2                 = false;
    bool     fast_teb_tls             = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;

    // S9C1: CShip::ApplyWeaponModifiers (0x00dc4f30)
    uint64_t s9c1_calls               = 0;
    uint64_t s9c1_devirt_hits         = 0;
    uint64_t s9c1_avx2_batches        = 0;

    // S9C2: CombatRules::CalcWeaponDamage (0x00bb4ef0)
    uint64_t s9c2_calls               = 0;
    uint64_t s9c2_immune_skips        = 0;
    uint64_t s9c2_zero_rem_shortckts  = 0;
    uint64_t s9c2_rand_rolls          = 0;

    // S9C3: CWeaponComponent::IsTargetInRangeAndArc (0x0072aa90)
    uint64_t s9c3_calls               = 0;
    uint64_t s9c3_out_of_range        = 0;
    uint64_t s9c3_turret_fast_passes  = 0;
    uint64_t s9c3_spinal_arc_calls    = 0;

    // S9C4: CWeaponComponent::HasTag440bOrFlag (0x0071e6a0)
    uint64_t s9c4_calls               = 0;
    uint64_t s9c4_flag_shortckts      = 0;

    // S9C5: SWeaponDamageRange::GetAverageDamage (0x00730500)
    uint64_t s9c5_calls               = 0;

    // S9C6 + S9C7 + S9C9: Ship Defense & Section Modifier Mults
    uint64_t s9c6_calls               = 0;
    uint64_t s9c7_calls               = 0;
    uint64_t s9c9_calls               = 0;

    // S9C8: CShip::IsCombatTargetAlive (0x00dc9b50)
    uint64_t s9c8_calls               = 0;
    uint64_t s9c8_devirt_hits         = 0;

    // Shadow verification (MTS_S9_COMBAT_VERIFY)
    uint64_t verify_limit             = 0;
    uint64_t verify_checks            = 0;
    uint64_t verify_mismatches        = 0;
};

// ============================================================================
// Pure Mathematical, Robin-Hood & AVX2 Kernels (exposed for 200k+ PE tests)
// ============================================================================

// Exact bit-identical replacement for Clausewitz CFixedPoint::operator* (scale=100000)
// using x64 _mul128 to eliminate |a|>0xb504f333 branch mispredictions on Titan/Battleship stats.
int64_t  s9c_fixed_mul_exact(int64_t a, int64_t b) noexcept;

// Exact 3-instruction replacement for 0x00730500 (min_dmg + spread / 2).
int64_t  s9c_weapon_avg_dmg_exact(int64_t min_dmg, int64_t dmg_spread) noexcept;

// Exact branch-lean replacement for 0x00b26340 (random weapon roll given CRandom int32).
int64_t  s9c_weapon_roll_dmg_exact(int64_t min_dmg, int64_t dmg_spread, int32_t rand_val) noexcept;

// Exact replacement for 0x003aa8f0 (SVector2Fixed::LengthSquared).
int64_t  s9c_vec2_len_sq_exact(int64_t dx, int64_t dy) noexcept;

// Exact 32-bit FNV-1a over little-endian uint32_t and 0x00e4be70 Robin-Hood section modifier probe.
uint32_t s9c_fnv1a_u32(uint32_t key) noexcept;
int32_t  s9c_probe_section_mod_map(const void* section_tmpl, uint32_t base_mod_id) noexcept;
int32_t  s9c_probe_section_mod_map_prehashed(const void* section_tmpl, uint32_t base_mod_id, uint32_t fnv_hash) noexcept;

// Single-pass multi-ID CModifierNode index lookup (1 <= query_count <= 8).
// Writes lowest matching index in `ids[0..mod_count-1]` (or -1 if absent) to `out_indices[k]`.
void     s9c_lookup_mods_batch_scalar(
    const int32_t* ids,
    int32_t        mod_count,
    const int32_t* query_ids,
    uint32_t       query_count,
    int32_t*       out_indices) noexcept;

void     s9c_lookup_mods_batch_avx2(
    const int32_t* ids,
    int32_t        mod_count,
    const int32_t* query_ids,
    uint32_t       query_count,
    int32_t*       out_indices) noexcept;

// Parses MTS_S9_COMBAT_VERIFY ("0"/"" -> 0, "1"/"true"/"on" -> 262144, "all" -> UINT64_MAX, "N" -> N).
uint64_t parse_s9c_verify_limit(const wchar_t* value) noexcept;

// Hermetic mock environment for standalone unit testing without a live Stellaris session.
struct S9cTestMockEnv {
    const uint8_t* const* p_modifier_db         = nullptr;
    const uint8_t*        p_ship_class_mod_tbl  = nullptr;
    const uint8_t* const* p_ship_pool           = nullptr;
    void* const*          p_null_ship           = nullptr;
    const int64_t*        p_max_size_dmg_factor = nullptr;

    uintptr_t             va_ret_false          = 0;
    uintptr_t             va_ret_true           = 0;
    uintptr_t             va_ship_get_coord     = 0;
    uintptr_t             va_ship_get_mod_node  = 0;
    uintptr_t             va_ship_is_destroyed  = 0;
    const char*           va_combat_rules_str   = nullptr;

    void*                 fn_check_firing_arc   = nullptr;
    void*                 fn_crandom_draw_int   = nullptr;
};

void configure_s9c_test_mock_env(const S9cTestMockEnv* env) noexcept;

// ============================================================================
// Stage 9C Module Lifecycle, Verify Table & Telemetry Entry Points
// ============================================================================

size_t                      get_s9c_ship_dmgmath_verify_table(const S9cShipDmgMathVerifyEntry** out_entries) noexcept;
S9cShipDmgMathStatsSnapshot get_s9c_ship_dmgmath_stats() noexcept;
void                        reset_s9c_ship_dmgmath_stats() noexcept;

OptModuleResult init_s9c_ship_dmgmath(const MtContext& ctx);
void            shutdown_s9c_ship_dmgmath(bool process_terminating);
void            append_s9c_ship_dmgmath_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s9
