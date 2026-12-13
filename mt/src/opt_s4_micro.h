#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) Stage 4 MicroUpdate RVAs
// (ImageBase 0x140000000; 0 collisions across all 78 Stage-3A/3B +
//  12 opt_s4_daily + 13 opt_s4_ai sites = 110 total sites)
// ============================================================================
namespace s4_micro_rva {

// --- 7 Reserved Hook / Patch Targets ---
// S4M1: Persistent 8T CCD0 CFleetMoveManager::MicroUpdate + Zero-Write Stationary + Compact CopyBack
inline constexpr uint32_t kFleetMoveMgrMicro        = 0x00f55bb0u; // 5B detour, pdata=True (1 caller: 0x002f00bd)

// S4M2: Parallel CShipAuraManager::MicroUpdate + Fused Murmur3 Diff + Zero Full-Array Clear
inline constexpr uint32_t kShipAuraMgrMicro         = 0x00eb37b0u; // 5B detour, pdata=True (2 callers: 0x002f00c2, 0x002f5144)

// S4M3: Parallel Prefetched Ship Pointer Table Build (replaces 0x002f003b..0x002f00bb serial std::rotate loop)
inline constexpr uint32_t kMicroPhase5ShipPtrPatch  = 0x002f003bu; // 23B mid-fn patch -> resumes at 0x002f00bd
inline constexpr uint32_t kMicroPhase5ShipPtrResume = 0x002f00bdu;

// S4M4: O(1) Stateless Counter-PRNG UpdateShipParallel (replaces 215KB stack alloc + 53k RNG loop + WaitGroup)
inline constexpr uint32_t kUpdateShipParallelTop    = 0x002ef450u; // 5B detour, pdata=True (1 caller: 0x002f00c7)

// S4M5: Fast Parallel CCombat::UpdateParallel + Early-Out CCombatSerial Loop
inline constexpr uint32_t kCombatParDispatch        = 0x003486a0u; // 5B detour, pdata=True (1 caller: 0x002ef8bb)
inline constexpr uint32_t kMicroPhase3CombatPatch   = 0x002ef97fu; // 9B mid-fn patch -> resumes at 0x002efa25
inline constexpr uint32_t kMicroPhase3CombatResume  = 0x002efa25u;

// S4M6: Single-Pass AVX2 3-ID CHangar::MicroUpdate
inline constexpr uint32_t kHangarMicroUpdate        = 0x0072ffd0u; // 5B detour, pdata=True

// --- Audited Internal Stellaris Helpers (called directly, NEVER hooked by opt_s4_micro) ---
inline constexpr uint32_t kFleetMoveP1Body          = 0x00f58520u; // CFleetMove::UpdateParallelPhase1(CFleetMove*)
inline constexpr uint32_t kFleetMoveP2Body          = 0x00f59410u; // CFleetMove::UpdateParallelPhase2(CFleetMove*)
inline constexpr uint32_t kFleetMoveSerialPost      = 0x00f58190u; // CFleetMove::SerialPost(CFleetMove*) [Stage 3B M5]
inline constexpr uint32_t kFleetHasArrivedOrbit     = 0x00f53750u; // CFleetMove::HasArrivedAtOrbit(CFleetMove*)
inline constexpr uint32_t kDefaultMoveTempCtor      = 0x00f54e40u; // SMoveTemp::SMoveTemp(void*)
inline constexpr uint32_t kAssignMoveTemp           = 0x00f58380u; // SMoveTemp::operator=(dst*, src*)
inline constexpr uint32_t kShipCombatMove           = 0x00dbde70u; // CShip::UpdateCombatMove(ship*, pos*, ang*, dir*, spd*, extra*)
inline constexpr uint32_t kFleetCheckCombat1        = 0x00d89860u; // CFleet::HasBlockingFormationOrder(CFleet*)
inline constexpr uint32_t kFleetCheckCombat2        = 0x00d896e0u; // CFleet::HasOrderType(CFleet*, uint32_t, pred*)
inline constexpr uint32_t kShipMicroParallelBody    = 0x00dbc9a0u; // CShip::MicroUpdateParallel(CShip*, uint32_t rng, const cache*)
inline constexpr uint32_t kCombatParBody            = 0x00e96010u; // CCombat::UpdateParallel(CCombat*)
inline constexpr uint32_t kCombatSerialBody         = 0x00e97860u; // CCombat::UpdateSerial(CCombat*)
inline constexpr uint32_t kAuraBufResize            = 0x00eb56d0u; // g_AuraData.Resize(dummy, new_size)
inline constexpr uint32_t kShipAuraPhase2Body       = 0x00dda310u; // CShip::ApplyAuras(ship*, arr0*, arr2*, arr1*, sum)
inline constexpr uint32_t kPdxArrayU32Insert        = 0x003591a0u; // CPdxArray<uint32_t>::Insert(arr*, idx, val*)
inline constexpr uint32_t kPdxArrayPtrGrowPush      = 0x00297a40u; // CPdxArray<void*>::PushBack(arr*, ptr*)
inline constexpr uint32_t kShipGetOwner             = 0x00dc4260u; // CShip::GetOwner(CShip*)
inline constexpr uint32_t kCountryIsHostileTo       = 0x007d4460u; // CCountry::IsHostileTo(c1*, c2*)
inline constexpr uint32_t kCountryIsAlliedOrFriendly = 0x007e9d20u; // CCountry::IsFriendlyTo(c1*, c2*, bool)
inline constexpr uint32_t kCoordGetGalacticObject   = 0x003e1d40u; // CCoordinate::GetGalacticObject(coord*)
inline constexpr uint32_t kCoordUpdateZ             = 0x003e2190u; // CCoordinate::UpdateZ(coord*)
inline constexpr uint32_t kFixedAtan2               = 0x01d0fd00u; // CFixedPoint::Atan2(out*, y*, x*)
inline constexpr uint32_t kGetDebugTracker          = 0x01d0b8e0u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kGetDebugThreadSlot       = 0x01d0aac0u; // CPdxDebugTracker::GetThreadSlot(tracker*)
inline constexpr uint32_t kFlushDebugTracker        = 0x01d0b0c0u; // CPdxDebugTracker::Flush(tracker*)
inline constexpr uint32_t kDbgTrackerLog            = 0x01d0bad0u; // CPdxDebugTracker::Log(file, line, fmt, ...)
inline constexpr uint32_t kMurmur3Hash              = 0x01d06850u; // CPdxHash::Murmur3(seed, data, len)
inline constexpr uint32_t kCRandomGenerateBatch     = 0x01c3e240u; // CRandom::GenerateBatch(file, line, out, count)
inline constexpr uint32_t kHangarMaxCountHelper     = 0x00bc3e40u; // HangarCalcMaxCount(base_count, ship_mods*)

// --- Audited Globals & Vtables ---
inline constexpr uint32_t kGameStatePtrGlobal       = 0x03359b98u; // CGameState*
inline constexpr uint32_t kFleetPoolPtr             = 0x03357ba0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullFleetPtr             = 0x03358130u; // CFleet* null sentinel
inline constexpr uint32_t kShipPoolPtr              = 0x0335a1c8u; // CEntityPool<CShip>*
inline constexpr uint32_t kNullShipPtr              = 0x033587a8u; // CShip* null sentinel
inline constexpr uint32_t kCountryPoolPtr           = 0x0335a1e8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr           = 0x03358118u; // CCountry* null sentinel
inline constexpr uint32_t kGalObjPoolPtr            = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalObjPtr            = 0x03359b80u; // CGalacticObject* null sentinel
inline constexpr uint32_t kStaticFleetHandleArr     = 0x02a35828u; // CPdxArray<uint32_t> (+0x08 data, +0x10 cap, +0x14 size)
inline constexpr uint32_t kStaticShipPtrArr         = 0x02a357f8u; // CPdxArray<CShip*>   (+0x08 data, +0x10 cap, +0x14 size)
inline constexpr uint32_t kFleetCombatBuffMap       = 0x03747140u; // Robin-Hood hash map
inline constexpr uint32_t kAuraDirtyShipsArr        = 0x02a36b00u; // CPdxArray<CShip*>   (+0x08 data @ 0x02a36b08, +0x10 cap @ 0x02a36b10, +0x14 size @ 0x02a36b14)
inline constexpr uint32_t kAuraFleetPtrsArr         = 0x02a36b18u; // CPdxArray<CFleet*>  (+0x08 data @ 0x02a36b20, +0x10 cap @ 0x02a36b28, +0x14 size @ 0x02a36b2c)
inline constexpr uint32_t kAuraDataArr              = 0x02a36ae8u; // CPdxArray<SAuraEntry> (+0x08 data @ 0x02a36af0, +0x10 cap @ 0x02a36af8, +0x14 size @ 0x02a36afc)
inline constexpr uint32_t kInParallelFlagGlobal     = 0x02a42688u; // uint8_t g_bInParallelBlock
inline constexpr uint32_t kParallelPhaseMaskGlobal  = 0x02a4268cu; // uint32_t g_ParallelPhaseMask
inline constexpr uint32_t kDisableParallelFlagGlobal = 0x02a42708u; // uint8_t g_bEnableParallelShipPar (1 = parallel enabled, 0 = disabled; checked @ 0x002ef615)
inline constexpr uint32_t kFixedTwoPiGlobal         = 0x03367260u; // int64_t 2*pi fixed point
inline constexpr uint32_t kTurnRateDivisorGlobal    = 0x03397e08u; // int64_t turn smooth divisor
inline constexpr uint32_t kThrusterGlowStepGlobal   = 0x03396848u; // int64_t thruster glow step per micro-tick
inline constexpr uint32_t kInstantSnapFlagGlobal    = 0x02a43207u; // uint8_t instant ship snap debug flag
inline constexpr uint32_t kRngCounterGlobal         = 0x033660d8u; // uint32_t g_rng_counter
inline constexpr uint32_t kRngSeedGlobal            = 0x033660dcu; // uint32_t g_rng_seed
inline constexpr uint32_t kRngCounterShadowGlobal   = 0x0339af80u; // uint32_t g_rng_counter_shadow
inline constexpr uint32_t kInGameStateUpdateGlobal  = 0x0339b061u; // uint8_t g_bInGameStateUpdate
inline constexpr uint32_t kRecordRngHistoryGlobal   = 0x0339b062u; // uint8_t g_bRecordRandomHistory
inline constexpr uint32_t kLogRngGlobal             = 0x0339b063u; // uint8_t g_bLogRandom
inline constexpr uint32_t kLogRngCallsGlobal        = 0x0339b400u; // uint8_t g_bLogRngCalls (checked @ 0x01c3e29f)
inline constexpr uint32_t kS4M4LogFileStr           = 0x02538808u; // "C:\\mnt\\gsg\\stellaris\\...\\gamestate.cpp"
inline constexpr uint32_t kS4M4LogFmtStr            = 0x02538db0u; // "UpdateShipParallel, created %d random values, last one is %d"
inline constexpr uint32_t kModifierDbPtrGlobal      = 0x02a42d50u; // CModifierDatabase*
inline constexpr uint32_t kPredVtable3391           = 0x025c50d0u; // vtable for order predicate passed to 0x00d896e0
inline constexpr uint32_t kVtablePdxArrayU32        = 0x024e8370u; // CPdxArray<uint32_t> vtable
inline constexpr uint32_t kVtablePdxArrayTarget1    = 0x02537f10u; // CPdxArray<STargetInfo64> vtable
inline constexpr uint32_t kVtablePdxArrayTarget2    = 0x02537ef0u; // CPdxArray<STargetAttr64> vtable

} // namespace s4_micro_rva

// ============================================================================
// Verification Descriptor Table (for mt/verify_all.py & test_s4_micro.cpp)
// ============================================================================
struct S4MicroHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s4_micro_verify_table(const S4MicroHookVerifyEntry** out_entries);

// ============================================================================
// Pure Mathematical & Core Building Blocks (exposed for exact unit tests)
// ============================================================================

inline constexpr int64_t kS4FixedScale      = 100000LL;
inline constexpr int64_t kS4FixedPiHalfMax  = 157080LL; // 0x26598
inline constexpr int64_t kS4FixedTwoPiMod   = 628319LL; // 0x9965f
inline constexpr int64_t kS4FixedPiFold     = 314159LL; // 0x4cb2f
inline constexpr int64_t kS4FixedPiWrap     = 314200LL; // 0x4cb58
inline constexpr size_t  kS4SinLutSize      = 157081u;

// Exact Stellaris stateless counter-PRNG matching 0x01c3e240 bit-for-bit.
uint32_t s4_crandom_eval_exact(uint32_t seed, uint32_t counter);

// Exact Stellaris MurmurHash3_x86_32 (seed=0) over uint32_t array matching 0x01d06850 bit-for-bit.
uint32_t s4_murmur3_u32_exact(const uint32_t* data, int32_t count);

// Exact fixed-point multiply, divide, isqrt, sin/cos LUT, angle step, FNV-1a & Robin-Hood probe.
int64_t  s4m_fixed_mul_exact(int64_t a, int64_t b);
int64_t  s4_fixed_div_exact(int64_t num, int64_t den);
int64_t  s4_sin_quarter_taylor_exact(int64_t x);
void     s4_build_sin_quarter_lut(int32_t* out_lut);
int64_t  s4_fixed_sin_lut(int64_t angle, const int32_t* lut);
int64_t  s4_fixed_cos_lut(int64_t angle, const int32_t* lut);
int64_t  s4_isqrt64_exact(int64_t n);
int64_t  s4_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                     int64_t two_pi, int64_t turn_divisor);
uint32_t s4m_fnv1a_u32(uint32_t key);
const uint8_t* s4_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id);

// Single-pass AVX2 (with scalar fallback) scan for hangar modifier IDs 0x1bf, 0x1c0, 0x1c1.
// `vals_stride16` points to `[mods + 0x38]` where entry k's int64 value is at byte offset k * 16.
struct S4HangarModResult {
    int64_t val_1bf   = 0;
    int64_t val_1c0   = 0;
    int64_t val_1c1   = 0;
    bool    found_1bf = false;
    bool    found_1c0 = false;
    bool    found_1c1 = false;
};

S4HangarModResult s4_scan_hangar_mods_avx2(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count);
S4HangarModResult s4_scan_hangar_mods_scalar(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count);

// Exact non-combat CHangar::MicroUpdate arithmetic matching 0x0072ffd0 + 0x00bc3e40 bit-for-bit.
struct S4HangarUpdateParams {
    int32_t base_count        = 0;     // [tmpl + 0x1170]
    int64_t base_regen        = 0;     // [tmpl + 0x1178]
    int64_t max_cooldown      = 0;     // [tmpl + 0x1180]
    int64_t min_count_mult    = 0;     // [mod_db + 0x13550]
    bool    clamp_1bf         = false; // ([mod_db + 0x133f8] >> 5) & 1
    bool    clamp_1c0         = false; // ([mod_db + 0x134a8] >> 5) & 1
    bool    clamp_1c1         = false; // ([mod_db + 0x13558] >> 5) & 1
    int64_t cur_craft         = 0;     // [hangar + 0x20]
    int64_t cur_cooldown      = 0;     // [hangar + 0x28]
};

void s4_compute_hangar_update_exact(const S4HangarUpdateParams& p,
                                    const S4HangarModResult& mods,
                                    int64_t* out_craft,
                                    int64_t* out_cooldown);

// ============================================================================
// Telemetry Snapshot (aggregated from zero-contention 128B-padded per-thread slots)
// ============================================================================
struct S4MicroStatsSnapshot {
    bool     enabled                  = false;
    bool     installed                = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;
    uint32_t worker_threads           = 0;
    bool     has_avx2                 = false;
    bool     feat_fleetmove           = false;
    bool     feat_aura                = false;
    bool     feat_shipptr             = false;
    bool     feat_shippar             = false;
    bool     feat_combat              = false;
    bool     feat_hangar              = false;
    // S4M1: FleetMoveMgr
    uint64_t m1_calls                 = 0;
    uint64_t m1_f1_fast_idle          = 0;
    uint64_t m1_f1_fallback_order     = 0;
    uint64_t m1_f2_fast_skip          = 0;
    uint64_t m1_f2_active             = 0;
    uint64_t m1_f3_skipped_idle       = 0;
    uint64_t m1_f3_ran                = 0;
    uint64_t m1_f4_stationary_zerowr  = 0;
    uint64_t m1_f4_moving             = 0;
    uint64_t m1_f4_combat             = 0;
    uint64_t m1_f5_dirty_copyback     = 0;
    // S4M2: ShipAuraMgr
    uint64_t m2_calls                 = 0;
    uint64_t m2_fleets_hashed         = 0;
    uint64_t m2_fleets_changed        = 0;
    uint64_t m2_p2_skipped_empty      = 0;
    uint64_t m2_p2_ships_applied      = 0;
    // S4M3: Parallel ShipPtr Build
    uint64_t m3_calls                 = 0;
    uint64_t m3_ships_resolved        = 0;
    // S4M4: O(1) Counter-PRNG UpdateShipParallel
    uint64_t m4_calls                 = 0;
    uint64_t m4_rng_o1_skipped        = 0;
    uint64_t m4_ships_combat_ran      = 0;
    uint64_t m4_fallbacks             = 0;
    // S4M5: CombatPar + Early-Out CombatSerial
    uint64_t m5_par_calls             = 0;
    uint64_t m5_par_skipped_inactive  = 0;
    uint64_t m5_par_ran               = 0;
    uint64_t m5_serial_calls          = 0;
    uint64_t m5_serial_skipped_noop   = 0;
    uint64_t m5_serial_ran            = 0;
    // S4M6: AVX2 Hangar
    uint64_t m6_hangar_fast           = 0;
    uint64_t m6_hangar_unchanged      = 0;
    uint64_t m6_hangar_combat_fb      = 0;
    // Live shadow verification counters
    uint64_t verify_checked           = 0;
    uint64_t verify_mismatches        = 0;
};

S4MicroStatsSnapshot get_opt_s4_micro_stats();

// ============================================================================
// Stage 4 Module Entry Points (matches mt/src/mt_module.h)
// ============================================================================
OptModuleResult init_opt_s4_micro(const MtContext& ctx);
void            shutdown_opt_s4_micro(bool process_terminating);
void            append_opt_s4_micro_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
