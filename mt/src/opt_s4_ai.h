#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 4 Module: UpdateAI + MonthlyUpdate + Cross-Phase Optimization
//                 (MTS_OPT_S4_AI)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Driven by Post-Stage-3B 200 Hz X-Ray profile on mega_5000star_2700.sav where:
//   - UpdateAI      (0x003015a0) = 21.96 s/yr (16.4% of remaining sim)
//   - MonthlyUpdate (0x002fe420) =  9.52 s/yr ( 7.1% of remaining sim)
//   - Cross-phase   CTrigger     = ~6.0+ s/yr & WorkerPopOrWait = 54.4% worker samples!
//
// Six surgical, 100.000% bit-exact optimizations (12 detours + 1 code patch = 13 sites,
// ZERO collisions with all 78 Stage 3A+3B sites, all 12 opt_s4_daily sites, and all 7
// opt_s4_micro sites):
//
//   S4A1 [~4-6 s/yr] Clausewitz Worker Sentinel Spin-Backoff Fix (0x01d052a0)
//        - Eliminates 54.4% cross-CCD LOCK XADD livelock on [sq+0xc0] in WorkerPopOrWait
//          when the sole sentinel worker loops while [sq+0x80] > 0. Holds the sentinel
//          token across adaptive Zen 3 _mm_pause() + SwitchToThread() polling of read-only
//          ring indices, preserving exact sleep/wakeup/shutdown state machine.
//
//   S4A2 [~4.5-6 s/yr] Resumable Dijkstra + Bypass/Passability Cache for AI Safe Path
//        - 0x00cbd3f0 (AiFindSafePath) + 0x006f11c0 (CBypass::CanCountryUse):
//        - Eliminates 258 KB _alloca + 168 KB zeroing + TLS+0x378 O(K^2) bypass setup
//          per call via per-thread generation-stamped scratch, O(1) hop-count tie-break,
//          exact binary min-heap permutation, per-UpdateAI-epoch bypass/passability/cost
//          caches, and incremental resumable Dijkstra across consecutive destinations
//          from the same (src_sys, ctx).
//
//   S4A3 [~2-3.5 s/yr] Generation-Stamped & Resumable Fleet Pathfinding (0x00f83cf0, 0x00f847b0)
//        - Replaces 258 KB stack _alloca + 168 KB clear + O(K^2) TLS+0x378 bypass scans in
//          both FleetFindPath variants with per-thread generation-stamped Dijkstra, O(1)
//          hop-count tie-break, direct bypass enumeration + exact cost math matching
//          0x00f8a220/0x00854040, and resumable cache when (epoch, src, ctx, extra) match.
//
//   S4A4 [~1.5-2.5 s/yr] O(N) Distance-Key Precompute for AI Fleet Sort (0x00d40030, 0x00d3ff30)
//        - Replaces O(N log N) / O(N^2) repeated 0x00769020 calls inside std::stable_sort
//          comparator 0x00d1f0e0 with O(unique_systems) precompute + exact stable sort.
//
//   S4A5 [~2-3 s/yr] MonthlyUpdate Planet-Job Modifier Hash Cache + Zero-Skip Economic Sum
//        - 0x00c44b70 (NPlanetJobs_AvailPass) + 0x00f03f80 (CPlanet::GetAvailableJobSlots):
//          builds a tiny per-thread open-addressed hash table of planet+0x170 modifiers once
//          per planet during NPlanetJobs availability passes (O(1) lookup for all ~60 jobs
//          instead of ~180 linear scans), plus single-pass 3-ID AVX2/scalar scan outside.
//        - 0x017d25c0 (29B code patch inside CEconomicUnit::SumCountry 0x017d17c0):
//          skips LOCK ADD when resource delta == 0 (~90%+ of slots), eliminating cross-core
//          false-sharing cache-line ping-pong on country economy accumulators.
//
//   S4A6 [~3-4.5 s/yr] Cross-Phase CTrigger Devirtualizer & Iterative AST Evaluator
//        - 0x003dc8a0 (CTrigger::Evaluate) + 0x003de720 (CAndTrigger::EvalImpl) +
//          0x01afbe50 (COrTrigger::EvalImpl):
//        - Scans .rdata once at init for all CTrigger vtables (vt[2]==0x003dc8a0 &&
//          vt[23]==0x003dcfe0) into an immutable read-only hash table caching (scope_mask,
//          eval_impl_fn, kind). Evaluates AND/OR/Scripted/Leaf trees iteratively with lazy
//          per-scope IsValid caching, zero shared hot-path writes (100% safe concurrently
//          with Stellaris workers and opt_s4_daily S4D1 CreateThread workers!).
//
// Env toggles:
//   MTS_OPT_S4_AI=1             (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S4_AI_SENTINEL=1    (S4A1, default 1 when master on)
//   MTS_OPT_S4_AI_SAFEPATH=1    (S4A2, default 1 when master on)
//   MTS_OPT_S4_AI_FLEETPATH=1   (S4A3, default 1 when master on)
//   MTS_OPT_S4_AI_FLEETSORT=1   (S4A4, default 1 when master on)
//   MTS_OPT_S4_AI_MONTHLY=1     (S4A5, default 1 when master on)
//   MTS_OPT_S4_AI_TRIGGER=1     (S4A6, default 1 when master on)
//   MTS_S4_AI_VERIFY=0|1|N      (live shadow-verify: 0=off, 1=all, N=every Nth call)
// ============================================================================

namespace s4_ai_rva {

// 13 Hook targets + 1 verified mid-function code patch (14 sites total, 0 collisions)
inline constexpr uint32_t kWorkerPopOrWait         = 0x01d052a0u; // S4A1 detour
inline constexpr uint32_t kAiFindSafePath          = 0x00cbd3f0u; // S4A2a detour
inline constexpr uint32_t kBypassCanCountryUse     = 0x006f11c0u; // S4A2b detour
inline constexpr uint32_t kFleetFindPathStd        = 0x00f83cf0u; // S4A3a detour
inline constexpr uint32_t kFleetFindPathAlt        = 0x00f847b0u; // S4A3b detour
inline constexpr uint32_t kAiFleetStableSort       = 0x00d40030u; // S4A4a detour
inline constexpr uint32_t kAiFleetInsertSort       = 0x00d3ff30u; // S4A4b detour
inline constexpr uint32_t kPlanetGetAvailJobSlots  = 0x00f03f80u; // S4A5a detour
inline constexpr uint32_t kNPlanetJobsAvailPass    = 0x00c44b70u; // S4A5b detour
inline constexpr uint32_t kSumCountryLoopPatch     = 0x017d25c0u; // S4A5c 29B patch inside 0x017d17c0
inline constexpr uint32_t kTriggerEvaluate         = 0x003dc8a0u; // S4A6a detour
inline constexpr uint32_t kAndTriggerEvalImpl      = 0x003de720u; // S4A6b detour
inline constexpr uint32_t kOrTriggerEvalImpl       = 0x01afbe50u; // S4A6c detour
inline constexpr uint32_t kTriggerMgrValidate      = 0x003dba80u; // S4A6d UAF-guard detour (CTriggerManager::ValidateAllTriggers)

// Audited internal Stellaris helpers (called directly, NEVER hooked)
inline constexpr uint32_t kPrivRingPop             = 0x01d06060u;
inline constexpr uint32_t kSharedRingPop           = 0x0016de90u;
inline constexpr uint32_t kWakeWorkers             = 0x01d062a0u;
inline constexpr uint32_t kSleepSlotWait           = 0x01d061e0u;
inline constexpr uint32_t kTimerSampleNow          = 0x00172ba0u;
inline constexpr uint32_t kTimerAccumDestroy       = 0x01d04340u;

inline constexpr uint32_t kCountryCanEnterSys      = 0x00824380u;
inline constexpr uint32_t kAiSafePathPassPred      = 0x00cbac60u;
inline constexpr uint32_t kAiSafePathEdgeCost      = 0x00cbacd0u;
inline constexpr uint32_t kPdxPtrArrayInsert       = 0x00298930u;

inline constexpr uint32_t kFleetHyperlaneAllowed   = 0x00f81960u;
inline constexpr uint32_t kFleetPassPredStd        = 0x00f8a370u;
inline constexpr uint32_t kFleetPassPredAlt        = 0x00f8a420u;
inline constexpr uint32_t kFleetEdgeCost           = 0x00f8a220u;
inline constexpr uint32_t kFleetPathEmitList       = 0x00f89740u;
inline constexpr uint32_t kCountryHazardCheck      = 0x00824270u;

inline constexpr uint32_t kCalcSystemDistance      = 0x00769020u;

inline constexpr uint32_t kTriggerCheckScope       = 0x003dcfe0u;
inline constexpr uint32_t kScriptedTriggerEvalImpl = 0x01b02060u;
inline constexpr uint32_t kNorTriggerEvalImpl      = 0x01afc550u;
inline constexpr uint32_t kNandTriggerEvalImpl     = 0x01afcb70u;
inline constexpr uint32_t kAlwaysTriggerEvalImpl   = 0x01b02a00u;
inline constexpr uint32_t kIsCountryTypeEvalImpl   = 0x01b400a0u;
inline constexpr uint32_t kPrereqListVtRva         = 0x02560cb8u;
inline constexpr uint32_t kPrereqOrListVtRva       = 0x02560ce8u;
inline constexpr uint32_t kPrereqTechVtRva         = 0x025acca8u;
// Pure read-only leaf function CEventTarget::IsValidChain (0x003e7a40..0x003e7d9d; no .pdata, 0 locks/allocs).
inline constexpr uint32_t kEventTargetChainCheckLo = 0x003e7a40u;
inline constexpr uint32_t kEventTargetChainCheckHi = 0x003e7da0u;

// Audited Stellaris globals
inline constexpr uint32_t kGameStatePtr            = 0x03359b98u;
inline constexpr uint32_t kGalObjPoolPtr           = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr           = 0x03359b80u;
inline constexpr uint32_t kBypassPoolPtr           = 0x0335a228u;
inline constexpr uint32_t kNullBypassPtr           = 0x03359050u;
inline constexpr uint32_t kCountryPoolPtr          = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtr          = 0x03358118u;
inline constexpr uint32_t kMegaPoolPtr             = 0x0335a1f0u;
inline constexpr uint32_t kNullMegaPtr             = 0x03358f30u;
inline constexpr uint32_t kNullRelationPtr         = 0x03358a20u;
inline constexpr uint32_t kNullCountryDiploPtr     = 0x03358458u;
inline constexpr uint32_t kNullCountryTechPtr      = 0x03358d80u;
inline constexpr uint32_t kStarbasePoolPtr         = 0x0335a338u;
inline constexpr uint32_t kNullStarbasePtr         = 0x03357f10u;
inline constexpr uint32_t kModDefsTablePtr         = 0x02a42d50u;
inline constexpr uint32_t kInParallelUpdateAiFlag  = 0x02a359c0u;
inline constexpr uint32_t kGlobalAiOpinionCache    = 0x0339a030u;
inline constexpr uint32_t kAiGenCounter            = 0x0339a53cu;
inline constexpr uint32_t kFleetStarbaseCostGlobal = 0x03396e88u;
inline constexpr uint32_t kScriptProfilerFlag      = 0x0339b42bu;

// Audited struct offsets
inline constexpr size_t   kGameStateSubtickOff     = 0x0008u;
inline constexpr size_t   kGameStateDateTicksOff   = 0x00c0u;
inline constexpr size_t   kGameStateDateDaysOff    = 0x00c4u;

inline constexpr size_t   kPoolSlotsOff            = 0x0018u;
inline constexpr size_t   kPoolCapOff              = 0x0020u;
inline constexpr size_t   kPoolMaxIdOff            = 0x0024u;

inline constexpr size_t   kWorkerPoolPtrOff        = 0x0000u;
inline constexpr size_t   kWorkerStateByteOff      = 0x0013u;
inline constexpr size_t   kWorkerSleepFlagOff      = 0x0015u;
inline constexpr size_t   kWorkerIndexOff          = 0x0048u;
inline constexpr size_t   kWorkerPrioOff           = 0x004cu;
inline constexpr size_t   kWorkerTimerCtrOff       = 0x0058u;
inline constexpr size_t   kWorkerPrivRingOff       = 0x0100u;
inline constexpr size_t   kRingWriteIdxOff         = 0x0000u;
inline constexpr size_t   kRingReadIdxOff          = 0x0040u;

inline constexpr size_t   kSqSleepSlotsPtrOff      = 0x0000u;
inline constexpr size_t   kSqSleepSlotStride       = 0x00a0u;
inline constexpr size_t   kSqPendingGroupsOff      = 0x0080u;
inline constexpr size_t   kSqActiveSearchersOff    = 0x00c0u;
inline constexpr size_t   kSqSharedContPtrOff      = 0x02d8u;
inline constexpr size_t   kSharedContRingOff       = 0x0080u;

inline constexpr size_t   kGalObjHandleOff         = 0x0008u;
inline constexpr size_t   kGalObjCtrlCountryOff    = 0x006cu;
inline constexpr size_t   kGalObjHyperDataOff      = 0x0650u;
inline constexpr size_t   kGalObjHyperCntOff       = 0x065cu;
inline constexpr size_t   kGalObjBpDataOff         = 0x0670u;
inline constexpr size_t   kGalObjBpCntOff          = 0x067cu;
inline constexpr size_t   kGalObjStarbaseHandleOff = 0x12f8u;
inline constexpr size_t   kGalObjOwnerCountryOff   = 0x1598u;
inline constexpr size_t   kHyperlaneStride         = 0x0020u;
inline constexpr size_t   kHyperlaneTargetOff      = 0x0008u;

inline constexpr size_t   kBypassHandleOff         = 0x0008u;
inline constexpr size_t   kBypassSys18Off          = 0x0018u;
inline constexpr size_t   kBypassConnDataOff       = 0x0040u;
inline constexpr size_t   kBypassConnCntOff        = 0x004cu;
inline constexpr size_t   kBypassTypePtrOff        = 0x0050u;
inline constexpr size_t   kBypassOwnerTypeOff      = 0x0060u;
inline constexpr size_t   kBypassOwnerHandleOff    = 0x0064u;
inline constexpr size_t   kBypassActiveOff         = 0x0068u;
inline constexpr size_t   kBypassCtrlCountryOff    = 0x006cu;
inline constexpr size_t   kBypassSystemOff         = 0x0078u;
inline constexpr size_t   kBpTypePrereqDataOff     = 0x0090u;
inline constexpr size_t   kBpTypePrereqCntOff      = 0x009cu;
inline constexpr size_t   kBpTypeTrig2StructOff    = 0x0160u;
inline constexpr size_t   kBpTypeTrig2CntOff       = 0x01ecu;
inline constexpr size_t   kBpTypeTrig1StructOff    = 0x0238u;
inline constexpr size_t   kBpTypeTrig1CntOff       = 0x02c4u;
inline constexpr size_t   kBpTypeWindupOff         = 0x0640u;
inline constexpr size_t   kBpTypeWinddownOff       = 0x0644u;
inline constexpr size_t   kBpTypeEnabledOff        = 0x0664u;
inline constexpr size_t   kBpTypeReqExploredOff    = 0x0667u;
inline constexpr size_t   kBpTypeChkUsableOff      = 0x0669u;
inline constexpr size_t   kBpTypeCheckAccessOff    = 0x066au;
inline constexpr size_t   kBpTypeCheckHostileOff   = 0x066bu;

inline constexpr size_t   kMegaHandleOff           = 0x0008u;
inline constexpr size_t   kMegaOwnerCountryOff     = 0x01d0u;

inline constexpr size_t   kCountryValidIfaceOff    = 0x0018u;
inline constexpr size_t   kCountryHandleOff        = 0x0020u;
inline constexpr size_t   kCountryBpCacheDataOff   = 0x01d0u;
inline constexpr size_t   kCountryBpCacheCntOff    = 0x01dcu;
inline constexpr size_t   kCountryAccessDataOff    = 0x0200u;
inline constexpr size_t   kCountryAccessCntOff     = 0x020cu;
inline constexpr size_t   kCountryHostileDataOff   = 0x0218u;
inline constexpr size_t   kCountryHostileCntOff    = 0x0224u;
inline constexpr size_t   kCountryTechVecPtrOff    = 0x1ac0u;
inline constexpr size_t   kCountryTechVecCntOff    = 0x1accu;
inline constexpr size_t   kCountryTechMapCntOff    = 0x1ae4u;
inline constexpr size_t   kCountryTechSumOff       = 0x1c30u;
inline constexpr size_t   kCountryTypePtrOff       = 0x2f28u;
inline constexpr size_t   kCountryTypeFlagsOff     = 0x0080u;
inline constexpr size_t   kCountryDiploObjOff      = 0x2f50u;
inline constexpr size_t   kCountryTechObjOff       = 0x2f58u;
inline constexpr size_t   kCountryUsableBpPtrOff   = 0x38f0u;
inline constexpr size_t   kCountryUsableBpCntOff   = 0x38fcu;
inline constexpr size_t   kCountryExpBpPtrOff      = 0x3908u;
inline constexpr size_t   kCountryExpBpCntOff      = 0x3914u;

inline constexpr size_t   kDiploMgrRelMapOff       = 0x3040u;
inline constexpr size_t   kRelMapValsOff           = 0x0018u;
inline constexpr size_t   kRelMapKeysOff           = 0x0060u;
inline constexpr size_t   kRelMapCntOff            = 0x006cu;
inline constexpr size_t   kRelTruceOff             = 0x00f4u;
inline constexpr size_t   kRelFlagsOff             = 0x0120u;

inline constexpr size_t   kStarbaseHandleOff       = 0x0020u;
inline constexpr size_t   kStarbaseValidIfaceOff   = 0x0018u;

inline constexpr size_t   kFleetCoordStateOff      = 0x0690u;
inline constexpr size_t   kFleetSysHandleNormOff   = 0x05a8u;
inline constexpr size_t   kFleetSysHandleAltOff    = 0x05e0u;

inline constexpr size_t   kPlanetModContOff        = 0x0170u;
inline constexpr size_t   kPlanetPopScaleIntOff    = 0x1148u;
inline constexpr size_t   kPlanetPopScaleFixOff    = 0x1140u;
inline constexpr size_t   kJobModId2Off            = 0x0080u;
inline constexpr size_t   kJobModId0Off            = 0x0084u;
inline constexpr size_t   kJobModId1Off            = 0x0088u;
inline constexpr size_t   kJobActiveFlagOff        = 0x0960u;

inline constexpr size_t   kModIdsPtrOff            = 0x0010u;
inline constexpr size_t   kModCountOff             = 0x001cu;
inline constexpr size_t   kModValsPtrOff           = 0x0038u;
inline constexpr size_t   kModDefStride            = 0x00b0u;
inline constexpr size_t   kModDefFlagsOff          = 0x00a8u;

inline constexpr size_t   kTrigFlagByteOff         = 0x0008u;
inline constexpr size_t   kTrigExtraScopeOff       = 0x0030u;
inline constexpr size_t   kTrigTokenIdOff          = 0x0038u;
inline constexpr size_t   kTrigChildrenDataOff     = 0x0080u;
inline constexpr size_t   kTrigChildrenCntOff      = 0x008cu;
inline constexpr size_t   kTrigScriptedInnerOff    = 0x00d0u;
inline constexpr size_t   kTrigScriptedExpectOff   = 0x00e0u;
inline constexpr size_t   kTrigScriptedModeOff     = 0x00e8u;
inline constexpr size_t   kScopeTypeMaskOff        = 0x0008u;

// CTriggerManager::m_ResolvedTriggers Robin-Hood flat hash set offsets (verified in 0x003dba80..0x003dbaea)
inline constexpr size_t   kTrigMgrResolvedDataOff  = 0x0010u; // buckets*
inline constexpr size_t   kTrigMgrResolvedMaskOff  = 0x001cu; // int32_t mask
inline constexpr size_t   kTrigMgrResolvedExtraOff = 0x0020u; // uint8_t max_probe_extra
inline constexpr size_t   kTrigMgrBucketStride     = 0x0010u; // 16-byte bucket
inline constexpr size_t   kTrigMgrBucketActiveOff  = 0x0004u; // uint8_t probe_dist (0=empty, 0xFF=sentinel)
inline constexpr size_t   kTrigMgrBucketPtrOff     = 0x0008u; // CTrigger*

inline constexpr int64_t  kFixedPointOne           = 100000LL;  // 0x186a0
inline constexpr int64_t  kUnreachableCost         = -100000LL; // 0xfffffffffffe7960

} // namespace s4_ai_rva

// Exact 32-byte path node layout directly compatible with Stellaris 0x00f89740
struct S4AiPathNode32 {
    void*           sys_ptr;    // +0x00 CGalacticObject*
    S4AiPathNode32* parent;     // +0x08 parent node in path tree
    int64_t         g_cost;     // +0x10 accumulated path cost
    int32_t         is_bypass;  // +0x18 0 = hyperlane/start, 1 = bypass
    uint32_t        hops;       // +0x1c O(1) hop count for exact tie-break (unread by 0x00f89740)
};
static_assert(sizeof(S4AiPathNode32) == 32, "S4AiPathNode32 must be 32 bytes");

struct S4AiHeapEntry {
    int64_t cost;
    int32_t idx;
    int32_t pad;
};
static_assert(sizeof(S4AiHeapEntry) == 16, "S4AiHeapEntry must be 16 bytes");

struct S4AiVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S4AiStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    bool     has_avx2                  = false;
    uint32_t verify_every              = 0;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;
    uint32_t trig_vtables_indexed      = 0;
    uint32_t trig_vtables_and          = 0;
    uint32_t trig_vtables_or           = 0;
    uint32_t trig_vtables_scripted     = 0;
    uint32_t trig_vtables_leaf         = 0;

    // S4A1: WorkerPopOrWait Sentinel Spin-Backoff
    uint64_t sentinel_calls            = 0;
    uint64_t sentinel_fast_pops        = 0;
    uint64_t sentinel_spin_waits       = 0;
    uint64_t sentinel_spin_catches     = 0;
    uint64_t sentinel_sleeps           = 0;

    // S4A2: AI Safe Path + Bypass Cache
    uint64_t safepath_calls            = 0;
    uint64_t safepath_cache_hits       = 0;
    uint64_t safepath_resumed          = 0;
    uint64_t safepath_fresh            = 0;
    uint64_t safepath_fallbacks        = 0;
    uint64_t bypass_canuse_calls       = 0;
    uint64_t bypass_canuse_hits        = 0;
    uint64_t bypass_canuse_cross_hits  = 0;
    uint64_t bypass_canuse_scope_hits  = 0;

    // S4A3: Fleet Pathfinding (Std + Alt)
    uint64_t fleetpath_calls           = 0;
    uint64_t fleetpath_cache_hits      = 0;
    uint64_t fleetpath_resumed         = 0;
    uint64_t fleetpath_fresh           = 0;
    uint64_t fleetpath_fallbacks       = 0;

    // S4A4: AI Fleet Sort Precompute
    uint64_t fleetsort_calls           = 0;
    uint64_t fleetsort_items           = 0;
    uint64_t fleetsort_dist_evals      = 0;
    uint64_t fleetsort_dist_deduped    = 0;

    // S4A5: Planet Available Job Slots + SumCountry Zero-Skip
    uint64_t jobslots_calls            = 0;
    uint64_t jobslots_hash_hits        = 0;
    uint64_t jobslots_hash_builds      = 0;
    uint64_t jobslots_scan_fast        = 0;
    uint64_t jobslots_invalid          = 0;
    uint64_t avail_passes              = 0;

    // S4A6: CTrigger Devirtualizer
    uint64_t trig_eval_calls           = 0;
    uint64_t trig_and_calls            = 0;
    uint64_t trig_or_calls             = 0;
    uint64_t trig_nodes_fast           = 0;
    uint64_t trig_table_misses         = 0;
    uint64_t trig_scope_fallbacks      = 0;

    // Live Shadow Verifier (MTS_S4_AI_VERIFY)
    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Algorithms (shared directly with test_s4_ai.cpp)
// ============================================================================

bool s4_ai_cpu_supports_avx2() noexcept;

// S4A5: Exact Stellaris CFixedPoint multiply matching 0x00f04007..0x00f04164 bit-for-bit.
int64_t s4_ai_fixed_mul_exact(int64_t a, int64_t b) noexcept;

// S4A5: Single-pass 3-ID AVX2/scalar modifier lookup (exact match to 3x 0x002d4bc0).
void s4_ai_mod_lookup_3id(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id0,
    int32_t        id1,
    int32_t        id2,
    int64_t        out_vals[3],
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept;

// S4A5: Per-planet open-addressed modifier cache (power-of-2 size, open addressing).
struct S4AiPlanetModCache {
    static constexpr uint32_t kTableSize = 1024u;
    static constexpr uint32_t kTableMask = kTableSize - 1u;
    static constexpr int32_t  kEmptyKey  = INT32_MIN;

    uint64_t       pass_gen  = 0;
    const void*    planet    = nullptr;
    const int32_t* ids_ptr   = nullptr;
    int32_t        ids_count = 0;
    bool           overflow  = false;
    int32_t        keys[kTableSize];
    int64_t        vals[kTableSize];

    void build(uint64_t gen, const void* planet_ptr,
               const int32_t* ids, const int64_t* vals_stride16_qwords,
               int32_t count, const uint8_t* mod_defs_base) noexcept;
    int64_t lookup(int32_t mod_id) const noexcept;
};

// S4A2/S4A3: Exact vanilla binary min-heap operations (matching 0x00cbd700..0x00cbd7f5
// and 0x00cbda90..0x00cbdae5 down to equal-cost child tie choice!).
struct S4AiMinHeap {
    S4AiHeapEntry* data     = nullptr;
    int16_t*       pos_map  = nullptr; // indexed by node_idx
    int32_t        size     = 0;
    int32_t        cap      = 0;

    void    push(int32_t node_idx, int64_t cost) noexcept;
    void    decrease_key(int32_t node_idx, int64_t new_cost) noexcept;
    int32_t pop_min() noexcept;
};

// S4A2/S4A3: Pure synthetic resumable Dijkstra harness for bit-exact unit testing
// (verifies fresh vs resumable with zero-cost bypasses, impassable nodes, and hop tie-breaks).
struct S4AiTestGraph {
    struct Edge {
        int32_t to;
        int64_t cost;
        bool    is_bypass;
        bool    edge_allowed;
    };
    int32_t              num_nodes = 0;
    const Edge* const*   adj       = nullptr;
    const int32_t*       deg       = nullptr;
    const uint8_t*       impassable = nullptr; // 1 => vertex predicate returns 2
};

struct S4AiTestDijkstraResult {
    int64_t cost      = s4_ai_rva::kUnreachableCost;
    int32_t path_len  = 0;
    int32_t path[64]  = {};
    uint8_t bypass[64] = {};
};

bool s4_ai_run_resumable_dijkstra_selftest(uint32_t seed, uint32_t trials);

// S4A4: Exact distance-key precompute + stable sort matching 0x00d40030 / 0x00d3ff30.
using S4AiDistKeyFn = int64_t (*)(void* item, void* user_ctx);
void s4_ai_stable_sort_by_key(
    void**        first,
    void**        last,
    S4AiDistKeyFn key_fn,
    void*         user_ctx);

// S4A6: Pure machine-code decoder for CTrigger::GetAllowedScopeMask (vt[+0x70]) constant stubs.
bool s4_ai_decode_scope_mask_stub(const uint8_t* code, size_t max_len, uint64_t* out_mask) noexcept;

// S4A6: Direct self-test of iterative trigger AST evaluator including CScopeTrigger
// non-virtual base-class calls (0x01aff860 -> 0x003dc8a0), AND/OR short-circuit, Scripted bool.
bool s4_ai_run_trigger_dispatch_selftest();

// S4A5c: Expose exact 29-byte expected & patched sequences for PE64 verification tests.
void s4_ai_get_sum_country_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len) noexcept;

// S4A2b: Multi-country cross-phase self-validating CBypass::CanCountryUse cache.
enum : uint8_t {
    kBpCacheEmpty           = 0u,
    kBpCacheModeAiEpoch     = 1u, // in_ai == true (UpdateAI frozen epoch)
    kBpCacheModeCrossPhase  = 2u, // in_ai == false, pure bypass + full bp/country/diplo state stamp
    kBpCacheModeSearchScope = 3u, // inside FleetFindPath / AiFindSafePath (even scripted bypasses)
};

struct alignas(64) S4AiBypassCacheEntry {
    const void* bp           = nullptr;
    const void* country      = nullptr;
    uint64_t    epoch        = 0;
    uint64_t    bp_sig0      = 0;
    uint64_t    bp_sig1      = 0;
    uint64_t    country_sig  = 0;
    uint64_t    diplo_sig    = 0;
    uint8_t     val          = 0;
    uint8_t     mode         = kBpCacheEmpty;
    uint8_t     pad[6]       = {};
};
static_assert(sizeof(S4AiBypassCacheEntry) == 64, "S4AiBypassCacheEntry must be 64 bytes");

struct S4AiBypassTypePuritySlot {
    const void* bp_type = nullptr;
    uint8_t     state   = 0; // 0=unknown, 1=scripted, 2=pure
};

struct S4AiBypassCache {
    static constexpr uint32_t kTableSize      = 16384u; // 16K * 64B = 1 MB per active thread
    static constexpr uint32_t kTableMask      = kTableSize - 1u;
    static constexpr uint32_t kMaxProbe       = 8u;
    static constexpr uint32_t kTypePurityCap  = 64u;

    S4AiBypassCacheEntry*   entries    = nullptr;
    uint32_t                evict_rr   = 0u;
    uint32_t                type_rr    = 0u;
    S4AiBypassTypePuritySlot type_cache[kTypePurityCap]{};

    static inline uint32_t hash_key(const void* bp, const void* country) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(bp) * 0x9E3779B97F4A7C15ULL;
        x ^= reinterpret_cast<uintptr_t>(country) * 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        return static_cast<uint32_t>(x) & kTableMask;
    }

    bool init_heap() noexcept;
    void free_heap() noexcept;
    void clear() noexcept;
};

struct S4AiBypassEnv {
    uint32_t       date_days             = 0;
    uint32_t       date_ticks            = 0;
    const uint8_t* gal_pool              = nullptr;
    const uint8_t* null_gal              = nullptr;
    const uint8_t* country_pool          = nullptr;
    const uint8_t* null_country          = nullptr;
    const uint8_t* mega_pool             = nullptr;
    const uint8_t* null_mega             = nullptr;
    const uint8_t* null_relation         = nullptr;
    const uint8_t* null_diplo_obj        = nullptr;
    bool           use_trig_table        = true;
    bool           allow_mock_tech_prereq = false;
};

using S4AiBypassOrigFn = uint8_t (__fastcall*)(const void* bp, const void* country);

uint8_t s4_ai_bypass_can_use_eval(
    const void*           bp,
    const void*           country,
    S4AiBypassCache&      cache,
    const S4AiBypassEnv&  env,
    bool                  in_ai,
    uint64_t              ai_epoch,
    uint32_t              search_depth,
    uint64_t              search_epoch,
    S4AiBypassOrigFn      orig_fn,
    uint64_t*             out_total_calls = nullptr,
    uint64_t*             out_total_hits  = nullptr,
    uint64_t*             out_cross_hits  = nullptr,
    uint64_t*             out_scope_hits  = nullptr) noexcept;

// S4A3: Fleet-pointer key relaxation predicate matching 0x00f81960/0x00f8a220/0x00f8a370/0x00f8a420.
uint64_t s4_ai_fleet_effective_key(uint8_t variant, const uint64_t ctx_words[4]) noexcept;

// Verify-table & stats accessors
size_t            get_s4_ai_verify_table(const S4AiVerifyEntry** out_entries);
S4AiStatsSnapshot get_opt_s4_ai_stats();

// Standard Stage 4 MtModule Entry Points (pre-wired in mt_module.h / dllmain.cpp)
OptModuleResult init_opt_s4_ai(const MtContext& ctx);
void            shutdown_opt_s4_ai(bool process_terminating);
void            append_opt_s4_ai_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
