#pragma once

#include "mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <windows.h>

namespace mts {
namespace s7m {

// ============================================================================
// Stage 7A MonthlyUpdate Slice 3 (S7M5):
//   2-Stage Deterministic Inspector-Commit Parallel Precomputation for
//   CColonyManager::MonthlyUpdate (0x00f6f850 / 0x00f70545 / 0x00eeb840)
//   + OCC-Memoized CalcPopEthicAttractionWeights (0x007492a0)
//   + PRNG-Exact Zero-Rate Demographic Fast Gates
//     (Migration 0x00ee38e0, PopGrowth 0x00ee8070,
//      PopAssembly 0x00ee8ac0, PopDecline 0x00ee8f40)
//
// Audited against Stellaris Corona Borealis v4.6.2 (9281),
//   TimeDateStamp = 0x6b12a621, ImageBase = 0x140000000.
//
// Seven surgical, 100.000% bit-exact detours (all clean .pdata BeginAddress
// function prologues, ZERO collisions with Stages 3A-6 and sibling Stage 7A
// slices):
//   - S7M5a (0x00f6f850): CColonyManager::MonthlyUpdate
//       Scopes the monthly colony manager batch and marks Stage-1 pending so
//       Stage 1 fires immediately after the engine's parallel pre-pass
//       (0x00f6fcd0) finishes populating SColonyMonthlyScratch[0..N-1] and
//       right as the serial commit loop (0x00f70510 / .pdata chunk 0x00f70545)
//       begins.
//   - S7M5b (0x00eeb840): CColony::MonthlyUpdateSerial
//       * Stage 1 (Parallel Read-Only Inspector Batch on 1st active colony):
//           Snapshots the ordered active CColony* list [0..N-1] and dispatches
//           dynamic atomic work-stealing chunks across a topology-aware
//           Clausewitz-TLS-initialized worker pool to compute per-colony OCC
//           fingerprints, zero-rate scratch masks, and pre-warmed read-only
//           ethic attraction weights (0x007492a0) for active demographic
//           colonies and migration targets.
//       * Stage 2 (Main-Thread Exact-Order Commit + OCC Guard):
//           Executes 0x00eeb840 on the Main Thread in 100% exact Vanilla order
//           0..N-1 (preserving MidTickRender cadence every 20 colonies, exact
//           GlobalRNG draw sequence, entity pool handle allocation order, and
//           OnAction event firing order). Any cross-colony or country mutation
//           caused by an earlier colony's Migration or OnAction script changes
//           the live S7ColonyOccFingerprint and triggers automatic OCC cache
//           invalidation + exact recomputation.
//   - S7M5c (0x00ee38e0): CColony::UpdateMigration
//       O(1) zero-RFO fast skip when migration entry count [colony + 0xf8c] == 0
//       (0 GlobalRNG draws in Vanilla and fast path).
//   - S7M5d (0x00ee8070): CColony::UpdatePopGrowth
//       PRNG-exact zero-rate fast gate: Vanilla draws GlobalRNG (0x01c3e010 @
//       0x00ee8109, line 0x18d0) UNCONDITIONALLY before checking growth entries
//       and constructs/destroys 3 stack CEventScopes (0x4e0 frame). When debug
//       logging ([tracker + 0x38] & 1) is off and all scratch growth entries
//       have grown_fp <= 0, draws GlobalRNG(kColonyCppStr, 0x18d0) once and
//       returns 0 immediately.
//   - S7M5e (0x00ee8ac0): CColony::UpdatePopAssembly
//       O(1) zero-rate fast gate when scratch.species_h == -1 ([+0x30]) or
//       scratch.assembled_pops == 0 ([+0x34]), which precede GlobalRNG @
//       0x00ee8b5d in Vanilla (0 GlobalRNG draws, skips 0x4e0 frame).
//   - S7M5f (0x00ee8f40): CColony::UpdatePopDecline
//       PRNG-exact zero-rate fast gate: Vanilla draws GlobalRNG (0x01c3e010 @
//       0x00ee8f71, line 0x191e) UNCONDITIONALLY and constructs/destroys 3
//       stack CEventScopes (0x568 frame) even on peaceful colonies with zero
//       decline. When all scratch decline entries have decline_fp <= 0 or
//       int32_t(decline_fp / 100000) <= 0, draws GlobalRNG(kColonyCppStr,
//       0x191e) once and returns 0 immediately.
//   - S7M5g (0x007492a0): CPopGroup::CalcEthicAttractionWeights
//       64-shard 16-way set-associative SRWLOCK OCC cache (< 208 KB, L2-resident)
//       keyed by (S7PopGroupEthicKey, S7ColonyOccFingerprint) serving both
//       intra-colony and cross-phase/Stage-2 hits in ~25 ns, paired with a
//       single-pass owner-country-hoisted + zero-ethic-skipped exact evaluator
//       on cache misses.
//
// Environment toggles:
//   MTS_OPT_S7_MONTHLY=1          (master switch, default 0 -> pass-through when unset)
//   MTS_OPT_S7_MONTHLY_COLONY=1   (S7M5 slice switch, default = master; alias MTS_OPT_S7M_COLONY)
//   MTS_OPT_S7M_COLONY_STAGE1=1   (Stage-1 parallel precompute batch, default 1)
//   MTS_OPT_S7M_COLONY_GATES=1    (Zero-rate PRNG-exact fast gates, default 1)
//   MTS_OPT_S7M_COLONY_ETHIC=1    (0x007492a0 OCC memoization + fast eval, default 1)
//   MTS_OPT_S7M_COLONY_THREADS=N  (0 = auto topology-aware worker count)
//   MTS_S7_MONTHLY_VERIFY=0|1|N   (live bit-exact shadow verification against orig_*)
// ============================================================================

namespace colony_rva {

// Hooked .pdata function entry RVAs (7 clean prologues)
inline constexpr uint32_t kColonyMgrMonthly            = 0x00f6f850u; // S7M5a
inline constexpr uint32_t kColonyMonthlySerial         = 0x00eeb840u; // S7M5b
inline constexpr uint32_t kColonyMigration             = 0x00ee38e0u; // S7M5c
inline constexpr uint32_t kColonyPopGrowth             = 0x00ee8070u; // S7M5d
inline constexpr uint32_t kColonyPopAssembly           = 0x00ee8ac0u; // S7M5e
inline constexpr uint32_t kColonyPopDecline            = 0x00ee8f40u; // S7M5f
inline constexpr uint32_t kCalcPopEthicWeights         = 0x007492a0u; // S7M5g

// Audited companion RVAs (inspected & covered via S7M5b / S7M5g, NEVER directly hooked)
inline constexpr uint32_t kColonyMonthlyLoopChunk      = 0x00f70545u; // chained .pdata loop body inside 0x00f70510
inline constexpr uint32_t kCalcSingleEthicWeight       = 0x007491b0u; // single-caller helper inside 0x007492a0

// Audited internal Stellaris helpers (called directly, NEVER hooked by S7M5)
inline constexpr uint32_t kGetPopGroupOwnerCountry     = 0x0073cfa0u;
inline constexpr uint32_t kEthicCalcPopAttraction      = 0x00492290u; // chains cleanly if hooked by S7M2b
inline constexpr uint32_t kEthicCalcCountryAttraction  = 0x00492ac0u;
inline constexpr uint32_t kEthicApplyPopModifiers      = 0x004936d0u;
inline constexpr uint32_t kPdxArrayI64PushBack         = 0x006a2570u;
inline constexpr uint32_t kPlanetGetCoordObj           = 0x00deb860u;
inline constexpr uint32_t kGlobalRngDraw               = 0x01c3e010u;
inline constexpr uint32_t kDebugTrackerGetter          = 0x01d0b8e0u;
inline constexpr uint32_t kDebugTrackerTlsSlotGetter   = 0x01d0aac0u;

// Audited Stellaris v4.6.2 globals
inline constexpr uint32_t kColonyCppFileStr            = 0x025cf770u; // "...\\colony.cpp" passed to 0x01c3e010
inline constexpr uint32_t kColonyMonthlyScratchPtr     = 0x02a36b38u; // SColonyMonthlyScratch* (0x78B stride)
inline constexpr uint32_t kColonyMonthlyScratchCnt     = 0x02a36b44u; // int32_t count matching colony_mgr->size
inline constexpr uint32_t kParallelForGuardFlag        = 0x02a42688u; // uint8_t g_bRandomForbidden / g_bInParallelBlock
inline constexpr uint32_t kPeTlsIndex                  = 0x0334f560u; // uint32_t dynamic PE .tls slot index
inline constexpr uint32_t kEthicDatabasePtr            = 0x03357ac8u; // CEthicDatabase* (+0x58 data, +0x64 size)
inline constexpr uint32_t kNullCountryPtr              = 0x03358118u;
inline constexpr uint32_t kNullPopGroupPtr             = 0x03358888u;
inline constexpr uint32_t kModNodeManagerPtr           = 0x03359b78u;
inline constexpr uint32_t kNullColonyPtr               = 0x03359b88u;
inline constexpr uint32_t kGameStatePtr                = 0x03359b98u;
inline constexpr uint32_t kPopGroupPoolPtr             = 0x0335a1d0u;
inline constexpr uint32_t kCountryPoolPtr              = 0x0335a1e8u;
inline constexpr uint32_t kColonyPoolPtr               = 0x0335a388u;
inline constexpr uint32_t kGlobalRngCount              = 0x033660d8u; // uint32_t monotonic GlobalRNG counter
inline constexpr uint32_t kEthicMinWeightThreshold     = 0x033973a8u; // int64_t min ethic weight threshold
inline constexpr uint32_t kGlobalAiOpinionCache        = 0x0339a030u; // void* non-null during UpdateAI opinion cache
inline constexpr uint32_t kScriptProfilerFlag          = 0x0339b42bu; // uint8_t non-zero when script_profiler active

// Verified GlobalRNG line constants in colony.cpp
inline constexpr uint32_t kPopGrowthRngLine            = 0x000018d0u; // 0x00ee80fd: mov edx, 0x18d0
inline constexpr uint32_t kPopDeclineRngLine           = 0x0000191eu; // 0x00ee8f65: mov edx, 0x191e

// Verified PE TLS offsets for Clausewitz worker safety
inline constexpr size_t   kPeTlsOpinionInitOff         = 0x10620u;
inline constexpr size_t   kPeTlsOpinionUseGlobOff      = 0x10624u;
inline constexpr size_t   kPeTlsOpinionCachePtrOff     = 0x10628u;

// Verified CEntityPool & CPdxArray offsets
inline constexpr size_t   kPoolSlotsOff                = 0x18u;
inline constexpr size_t   kPoolCapOff                  = 0x20u;
inline constexpr size_t   kPoolMaxIdOff                = 0x24u;

inline constexpr size_t   kPdxArrayDataOff             = 0x08u;
inline constexpr size_t   kPdxArrayCapOff              = 0x10u;
inline constexpr size_t   kPdxArraySizeOff             = 0x14u;

// Verified CGameState offsets
inline constexpr size_t   kGameStateDateTicksOff       = 0x0c0u; // uint32_t
inline constexpr size_t   kGameStateRandSeedC4Off      = 0x0c4u; // uint32_t

// Verified CColonyManager & SColonyMonthlyScratch offsets
inline constexpr size_t   kColonyMgrDataOff            = 0x08u;  // uint32_t* handles
inline constexpr size_t   kColonyMgrCountOff           = 0x14u;  // int32_t
inline constexpr size_t   kColonyScratchStride         = 0x78u;
inline constexpr size_t   kScratchSpeciesArrDataOff    = 0x20u;  // 0x18B stride: [+0x00 species_h, +0x08 grown_fp, +0x10 decline_fp]
inline constexpr size_t   kScratchSpeciesArrCountOff   = 0x2cu;  // int32_t
inline constexpr size_t   kScratchSpeciesEntryStride   = 0x18u;
inline constexpr size_t   kScratchGrownFpOff           = 0x08u;  // int64_t
inline constexpr size_t   kScratchDeclineFpOff         = 0x10u;  // int64_t
inline constexpr size_t   kScratchAssemblySpeciesOff   = 0x30u;  // int32_t (-1 = none)
inline constexpr size_t   kScratchAssemblyCountOff     = 0x34u;  // int32_t (0 = none)

// Verified CColony offsets
inline constexpr size_t   kColonyVtableSubObjOff       = 0x08u;  // [colony + 8] -> vt[1] IsValid()
inline constexpr size_t   kColonyHandleOff             = 0x10u;  // uint32_t
inline constexpr size_t   kColonyPopGroupsDataOff      = 0x20u;  // uint32_t*
inline constexpr size_t   kColonyPopGroupsCountOff     = 0x2cu;  // int32_t
inline constexpr size_t   kColonyBuildingsCountOff     = 0x64u;  // int32_t
inline constexpr size_t   kColonyDistrictsCountOff     = 0x94u;  // int32_t
inline constexpr size_t   kColonyModNodeIdOff          = 0x128u; // int32_t (CModifierNode at +0x120)
inline constexpr size_t   kColonyModNodeDirtyOff       = 0x228u; // uint8_t (0x120 + 0x108)
inline constexpr size_t   kColonyMigrationDataOff      = 0xf80u; // 0x0CB stride: [+0x00 dst_colony_h, +0x04 src_pg_h, +0x08 amount]
inline constexpr size_t   kColonyMigrationCountOff     = 0xf8cu; // int32_t
inline constexpr size_t   kColonyMigrationEntryStride  = 0x0cu;
inline constexpr size_t   kColonyCoordPtrOff           = 0x10f8u;// void* -> 0x00deb860 -> CPlanet*
inline constexpr size_t   kColonyFlagsOff              = 0x1210u;// uint32_t ((flags >> 2) & 1 == skip monthly)

// Verified CPopGroup offsets
inline constexpr size_t   kPopGroupVtableSubObjOff     = 0x08u;
inline constexpr size_t   kPopGroupHandleOff           = 0x10u;  // uint32_t
inline constexpr size_t   kPopGroupModOff              = 0x68u;  // embedded CModifier
inline constexpr size_t   kPopGroupModIdsDataOff       = 0x78u;  // int32_t* (0x68 + 0x10)
inline constexpr size_t   kPopGroupModIdsCountOff      = 0x84u;  // int32_t  (0x68 + 0x1c)
inline constexpr size_t   kPopGroupModValsDataOff      = 0xa0u;  // int64_t* (0x68 + 0x38)
inline constexpr size_t   kPopGroupModNodeDirtyOff     = 0x120u; // uint8_t
inline constexpr size_t   kPopGroupFlagsOff            = 0x188u; // uint16_t (bit 0 = TBK)
inline constexpr size_t   kPopGroupSpeciesHandleOff    = 0x198u; // uint32_t
inline constexpr size_t   kPopGroupCategoryPtrOff      = 0x1a0u; // void*
inline constexpr size_t   kPopGroupColonyHandleOff     = 0x1a8u; // uint32_t
inline constexpr size_t   kPopGroupPopAmountOff        = 0x3d0u; // int32_t
inline constexpr size_t   kPopGroupFactionPtrOff       = 0x530u; // void*
inline constexpr size_t   kPopGroupHappinessOff        = 0x840u; // int64_t

// Verified CCountry offsets
inline constexpr size_t   kCountryVtableSubObjOff      = 0x18u;
inline constexpr size_t   kCountryHandleOff            = 0x20u;  // uint32_t
inline constexpr size_t   kCountryEthosDataOff         = 0x1a30u;// CEthic** (CEthos at +0x1a20)
inline constexpr size_t   kCountryEthosCountOff        = 0x1a3cu;// int32_t
inline constexpr size_t   kCountryColoniesDataOff      = 0x2b80u;// uint32_t*
inline constexpr size_t   kCountryColoniesCountOff     = 0x2b8cu;// int32_t
inline constexpr size_t   kCountryCachedAttrDataOff    = 0x2c58u;// int64_t*
inline constexpr size_t   kCountryCachedAttrCountOff   = 0x2c64u;// int32_t
inline constexpr size_t   kCountryModIdsDataOff        = 0x3680u;// int32_t*
inline constexpr size_t   kCountryModIdsCountOff       = 0x368cu;// int32_t
inline constexpr size_t   kCountryModValsDataOff       = 0x36a8u;// int64_t*

// Verified CEthicDatabase & CEthic offsets
inline constexpr size_t   kEthicDbDataOff              = 0x58u;  // CEthic**
inline constexpr size_t   kEthicDbCountOff             = 0x64u;  // int32_t
inline constexpr size_t   kEthicIndexOff               = 0x08u;  // int32_t
inline constexpr size_t   kEthicPopBaseAttrOff         = 0x4b0u; // int64_t
inline constexpr size_t   kEthicPopModsCountOff        = 0x4ccu; // int32_t
inline constexpr size_t   kEthicCountryBaseAttrOff     = 0x4e8u; // int64_t
inline constexpr size_t   kEthicCountryModsCountOff    = 0x504u; // int32_t

inline constexpr int64_t  kFixedPointOne               = 100000LL;

} // namespace colony_rva

// ============================================================================
// Static Signature Verification Table (for PE64 & Capstone self-tests)
// ============================================================================
struct S7ColonyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s7m_colony_verify_table(const S7ColonyVerifyEntry** out_entries) noexcept;

// ============================================================================
// Multi-Stage Parallel Block Guard (Lessons_Learned Rule #8: outer-only capture)
// ============================================================================
class S7mParallelTrackerGuard {
public:
    explicit S7mParallelTrackerGuard(uint8_t* in_par_flag_ptr) noexcept
        : flag_ptr_(in_par_flag_ptr) {}

    ~S7mParallelTrackerGuard() noexcept {
        exit_stage(true);
    }

    S7mParallelTrackerGuard(const S7mParallelTrackerGuard&) = delete;
    S7mParallelTrackerGuard& operator=(const S7mParallelTrackerGuard&) = delete;

    void enter() noexcept {
        if (!flag_ptr_) return;
        if (!saved_valid_) {
            saved_in_par_ = *flag_ptr_;
            saved_valid_  = true;
        }
        *flag_ptr_ = 1u;
        active_    = true;
    }

    void exit_stage(bool final_stage) noexcept {
        if (!flag_ptr_ || !saved_valid_) return;
        if (final_stage) {
            *flag_ptr_   = saved_in_par_;
            active_      = false;
            saved_valid_ = false;
        }
    }

    bool    is_active() const noexcept { return active_; }
    uint8_t saved_value() const noexcept { return saved_in_par_; }

private:
    uint8_t* flag_ptr_     = nullptr;
    uint8_t  saved_in_par_ = 0u;
    bool     saved_valid_  = false;
    bool     active_       = false;
};

// ============================================================================
// OCC Fingerprint, PopGroup Key & Compact L2-Resident 64-Shard SRWLOCK Cache
// ============================================================================
struct S7ColonyOccFingerprint {
    uint32_t date_ticks           = 0;
    uint32_t colony_handle        = 0;
    uint32_t owner_country_handle = 0;
    uint32_t pop_groups_count     = 0;
    uint64_t colony_state_hash    = 0;
    uint64_t country_state_hash   = 0;

    constexpr bool operator==(const S7ColonyOccFingerprint& o) const noexcept {
        return date_ticks == o.date_ticks &&
               colony_handle == o.colony_handle &&
               owner_country_handle == o.owner_country_handle &&
               pop_groups_count == o.pop_groups_count &&
               colony_state_hash == o.colony_state_hash &&
               country_state_hash == o.country_state_hash;
    }
    constexpr bool operator!=(const S7ColonyOccFingerprint& o) const noexcept {
        return !(*this == o);
    }
};
static_assert(sizeof(S7ColonyOccFingerprint) == 32, "S7ColonyOccFingerprint must be 32 bytes");

struct S7PopGroupEthicKey {
    uint32_t  colony_handle           = 0;
    uint32_t  species_handle          = 0;
    uintptr_t category_ptr            = 0;
    int64_t   happiness               = 0;
    uintptr_t faction_ptr             = 0;
    uint64_t  pop_mod_hash            = 0;
    uint16_t  pop_flags               = 0;
    uint8_t   use_cached_country_attr = 0;
    uint8_t   pad_[5]                 = {};

    constexpr bool operator==(const S7PopGroupEthicKey& o) const noexcept {
        return colony_handle == o.colony_handle &&
               species_handle == o.species_handle &&
               category_ptr == o.category_ptr &&
               happiness == o.happiness &&
               faction_ptr == o.faction_ptr &&
               pop_mod_hash == o.pop_mod_hash &&
               pop_flags == o.pop_flags &&
               use_cached_country_attr == o.use_cached_country_attr;
    }
};
static_assert(sizeof(S7PopGroupEthicKey) == 48, "S7PopGroupEthicKey must be 48 bytes");

// Compact sparse representation: out of 25 CEthics in Stellaris (or up to 255 in mods),
// only the ~8 regular pop ethics have non-zero weight; all 17 fanatic/absolute/gestalt
// entries are 0. Keeps the entire 1,024-entry 64-shard cache <= 208 KB (L2-resident!).
struct S7SparseEthicWeights {
    static constexpr uint32_t kMaxInlineNonZero = 12u;
    static constexpr uint32_t kMaxSupportedEthics = 255u;

    uint16_t ethics_count               = 0;
    uint8_t  nz_count                   = 0;
    uint8_t  overflow                   = 0; // 1 if >12 non-zero weights or >255 ethics
    uint8_t  nz_idx[kMaxInlineNonZero]  = {};
    int64_t  nz_val[kMaxInlineNonZero]  = {};
    int64_t  total_weight               = 0;

    static S7SparseEthicWeights pack(const int64_t* weights, int32_t count, int64_t total) noexcept;
    void unpack_to(int64_t* out_weights) const noexcept;
};
static_assert(sizeof(S7SparseEthicWeights) == 120, "S7SparseEthicWeights must be 120 bytes");

class S7EthicWeightsCache {
public:
    static constexpr uint32_t kNumShards   = 64u;
    static constexpr uint32_t kWaysPerShard = 16u;

    S7EthicWeightsCache() noexcept = default;

    void reset() noexcept;

    bool lookup(
        const S7PopGroupEthicKey&     key,
        const S7ColonyOccFingerprint& live_fp,
        S7SparseEthicWeights*         out_weights,
        bool*                         out_occ_invalidated) const noexcept;

    void publish(
        const S7PopGroupEthicKey&     key,
        const S7ColonyOccFingerprint& live_fp,
        const S7SparseEthicWeights&   weights) noexcept;

private:
    struct WaySlot {
        bool                   occupied = false;
        uint8_t                pad_[7]  = {};
        S7PopGroupEthicKey     key{};
        S7ColonyOccFingerprint occ_fp{};
        S7SparseEthicWeights   weights{};
    };

#pragma warning(push)
#pragma warning(disable: 4324)
    struct alignas(64) Shard {
        mutable SRWLOCK lock = SRWLOCK_INIT;
        uint32_t        hand = 0;
        WaySlot         ways[kWaysPerShard]{};
    };
#pragma warning(pop)

    static uint32_t shard_index(const S7PopGroupEthicKey& key) noexcept;

    Shard shards_[kNumShards]{};
};

// Zero-rate inspection bitmask flags for a single colony's monthly update
enum S7ZeroRateGateBits : uint8_t {
    kS7GateMigrationZero = 1u << 0,
    kS7GateGrowthZero    = 1u << 1,
    kS7GateAssemblyZero  = 1u << 2,
    kS7GateDeclineZero   = 1u << 3,
};

// Pure zero-rate predicates matching Vanilla x64 branch conditions 100% identically
bool s7m_is_migration_zero_pure(const uint8_t* colony) noexcept;
bool s7m_is_pop_growth_zero_pure(const uint8_t* colony_scratch) noexcept;
bool s7m_is_pop_assembly_zero_pure(const uint8_t* colony_scratch) noexcept;
bool s7m_is_pop_decline_zero_pure(const uint8_t* colony_scratch) noexcept;
uint8_t s7m_inspect_zero_rate_gates_pure(const uint8_t* colony, const uint8_t* colony_scratch) noexcept;

// Pure ethic-weight post-threshold filter matching 0x00749326..0x00749371 bit-for-bit
int64_t s7m_finalize_ethic_weights_pure(
    int64_t* weights,
    int32_t  ethics_count,
    int64_t  min_threshold) noexcept;

// Topology-aware helper thread count & affinity mask calculator (Lessons_Learned Rule #5)
void s7m_compute_pool_topology(
    const MtContext& ctx,
    int              requested_threads,
    uint32_t*        out_threads,
    uint64_t*        out_affinity_mask) noexcept;

// Worker pool dynamic work-stealing self-test
bool run_s7m_colony_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// ============================================================================
// Telemetry Snapshot & Hermetic Test Harness
// ============================================================================
struct S7ColonyStatsSnapshot {
    bool     enabled                        = false;
    bool     installed                      = false;
    uint32_t hooks_ok                       = 0;
    uint32_t hooks_failed                   = 0;
    uint32_t worker_threads                 = 0;
    uint64_t verify_limit                   = 0;

    // 2-Stage Inspector-Commit counters
    uint64_t monthly_batches                = 0;
    uint64_t stage1_parallel_batches        = 0;
    uint64_t stage1_colonies_inspected      = 0;
    uint64_t stage1_ethic_prewarmed         = 0;
    uint64_t stage2_colonies_committed      = 0;
    uint64_t stage2_occ_valid_colonies      = 0;
    uint64_t stage2_occ_invalidated_colonies= 0;

    // 0x007492a0 CalcPopEthicAttractionWeights counters
    uint64_t ethic_calls                    = 0;
    uint64_t ethic_cache_hits               = 0;
    uint64_t ethic_cache_misses             = 0;
    uint64_t ethic_occ_invalidations        = 0;
    uint64_t ethic_fast_evals               = 0;
    uint64_t ethic_fallbacks                = 0;

    // Zero-rate PRNG-exact fast-gate counters
    uint64_t migration_fast_skips           = 0;
    uint64_t migration_active_runs          = 0;
    uint64_t growth_fast_skips              = 0;
    uint64_t growth_active_runs             = 0;
    uint64_t assembly_fast_skips            = 0;
    uint64_t assembly_active_runs           = 0;
    uint64_t decline_fast_skips             = 0;
    uint64_t decline_active_runs            = 0;

    // Live shadow verification (MTS_S7_MONTHLY_VERIFY)
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
};

S7ColonyStatsSnapshot get_s7m_colony_stats() noexcept;
void                  reset_s7m_colony_state_for_test() noexcept;

// Hermetic test environment allowing mt/test/test_s7m_colony.cpp to execute the
// full 2-stage parallel precompute + serial commit + OCC invalidation + zero-rate
// PRNG gates + shadow verifier end-to-end against synthetic pools on CI without stellaris.exe.
struct S7ColonyTestEnv {
    void*     game_state_ptr          = nullptr;
    void*     colony_pool_ptr         = nullptr;
    void*     null_colony_ptr         = nullptr;
    void*     pop_group_pool_ptr      = nullptr;
    void*     null_pop_group_ptr      = nullptr;
    void*     country_pool_ptr        = nullptr;
    void*     null_country_ptr        = nullptr;
    void*     ethic_db_ptr            = nullptr;
    uint8_t*  colony_scratch_base     = nullptr;
    int32_t*  colony_scratch_cnt_ptr  = nullptr;
    uint8_t*  parallel_guard_flag_ptr = nullptr;
    uint32_t* global_rng_cnt_ptr      = nullptr;
    int64_t   ethic_min_threshold     = 0;
    uint8_t   script_profiler_on      = 0;
    uint8_t   debug_log_flag_on       = 0;
    void*     global_ai_opinion_cache = nullptr;
    uint32_t  worker_threads          = 4;
    uint64_t  verify_limit            = 0;

    using ColonyMgrMonthlyFn     = void     (__fastcall*)(void* mgr, const uint32_t* p_date, const uint32_t* rand_arr);
    using ColonyMonthlySerialFn  = void     (__fastcall*)(void* colony, void* scratch, const uint32_t* rand_arr);
    using ColonyMigrationFn      = void     (__fastcall*)(void* colony);
    using ColonyPopDemoFn        = uint8_t  (__fastcall*)(void* colony, void* scratch);
    using CalcPopEthicWeightsFn  = void     (__fastcall*)(void* pop_group, void* out_weights, int64_t* out_total, uint8_t use_cached);
    using GetPgOwnerCountryFn    = void*    (__fastcall*)(void* pop_group);
    using EthicCalcPopAttrFn     = int64_t* (__fastcall*)(void* ethic, int64_t* out_val, void* pop_group, uint32_t colony_h);
    using EthicCalcCountryAttrFn = int64_t* (__fastcall*)(void* ethic, int64_t* out_val, void* country, uint32_t seed);
    using EthicApplyPopModsFn    = void     (__fastcall*)(void* ethic, void* pop_group, void* country, int64_t* in_out_val, void* desc_str);
    using PdxArrayI64PushBackFn  = int64_t* (__fastcall*)(void* arr, const int64_t* val_ptr);
    using PlanetGetCoordObjFn    = void*    (__fastcall*)(void* coord_ptr);
    using GlobalRngDrawFn        = uint32_t (__fastcall*)(const char* file_str, uint32_t line);

    ColonyMgrMonthlyFn     orig_colony_mgr_monthly  = nullptr;
    ColonyMonthlySerialFn  orig_colony_serial       = nullptr;
    ColonyMigrationFn      orig_migration           = nullptr;
    ColonyPopDemoFn        orig_pop_growth          = nullptr;
    ColonyPopDemoFn        orig_pop_assembly        = nullptr;
    ColonyPopDemoFn        orig_pop_decline         = nullptr;
    CalcPopEthicWeightsFn  orig_calc_ethic_weights  = nullptr;

    GetPgOwnerCountryFn    fn_get_pg_owner_country  = nullptr;
    EthicCalcPopAttrFn     fn_ethic_pop_attr        = nullptr;
    EthicCalcCountryAttrFn fn_ethic_country_attr    = nullptr;
    EthicApplyPopModsFn    fn_ethic_apply_pop_mods  = nullptr;
    PdxArrayI64PushBackFn  fn_pdx_i64_push_back     = nullptr;
    PlanetGetCoordObjFn    fn_planet_get_coord      = nullptr;
    GlobalRngDrawFn        fn_global_rng            = nullptr;
};

void    configure_s7m_colony_test_env(const S7ColonyTestEnv* env) noexcept;
void    test_invoke_colony_mgr_monthly(void* mgr, const uint32_t* p_date, const uint32_t* rand_arr) noexcept;
void    test_invoke_colony_monthly_serial(void* colony, void* scratch, const uint32_t* rand_arr) noexcept;
void    test_invoke_colony_migration(void* colony) noexcept;
uint8_t test_invoke_colony_pop_growth(void* colony, void* scratch) noexcept;
uint8_t test_invoke_colony_pop_assembly(void* colony, void* scratch) noexcept;
uint8_t test_invoke_colony_pop_decline(void* colony, void* scratch) noexcept;
void    test_invoke_calc_pop_ethic_weights(void* pop_group, void* out_weights, int64_t* out_total, uint8_t use_cached) noexcept;

// Corrupt a cached entry in the global ethic cache (exclusively for testing MTS_S7_MONTHLY_VERIFY=1 mismatch detection & self-healing).
bool    test_corrupt_cached_ethic_entry(const void* pop_group, uint8_t use_cached, int64_t bad_total) noexcept;

// ============================================================================
// Stage 7A Slice 3 Module Lifecycle Entry Points (namespace mts::s7m)
// ============================================================================
OptModuleResult init_s7m_colony(const MtContext& ctx);
void            shutdown_s7m_colony(bool process_terminating);
void            append_s7m_colony_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace s7m
} // namespace mts
