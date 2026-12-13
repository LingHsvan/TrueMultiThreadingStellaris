#pragma once

#include "mac_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace mts::mac {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) macOS arm64 AI Pathfinding
// (LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2, ImageBase 0x100000000)
// ============================================================================
// Complete machine-code proof (0x002c5120, 0x002c53e8, 0x002c5978, 0x0030e6fc,
// 0x0030f350, 0x0031011c, 0x00310fe0, 0x003117e4, 0x003133dc, 0x00313be0):
//   - AAPCS64 Return Convention (critical difference vs Win64 sret):
//       16-byte SDistResult { int64_t dist; uint16_t hops; } is returned IN
//       REGISTERS (X0 = dist, X1[15:0] = hops), NOT via X8 or X1 pointer!
//       Parameters are (CCountry* x0, CGalacticObject* src_x1,
//                       CGalacticObject* dst_x2, int32_t cache_slot_w3).
//   - Early-outs:
//       country->usable_bypasses.size == 0 ([country+0x3884] == 0) -> {-100000, 0xFFFF}
//       src_sys == dst_sys                                         -> {0, 0}
//   - Base hyperlanes ([sys+0x648], count [sys+0x654], stride 0x20) are
//     unconditionally allowed for every country:
//       Weighted (0x0031011c): ([0x035f6c38] + 100000) + FixedDiv(len, [0x035f6c58])
//       Hops / AlwaysBp:       +100000 per edge (1 hop)
//   - Bypass edges depend on country->usable_bypasses ([country+0x3878],
//     count [+0x3884]), plus CBypassType::always_active ([type+0x57e]) for 0x002c5978:
//       Weighted (0x0031021c): (dst_bp->type->[+0x558] + [+0x55c] + 1) * 100000
//       Hops / AlwaysBp:       +100000 per bypass edge (1 hop)
//   - Exact lexicographic tie-breaking: minimum (int64_t dist, uint16_t hops).
//   - Compact < 250 KB sparse Forward/Reverse CSR + per-thread 8-slot Resumable
//     SSSP caches sit 100% inside Apple M1 Pro's 128 KB L1D / 24 MB P-cluster L2!
namespace mac_ai_rva {

// 8 Verified ARM64 Hook Targets (all 4B-aligned in __TEXT,__text, 0 PC-rel stolen insns, 0 overlaps)
inline constexpr uintptr_t kRvaGetBypassDistWeighted  = 0x002c5120u; // CCountry::GetSystemDistanceWeightedWithBypasses (inner, w3=0)
inline constexpr uintptr_t kRvaGetBypassDistHops      = 0x002c53e8u; // CCountry::GetSystemDistanceHopsWithBypasses (inner, w3=1)
inline constexpr uintptr_t kRvaGetBypassDistAlwaysBp  = 0x002c5978u; // CCountry::GetSystemDistanceAlwaysBypassHops (inner, w3=2)
inline constexpr uintptr_t kRvaComputeNearestBypass   = 0x005bcd84u; // Topology epoch invalidation hook (tail of 0x005bc4ac)
inline constexpr uintptr_t kRvaAiParallelDispatchTptN = 0x0106c430u; // UpdateAIParallel ParallelFor (tpt != 1)
inline constexpr uintptr_t kRvaAiParallelDispatchTpt1 = 0x0106d74cu; // UpdateAIParallel ParallelForRenderFrameIfNeeded (tpt == 1)
inline constexpr uintptr_t kRvaDiploParallelChunk     = 0x01069558u; // SPdxParallelFor<MakeAIDiplomaticAction::$_3> TLV propagation
inline constexpr uintptr_t kRvaBypassCanCountryUse    = 0x000ff2a4u; // CBypass::CanCountryUseInternal (UpdateAI frozen-epoch cache)

// Verified 12-byte ARM64 prologues matching stellaris_arm64 byte-for-byte
inline constexpr uint8_t kSigGetBypassDistWeighted[12] = {
    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9
};
inline constexpr uint8_t kSigGetBypassDistHops[12] = {
    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9
};
inline constexpr uint8_t kSigGetBypassDistAlwaysBp[12] = {
    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9
};
inline constexpr uint8_t kSigComputeNearestBypass[12] = {
    0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9
};
inline constexpr uint8_t kSigAiParallelDispatchTptN[12] = {
    0xFF, 0x43, 0x02, 0xD1, 0xFA, 0x67, 0x04, 0xA9, 0xF8, 0x5F, 0x05, 0xA9
};
inline constexpr uint8_t kSigAiParallelDispatchTpt1[12] = {
    0xFA, 0x67, 0xBB, 0xA9, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9
};
inline constexpr uint8_t kSigDiploParallelChunk[12] = {
    0xF8, 0x5F, 0xBC, 0xA9, 0xF6, 0x57, 0x01, 0xA9, 0xF4, 0x4F, 0x02, 0xA9
};
inline constexpr uint8_t kSigBypassCanCountryUse[12] = {
    0xFF, 0xC3, 0x03, 0xD1, 0xFC, 0x6F, 0x09, 0xA9, 0xFA, 0x67, 0x0A, 0xA9
};

// Audited callable engine helpers & reference pathfinder RVAs (NEVER hooked here)
inline constexpr uintptr_t kFnGetBypassDistFilteredHops = 0x002c56b0u; // 4th sibling excluding [0x035aafd0]->[+0x70]
inline constexpr uintptr_t kFnAiFindSafePath            = 0x0104d120u; // CAIMilitaryMinister safe-path Dijkstra
inline constexpr uintptr_t kFnFleetFindPathStd          = 0x01214b14u; // CFleet::FindPath standard
inline constexpr uintptr_t kFnFleetFindPathAlt          = 0x01215424u; // CFleet::FindPath alternate
inline constexpr uintptr_t kFnGetTaskPoolNormalWorkers  = 0x02795fc8u; // int32_t () -> g_pTaskPool->GetWorkerCount(1)
inline constexpr uintptr_t kFnCanRenderMidTickOnThread  = 0x0279c210u; // bool () -> g_bTaskRender && tlv_is_main_thread

// Verified Stellaris arm64 globals (__data / __thread_vars / __common / __bss)
inline constexpr uintptr_t kGlobalGalacticObjectPoolPtr = 0x035aa848u; // CEntityPool<CGalacticObject>*
inline constexpr uintptr_t kGlobalNullGalacticObjectPtr = 0x035aa760u; // CGalacticObject* null sentinel
inline constexpr uintptr_t kGlobalBypassPoolPtr         = 0x035aafc0u; // CEntityPool<CBypass>*
inline constexpr uintptr_t kGlobalNullBypassPtr         = 0x035aafc8u; // CBypass* null sentinel
inline constexpr uintptr_t kGlobalCountryPoolPtr        = 0x035a9f68u; // CEntityPool<CCountry>*
inline constexpr uintptr_t kGlobalNullCountryPtr        = 0x035a9f70u; // CCountry* null sentinel
inline constexpr uintptr_t kGlobalGameStatePtr          = 0x035f81f8u; // CGameState*
inline constexpr uintptr_t kGlobalAppPtr                = 0x035f81e0u; // CApplication*
inline constexpr uintptr_t kGlobalDistMatrix            = 0x035afeb8u; // CTriangularMatrix<int64_t> (0x035afea0 + 0x18)
inline constexpr uintptr_t kGlobalHyperlaneBaseCostPtr  = 0x035f6c38u; // int64_t base jump cost (0x00310148)
inline constexpr uintptr_t kGlobalHyperlaneBaseSpeedPtr = 0x035f6c58u; // int64_t base speed divisor (0x00310158)
inline constexpr uintptr_t kGlobalAiOpinionCache        = 0x03636ac8u; // SAiOpinionCache* (0x00acd524)
inline constexpr uintptr_t kGlobalRenderDuringPforFlag  = 0x035b5d00u; // uint8_t g_bRenderDuringParallelFor (0x007b3e78)
inline constexpr uintptr_t kGlobalTicksPerTurn          = 0x035b5cfcu; // int32_t g_nTicksPerTurn (0x007b3e84)
inline constexpr uintptr_t kTlvOpinionUseGlobalDesc     = 0x035d3140u; // Mach-O tlv_descriptor* for s_bUseGlobalAiOpinionCache

// Verified CApplication offsets (0x007b3d10, 0x007b3e2c)
inline constexpr size_t    kAppInMidTickOffset          = 0x5b8u;      // uint8_t (vs MSVC 0x5d0)
inline constexpr size_t    kAppMinimizedOffset          = 0xa48u;      // uint8_t (vs MSVC 0xaf0)

// Verified CEntityPool offsets
inline constexpr size_t    kPoolSlotsOffset             = 0x18u;
inline constexpr size_t    kPoolCapacityOffset          = 0x20u;
inline constexpr size_t    kPoolMaxIdOffset             = 0x24u;

// Verified CGalacticObject offsets (0x005bc710, 0x005bdebc, 0x00105814)
inline constexpr size_t    kGalObjHandleOffset          = 0x08u;
inline constexpr size_t    kGalObjHyperDataOffset       = 0x648u;      // SHyperlane* (shifted -0x08 vs MSVC 0x650)
inline constexpr size_t    kGalObjHyperCntOffset        = 0x654u;      // int32_t     (shifted -0x08 vs MSVC 0x65c)
inline constexpr size_t    kHyperlaneStride             = 0x20u;
inline constexpr size_t    kHyperlaneTargetOffset       = 0x08u;
inline constexpr size_t    kHyperlaneWeightOffset       = 0x10u;
inline constexpr size_t    kGalObjBpDataOffset          = 0x668u;      // uint32_t*   (shifted -0x08 vs MSVC 0x670)
inline constexpr size_t    kGalObjBpCntOffset           = 0x674u;      // int32_t     (shifted -0x08 vs MSVC 0x67c)

// Verified CBypass & CBypassType offsets (0x001007e4, 0x00106674, 0x00108f84, 0x00313d0c)
inline constexpr size_t    kBypassHandleOffset          = 0x08u;
inline constexpr size_t    kBypassConnDataOffset        = 0x40u;       // CPdxArray<uint32_t> at +0x38
inline constexpr size_t    kBypassConnCntOffset         = 0x4cu;
inline constexpr size_t    kBypassTypePtrOffset         = 0x50u;       // CBypassType*
inline constexpr size_t    kBypassSystemOffset          = 0x78u;       // uint32_t system handle
inline constexpr size_t    kBpTypeWindupOffset          = 0x558u;      // int32_t (shifted -0xE8 vs MSVC 0x640)
inline constexpr size_t    kBpTypeWinddownOffset        = 0x55cu;      // int32_t (shifted -0xE8 vs MSVC 0x644)
inline constexpr size_t    kBpTypeEnabledOffset         = 0x57cu;      // uint8_t (shifted -0xE8 vs MSVC 0x664)
inline constexpr size_t    kBpTypeAlwaysFlagOff         = 0x57eu;      // uint8_t (shifted -0xE8 vs MSVC 0x666)

// Verified CGameState offsets (0x005bcdcc, 0x007e7e4c)
inline constexpr size_t    kGameStateAllBpDataOff       = 0x558u;      // uint32_t* (shifted -0x20 vs MSVC 0x578)
inline constexpr size_t    kGameStateAllBpCntOff        = 0x564u;      // int32_t   (shifted -0x20 vs MSVC 0x584)

// Verified CCountry & CCountryAI offsets (0x00f3298c, 0x0024b8a8, 0x0024e400, 0x005bb020, 0x002c513c)
inline constexpr size_t    kAiCountryHandleOffset       = 0x3a0u;      // uint32_t handle in CCountryAI
inline constexpr size_t    kCountryHandleOffset         = 0x20u;       // uint32_t handle in CCountry
inline constexpr size_t    kCountryColoniesCntOff       = 0x2a7cu;     // int32_t owned planets count (vs MSVC 0x2b8c)
inline constexpr size_t    kCountryWarsCntOffset        = 0x2f64u;     // int32_t active wars count   (vs MSVC 0x307c)
inline constexpr size_t    kCountryFleetsCntOff         = 0x3054u;     // int32_t owned fleets count  (vs MSVC 0x316c)
inline constexpr size_t    kCountryUsableBpData         = 0x3878u;     // uint32_t* sorted usable bypasses (vs MSVC 0x3978)
inline constexpr size_t    kCountryUsableBpCnt          = 0x3884u;     // int32_t (vs MSVC 0x3984)

// Verified sentinels
inline constexpr int64_t   kUnreachableDist             = -100000LL;   // 0xfffffffffffe7960
inline constexpr uint16_t  kUnreachableHops             = 0xFFFFu;
inline constexpr int64_t   kFixedOne                    = 100000LL;    // 0x186a0
inline constexpr int64_t   kInfDist                     = (1LL << 60);

} // namespace mac_ai_rva

// Clean logical query result used by unit tests and CSR solvers
struct MacAiDistResult {
    int64_t  dist;
    uint16_t hops;
    uint16_t pad0;
    uint32_t pad1;
};
static_assert(sizeof(MacAiDistResult) == 16, "MacAiDistResult must be 16 bytes");

// Exact AAPCS64 2-register (X0, X1) return struct for 0x002c5120 / 0x002c53e8 / 0x002c5978
struct MacAiAbiDistReturn {
    int64_t  dist; // X0
    uint64_t hops; // X1 (low 16 bits = uint16_t hops)
};
static_assert(sizeof(MacAiAbiDistReturn) == 16, "MacAiAbiDistReturn must be 16 bytes for AAPCS64 (X0, X1)");

// Mach-O __DATA,__thread_vars descriptor layout
struct MacTlvDescriptor {
    void* (*thunk)(MacTlvDescriptor* desc);
    unsigned long key;
    unsigned long offset;
};

struct MacAiHookSpec {
    const char* name;
    uintptr_t   rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct MacAiStatsSnapshot {
    bool     enabled                     = false;
    bool     installed                   = false;
    bool     bypass_dist_on              = false;
    bool     lpt_on                      = false;
    bool     opinion_tls_on              = false;
    bool     bypass_cache_on             = false;
    uint32_t hooks_ok                    = 0;
    uint32_t hooks_failed                = 0;

    // Sparse CSR + Hybrid Bidirectional/Resumable Bypass Distance telemetry
    uint64_t graph_builds                = 0;
    double   graph_build_total_ms        = 0.0;
    uint32_t last_num_nodes              = 0;
    uint32_t last_num_global_portals     = 0;
    uint64_t country_matrix_builds       = 0;
    uint64_t country_snap_dedup_hits     = 0;
    uint64_t country_snap_unsupported    = 0;
    uint64_t queries_weighted_fast       = 0;
    uint64_t queries_hops_fast           = 0;
    uint64_t queries_alwaysbp_fast       = 0;
    uint64_t queries_zero_bypasses       = 0;
    uint64_t queries_fallback            = 0;
    uint64_t dst_cache_hits              = 0;
    uint64_t dst_cache_misses            = 0;
    uint64_t queries_bidir_cold          = 0;
    uint64_t queries_resumable_promoted  = 0;

    // LPT Country Dispatch + Main-Thread MidTickRender Shield telemetry
    uint64_t lpt_dispatches              = 0;
    uint64_t lpt_countries_sorted        = 0;
    uint64_t tpt1_worker_only_dispatches = 0;

    // Mach-O __thread_vars Opinion-Cache propagation telemetry
    uint64_t diplo_chunks_total          = 0;
    uint64_t diplo_tls_propagated        = 0;

    // UpdateAI frozen-epoch CBypass::CanCountryUse cache telemetry
    uint64_t bypass_canuse_calls         = 0;
    uint64_t bypass_canuse_hits          = 0;

    // Live Shadow Verifier telemetry (MTS_AI_VERIFY)
    uint64_t verify_limit                = 0;
    uint64_t verify_checked              = 0;
    uint64_t verify_mismatches           = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Components (<250 KB L2-Resident Sparse CSR Engine)
// ============================================================================

inline constexpr int32_t kMacAiMaxApspNodes = 16384;

// Bit-exact match to 0x0031011c..0x003102c8 hyperlane travel cost calculation.
int64_t mac_ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global);

// Bit-exact match to 0x0031021c..0x00310248 bypass traversal cost calculation.
inline int64_t mac_ai_calc_bypass_travel_cost(int32_t windup, int32_t winddown) {
    const int32_t sum = windup + winddown;
    return (static_cast<int64_t>(sum) + 1LL) * mac_ai_rva::kFixedOne;
}

struct MacAiCsrEdge {
    int64_t  cost;
    uint32_t to;
    uint32_t pad;
};
static_assert(sizeof(MacAiCsrEdge) == 16, "MacAiCsrEdge must be 16 bytes");

struct MacAiHyperlaneGraphInput {
    int32_t                   num_nodes = 0;
    std::vector<uint32_t>     row_ptr;           // size num_nodes + 1
    std::vector<MacAiCsrEdge> edges;             // deduplicated min-cost positive edges, no self-loops
    std::vector<int32_t>      global_portal_sys; // unique system indices with >= 1 bypass
    bool                      is_symmetric = false;
};

// Compact immutable base galaxy hyperlane CSR (< 50 KB @ 1k stars, < 250 KB @ 5k stars).
// Fits 100% inside Apple M1 Pro's 128 KB L1D / 24 MB P-cluster L2 cache!
struct MacGalaxyHyperlaneGraph {
    uint64_t              epoch              = 0;
    const void*           dist_mat_data      = nullptr;
    int32_t               dist_mat_size      = 0;
    int64_t               base_cost_global   = 0;
    int64_t               base_speed_global  = 0;
    int32_t               num_nodes          = 0;
    uint32_t              num_global_portals = 0;
    bool                  is_symmetric       = false;

    std::vector<uint32_t> row_ptr;
    std::vector<uint32_t> edge_to;
    std::vector<int64_t>  edge_cost;

    std::vector<uint32_t> rev_row_ptr;
    std::vector<uint32_t> rev_edge_from;
    std::vector<int64_t>  rev_edge_cost;

    inline size_t memory_bytes() const noexcept {
        return sizeof(*this) +
               row_ptr.capacity() * sizeof(uint32_t) +
               edge_to.capacity() * sizeof(uint32_t) +
               edge_cost.capacity() * sizeof(int64_t) +
               rev_row_ptr.capacity() * sizeof(uint32_t) +
               rev_edge_from.capacity() * sizeof(uint32_t) +
               rev_edge_cost.capacity() * sizeof(int64_t);
    }
};

struct MacAiDirectedBypassEdge {
    int32_t src_sys;
    int32_t dst_sys;
    int64_t weighted_cost;
};

struct MacCountryBypassSnapshot {
    uint64_t              snap_uid     = 0;
    uint64_t              graph_epoch  = 0;
    uint64_t              bypass_hash  = 0;
    int32_t               num_nodes    = 0;
    uint32_t              k            = 0;
    bool                  has_time     = false;
    bool                  unsupported  = false;

    std::vector<uint32_t> fwd_row_ptr;
    std::vector<uint32_t> fwd_to;
    std::vector<int64_t>  fwd_cost;

    std::vector<uint32_t> rev_row_ptr;
    std::vector<uint32_t> rev_from;
    std::vector<int64_t>  rev_cost;

    inline size_t memory_bytes() const noexcept {
        return sizeof(*this) +
               fwd_row_ptr.capacity() * sizeof(uint32_t) +
               fwd_to.capacity() * sizeof(uint32_t) +
               fwd_cost.capacity() * sizeof(int64_t) +
               rev_row_ptr.capacity() * sizeof(uint32_t) +
               rev_from.capacity() * sizeof(uint32_t) +
               rev_cost.capacity() * sizeof(int64_t);
    }
};

struct MacAiQueryScratch;

struct MacAiRecentAnchorTag {
    uint64_t snap_uid = 0;
    uint64_t tls_gen  = 0;
    uint64_t last_seq = 0;
    int32_t  anchor   = -1;
    uint8_t  mode     = 0; // 0 = weighted, 1 = hops
    uint8_t  dir      = 0; // 0 = forward from src, 1 = reverse from dst
    uint16_t pad      = 0;
};

struct MacAiResumableSlotMeta {
    const MacCountryBypassSnapshot* snap     = nullptr;
    uint64_t                        snap_uid = 0;
    uint64_t                        tls_gen  = 0;
    uint64_t                        lru_tick = 0;
    int32_t                         anchor   = -1;
    uint8_t                         mode     = 0;
    uint8_t                         dir      = 0;
    uint16_t                        pad      = 0;
};

// Per-thread 128-byte-aligned Apple Silicon L1/L2 query cache (zero false sharing!).
struct alignas(kAppleCacheLine) MacAiThreadCache {
    static constexpr size_t kResumableSlots = 8u;
    static constexpr size_t kTagSets        = 8u;
    static constexpr size_t kTagWays        = 4u;

    MacAiResumableSlotMeta slots[kResumableSlots]{};
    MacAiRecentAnchorTag   recent_src[kTagSets][kTagWays]{};
    MacAiRecentAnchorTag   recent_dst[kTagSets][kTagWays]{};
    uint8_t                recent_src_hand[kTagSets]{};
    uint8_t                recent_dst_hand[kTagSets]{};
    uint64_t               lru_clock   = 0;
    uint64_t               query_clock = 0;
    MacAiQueryScratch*     scratch     = nullptr;

    uint64_t               queries_weighted_fast      = 0;
    uint64_t               queries_hops_fast          = 0;
    uint64_t               queries_alwaysbp_fast      = 0;
    uint64_t               queries_zero_bypasses      = 0;
    uint64_t               queries_fallback           = 0;
    uint64_t               dst_cache_hits             = 0;
    uint64_t               dst_cache_misses           = 0;
    uint64_t               queries_bidir_cold         = 0;
    uint64_t               queries_resumable_promoted = 0;
    uint64_t               diplo_chunks_total         = 0;
    uint64_t               diplo_tls_propagated       = 0;
    uint64_t               bypass_canuse_calls        = 0;
    uint64_t               bypass_canuse_hits         = 0;

    MacAiThreadCache() noexcept = default;
    ~MacAiThreadCache() noexcept;
    MacAiThreadCache(const MacAiThreadCache&) = delete;
    MacAiThreadCache& operator=(const MacAiThreadCache&) = delete;
};
static_assert(alignof(MacAiThreadCache) == kAppleCacheLine, "MacAiThreadCache must be 128B aligned");

void release_mac_ai_thread_cache_scratch(MacAiThreadCache* tc) noexcept;

bool build_mac_galaxy_hyperlane_graph(
    const MacAiHyperlaneGraphInput& input,
    uint32_t                        requested_threads,
    MacGalaxyHyperlaneGraph*        out_graph);

bool build_mac_country_bypass_snapshot(
    const MacGalaxyHyperlaneGraph&              graph,
    const std::vector<MacAiDirectedBypassEdge>& bypass_edges,
    bool                                        build_weighted,
    MacCountryBypassSnapshot*                   out_snap);

MacAiDistResult query_mac_portal_weighted(
    const MacGalaxyHyperlaneGraph&  graph,
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    MacAiThreadCache*               tls_cache,
    uint64_t                        tls_cache_gen);

MacAiDistResult query_mac_portal_hops(
    const MacGalaxyHyperlaneGraph&  graph,
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    MacAiThreadCache*               tls_cache,
    uint64_t                        tls_cache_gen);

void compute_mac_lpt_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t*        out_order);

void compute_mac_tpt1_interactive_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t         lead_light,
    int32_t*        out_order);

uint64_t parse_mac_ai_verify_limit(const char* value);

const MacAiHookSpec* get_mac_ai_hook_specs(size_t* out_count);
MacAiStatsSnapshot   get_opt_mac_ai_stats();

// Shared Stage M2 contract entry points
MacModuleStatus init_opt_mac_ai(const MacContext& ctx);
void            shutdown_opt_mac_ai();

} // namespace mts::mac
