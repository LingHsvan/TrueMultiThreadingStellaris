#pragma once

#include "mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) AI Simulation RVAs
// (ImageBase 0x140000000; every prologue & struct offset machine-code verified)
// ============================================================================
// Complete machine-code proof (0x0083c920, 0x0083cc10, 0x0083d1f0, 0x00841cf0,
// 0x008427c0, 0x00843d20, 0x0084df90, 0x0084e2b0, 0x00854040):
//   - Early-outs:
//       country->usable_bypasses.size == 0 ([country+0x3984] == 0) -> {-100000, 0xFFFF}
//       src_sys == dst_sys                                         -> {0, 0}
//   - Hyperlanes are UNCONDITIONALLY allowed for every country (0 border/sensor
//     checks) with identical strictly-positive edge cost:
//       Weighted (0x00854040): ([0x03396940] + 100000) + FixedDiv(len, [0x03396938])
//       Hops (0x008427c0 / 0x00843d20): +100000 per edge (1 hop)
//   - Only bypass edges depend on country->usable_bypasses ([country+0x3970],
//     size [+0x3984]), plus CBypassType::always_active ([type+0x666]) for 0x0083d1f0:
//       Weighted (0x008541ee): (bp_dst->type->[+0x640] + [+0x644] + 1) * 100000
//       Hops / AlwaysBp: +100000 per bypass edge (1 hop)
//   - Tie-breaking: exact lexicographic minimum (int64_t dist, uint16_t hops).
//
// Sparse Forward/Reverse CSR + Hybrid Bidirectional / Resumable Architecture:
//   - Eliminates O(N^2) APSP (~196 MB on 5k stars), O(K^3) Floyd-Warshall, and
//     the 512-portal cliff (Overlord saves reach 900+ hyper-relays!).
//   - GalaxyHyperlaneGraph: compact sparse CSR (< 50 KB for 1k stars, < 250 KB
//     for 5k stars, built in < 0.2 ms).
//   - CountryBypassSnapshot: deduplicated across open-border countries by
//     (graph_epoch, allow_always_flag, bypass_hash, usable_bypasses); merges
//     base hyperlanes + directed bypasses into L1/L2-resident Forward & Reverse
//     CSRs (< 110 KB for 1k stars + 920 relays), with cached negative sentinels
//     on malformed data so SRWLock is never re-entered on fallback.
//   - Queries: 1st touch of cold anchor runs generation-stamped Bidirectional
//     4-ary Heap Dijkstra (Weighted, strict `top_f + top_b > best_d` tie-break)
//     or Bidirectional Level-BFS (Hops/AlwaysBp); 2nd touch promotes the anchor
//     into a per-thread 8-slot Resumable Single-Source Dijkstra/BFS cache.
namespace ai_rva {

// 7 Verified Hook Targets (all pdata=True, 5B stolen, 0 short branches, 0 collisions)
inline constexpr uint32_t kGetBypassDistWeighted  = 0x0083c920u; // CCountry::GetSystemDistanceWeightedWithBypasses
inline constexpr uint32_t kGetBypassDistHops      = 0x0083cc10u; // CCountry::GetSystemDistanceHopsWithBypasses
inline constexpr uint32_t kGetBypassDistAlwaysBp  = 0x0083d1f0u; // CCountry::GetSystemDistanceAlwaysBypassHops (47% Monthly!)
inline constexpr uint32_t kComputeNearestBypass   = 0x00b50060u; // Topology epoch invalidation hook (end of 0x00b4fc70)
inline constexpr uint32_t kAiParallelDispatchTptN = 0x00c9a600u; // CAICountry::UpdateParallel ParallelFor (tpt != 1)
inline constexpr uint32_t kAiParallelDispatchTpt1 = 0x00c9a6e0u; // CAICountry::UpdateParallel ParallelFor (tpt == 1)
inline constexpr uint32_t kDiploParallelChunk     = 0x00ca0570u; // DiplomacyActionParallelChunk (TLS 0x10624 propagation)

// Verified Stellaris globals
inline constexpr uint32_t kGalacticObjectPoolPtr  = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalacticObjectPtr  = 0x03359b80u; // CGalacticObject* null sentinel
inline constexpr uint32_t kBypassPoolPtr          = 0x0335a228u; // CEntityPool<CBypass>*
inline constexpr uint32_t kNullBypassPtr          = 0x03359050u; // CBypass* null sentinel
inline constexpr uint32_t kCountryPoolPtr         = 0x0335a1e8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr         = 0x03358118u; // CCountry* null sentinel
inline constexpr uint32_t kGameStatePtr           = 0x03359b98u; // CGameState*
inline constexpr uint32_t kAppPtr                 = 0x0335a3d8u; // CApplication* (0x00c9ab0a / 0x002db4f0)
inline constexpr uint32_t kGlobalDistMatrix       = 0x02a7da98u; // CTriangularMatrix<int64_t>
inline constexpr uint32_t kHyperlaneBaseCostPtr   = 0x03396940u; // int64_t base jump cost
inline constexpr uint32_t kHyperlaneBaseSpeedPtr  = 0x03396938u; // int64_t base speed divisor
inline constexpr uint32_t kGlobalAiOpinionCache   = 0x0339a030u; // SAiOpinionCache* (non-null during UpdateAI)
inline constexpr uint32_t kRenderDuringPforFlag   = 0x0339b400u; // uint8_t g_bRenderDuringParallelFor (0x00c9a970)
inline constexpr uint32_t kTicksPerTurnGlobal     = 0x02a35844u; // int32_t ticks_per_turn (0x00c9ab40)
inline constexpr uint32_t kExeTlsIndex            = 0x0334f560u; // PE .tls index

// Verified PE .tls offsets (from 0x00a7f2a0, 0x00d58ae8, 0x00ca5cc0, 0x01cefb10)
inline constexpr uint32_t kTlsOpinionInitFlag     = 0x10620u;    // uint32_t bit 0 = initialized
inline constexpr uint32_t kTlsOpinionUseGlobal    = 0x10624u;    // uint8_t  1 = use g_AiCache_0339a030
inline constexpr uint32_t kTlsMainThreadInitFlag  = 0x10630u;    // uint32_t bit 0 = thread ctx initialized (0x01cefb19)
inline constexpr uint32_t kTlsIsMainThreadByte    = 0x10648u;    // uint8_t  1 = main thread ([0x10638 + 0x10], 0x00c9a984)

// Verified CApplication & CPdxTaskPool offsets (from 0x00c9a53f, 0x00c9a720, 0x00c9ab16, 0x00c9ab2e)
inline constexpr size_t   kAppInMidTickOffset     = 0x5d0u;      // uint8_t  1 = inside mid-tick simulation
inline constexpr size_t   kAppMinimizedOffset     = 0xaf0u;      // uint8_t  != 0 when window minimized/inactive-skip
inline constexpr size_t   kTaskPoolNormalCntOff   = 0x6c8u;      // int32_t  normal worker thread count in CPdxTaskPool

// Verified CEntityPool offsets
inline constexpr size_t   kPoolSlotsOffset        = 0x18u;       // SlotEntry* (stride 16, ptr at +8)
inline constexpr size_t   kPoolCapacityOffset     = 0x20u;       // uint32_t
inline constexpr size_t   kPoolMaxIdOffset        = 0x24u;       // int32_t

// Verified CGalacticObject offsets
inline constexpr size_t   kGalObjHandleOffset     = 0x08u;       // uint32_t
inline constexpr size_t   kGalObjHyperDataOffset  = 0x650u;      // SHyperlane* (stride 0x20)
inline constexpr size_t   kGalObjHyperCntOffset   = 0x65cu;      // int32_t
inline constexpr size_t   kHyperlaneStride        = 0x20u;
inline constexpr size_t   kHyperlaneTargetOffset  = 0x08u;       // uint32_t target system handle
inline constexpr size_t   kHyperlaneWeightOffset  = 0x10u;       // int64_t raw length
inline constexpr size_t   kGalObjBpDataOffset     = 0x670u;      // uint32_t* bypass handles
inline constexpr size_t   kGalObjBpCntOffset      = 0x67cu;      // int32_t

// Verified CBypass & CBypassType offsets (from 0x0084e08e, 0x008541ee, 0x0084e3c0)
inline constexpr size_t   kBypassHandleOffset     = 0x08u;       // uint32_t
inline constexpr size_t   kBypassConnDataOffset   = 0x40u;       // uint32_t* connected bypass handles (CPdxArray at +0x38)
inline constexpr size_t   kBypassConnCntOffset    = 0x4cu;       // int32_t
inline constexpr size_t   kBypassTypePtrOffset    = 0x50u;       // CBypassType*
inline constexpr size_t   kBypassSystemOffset     = 0x78u;       // uint32_t system handle
inline constexpr size_t   kBpTypeWindupOffset     = 0x640u;      // int32_t
inline constexpr size_t   kBpTypeWinddownOffset   = 0x644u;      // int32_t
inline constexpr size_t   kBpTypeAlwaysFlagOff    = 0x666u;      // uint8_t (0x0084e3c4)

// Verified CGameState offsets (from 0x0082a673)
inline constexpr size_t   kGameStateAllBpDataOff  = 0x578u;      // uint32_t* all galaxy bypass handles
inline constexpr size_t   kGameStateAllBpCntOff   = 0x584u;      // int32_t

// Verified CCountry & CAICountry offsets (from 0x00c81c40, 0x00ccea06, 0x00c81c8d, 0x00d1a771, 0x0083c94c)
inline constexpr size_t   kAiCountryHandleOffset  = 0x3a0u;      // uint32_t country handle in CAICountry
inline constexpr size_t   kCountryHandleOffset    = 0x20u;       // uint32_t handle in CCountry
inline constexpr size_t   kCountryColoniesCntOff  = 0x2b8cu;     // int32_t owned planets count (CPdxArray at +0x2b78)
inline constexpr size_t   kCountryWarsCntOffset   = 0x307cu;     // int32_t active wars count
inline constexpr size_t   kCountryFleetsCntOff    = 0x316cu;     // int32_t owned fleets count (CPdxArray at +0x3158)
inline constexpr size_t   kCountryUsableBpData    = 0x3978u;     // uint32_t* sorted usable bypass handles (CPdxArray at +0x3970)
inline constexpr size_t   kCountryUsableBpCnt     = 0x3984u;     // int32_t

// Verified sentinels
inline constexpr int64_t  kUnreachableDist        = -100000LL;   // 0xfffffffffffe7960
inline constexpr uint16_t kUnreachableHops        = 0xFFFFu;
inline constexpr int64_t  kFixedOne               = 100000LL;    // 0x186a0
inline constexpr int64_t  kInfDist                = (1LL << 60);

} // namespace ai_rva

// Exact 16-byte Stellaris SDistResult layout returned by 0x0083c920 / 0x0083cc10 / 0x0083d1f0
struct AiDistResult {
    int64_t  dist;
    uint16_t hops;
    uint16_t pad0;
    uint32_t pad1;
};
static_assert(sizeof(AiDistResult) == 16, "AiDistResult must be 16 bytes");

struct AiHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct AiStatsSnapshot {
    bool     enabled                     = false;
    bool     installed                   = false;
    bool     bypass_dist_on              = false;
    bool     lpt_on                      = false;
    bool     opinion_tls_on              = false;
    uint32_t hooks_ok                    = 0;
    uint32_t hooks_failed                = 0;

    // A1: Sparse CSR + Hybrid Bidirectional/Resumable Bypass Distance telemetry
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
    uint64_t dst_cache_hits              = 0; // Resumable 8-slot cache hits
    uint64_t dst_cache_misses            = 0; // Cold Bidir + 2nd-touch promotions
    uint64_t queries_bidir_cold          = 0;
    uint64_t queries_resumable_promoted  = 0;

    // A2: LPT Scheduling + Main-Thread Freeze-Prevention telemetry
    uint64_t lpt_dispatches              = 0;
    uint64_t lpt_countries_sorted        = 0;
    uint64_t tpt1_worker_only_dispatches = 0;

    // A3: Opinion-cache TLS propagation telemetry
    uint64_t diplo_chunks_total          = 0;
    uint64_t diplo_tls_propagated        = 0;

    // Shadow verification telemetry (MTS_AI_VERIFY)
    uint64_t verify_limit                = 0;
    uint64_t verify_checked              = 0;
    uint64_t verify_mismatches           = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Components (Shared by Production & test_ai.cpp)
// ============================================================================

inline constexpr int32_t kAiMaxApspNodes = 16384;

// Bit-exact match to 0x00854040..0x00854176 hyperlane travel cost calculation.
int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global);

// Bit-exact match to 0x008541ee..0x00854209 bypass traversal cost calculation.
inline int64_t ai_calc_bypass_travel_cost(int32_t windup, int32_t winddown) {
    const int32_t sum = windup + winddown;
    return (static_cast<int64_t>(sum) + 1LL) * ai_rva::kFixedOne;
}

struct AiCsrEdge {
    int64_t  cost;
    uint32_t to;
    uint32_t pad;
};
static_assert(sizeof(AiCsrEdge) == 16, "AiCsrEdge must be 16 bytes");

struct AiHyperlaneGraphInput {
    int32_t                num_nodes = 0;
    std::vector<uint32_t>  row_ptr;           // size num_nodes + 1
    std::vector<AiCsrEdge> edges;             // deduplicated min-cost positive edges, no self-loops
    std::vector<int32_t>   global_portal_sys; // sorted unique system indices with >= 1 bypass (no 512 cap!)
    bool                   is_symmetric = false;
};

// Compact immutable base galaxy hyperlane CSR (< 50 KB for 1k stars, < 250 KB for 5k stars).
// Built in < 0.2 ms with zero O(N^2) allocations.
struct GalaxyHyperlaneGraph {
    uint64_t              epoch              = 0;
    const void*           dist_mat_data      = nullptr;
    int32_t               dist_mat_size      = 0;
    int64_t               base_cost_global   = 0;
    int64_t               base_speed_global  = 0;
    int32_t               num_nodes          = 0;
    uint32_t              num_global_portals = 0;
    bool                  is_symmetric       = false;

    // Forward sparse CSR (SoA: 12 bytes/edge, 0 padding waste)
    std::vector<uint32_t> row_ptr;           // size num_nodes + 1
    std::vector<uint32_t> edge_to;           // size E, sorted ascending within each row
    std::vector<int64_t>  edge_cost;         // size E, strictly positive

    // Reverse sparse CSR (populated only when !is_symmetric; when symmetric, rev == fwd)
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

using GalaxyPortalGraph = GalaxyHyperlaneGraph;

struct AiDirectedBypassEdge {
    int32_t src_sys;
    int32_t dst_sys;
    int64_t weighted_cost;
};

// Immutable merged Forward + Reverse CSR snapshot for a country's usable bypasses
// (< 110 KB for 1,000 stars + 920 hyper-relays + gateways; shared across open-border empires!).
struct CountryBypassSnapshot {
    uint64_t              snap_uid     = 0;
    uint64_t              graph_epoch  = 0;
    uint64_t              bypass_hash  = 0;
    int32_t               num_nodes    = 0;
    uint32_t              k            = 0;     // unique active portal systems (unbounded up to num_nodes!)
    bool                  has_time     = false; // true when fwd_cost/rev_cost populated for Weighted queries
    bool                  unsupported  = false; // true for cached negative sentinel (malformed data -> 0 relocks!)

    // Forward merged CSR: row_ptr[N+1] + fwd_to[E] + fwd_cost[E] (when has_time)
    std::vector<uint32_t> fwd_row_ptr;
    std::vector<uint32_t> fwd_to;
    std::vector<int64_t>  fwd_cost;

    // Reverse merged CSR: rev_row_ptr[N+1] + rev_from[E] + rev_cost[E] (when has_time)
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

using CountryPortalSnapshot = CountryBypassSnapshot;

// Opaque lazily-allocated per-thread L2 query scratch (8-slot Resumable + Bidirectional buffers).
struct AiQueryScratch;

struct AiRecentAnchorTag {
    uint64_t snap_uid = 0;
    uint64_t tls_gen  = 0;
    uint64_t last_seq = 0;
    int32_t  anchor   = -1;
    uint8_t  mode     = 0; // 0 = weighted, 1 = hops
    uint8_t  dir      = 0; // 0 = forward from src, 1 = reverse from dst
    uint16_t pad      = 0;
};

struct AiResumableSlotMeta {
    const CountryBypassSnapshot* snap     = nullptr;
    uint64_t                     snap_uid = 0;
    uint64_t                     tls_gen  = 0;
    uint64_t                     lru_tick = 0;
    int32_t                      anchor   = -1;
    uint8_t                      mode     = 0; // 0 = weighted, 1 = hops
    uint8_t                      dir      = 0; // 0 = forward from src, 1 = reverse from dst
    uint16_t                     pad      = 0;
};

// Per-thread L1/L2-resident query cache & telemetry (zero locks!).
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4324)
#endif
struct alignas(MTS_CACHELINE_SIZE) AiThreadCache {
    static constexpr size_t kResumableSlots = 8u;
    static constexpr size_t kTagSets        = 8u;
    static constexpr size_t kTagWays        = 4u; // 8 x 4 = 32-entry recent-anchor tag filter per direction

    AiResumableSlotMeta slots[kResumableSlots]{};
    AiRecentAnchorTag   recent_src[kTagSets][kTagWays]{};
    AiRecentAnchorTag   recent_dst[kTagSets][kTagWays]{};
    uint8_t             recent_src_hand[kTagSets]{};
    uint8_t             recent_dst_hand[kTagSets]{};
    uint64_t            lru_clock   = 0;
    uint64_t            query_clock = 0;
    AiQueryScratch*     scratch     = nullptr;

    uint64_t            queries_weighted_fast      = 0;
    uint64_t            queries_hops_fast          = 0;
    uint64_t            queries_alwaysbp_fast      = 0;
    uint64_t            queries_zero_bypasses      = 0;
    uint64_t            queries_fallback           = 0;
    uint64_t            dst_cache_hits             = 0;
    uint64_t            dst_cache_misses           = 0;
    uint64_t            queries_bidir_cold         = 0;
    uint64_t            queries_resumable_promoted = 0;
    uint64_t            diplo_chunks_total         = 0;
    uint64_t            diplo_tls_propagated       = 0;

    AiThreadCache() noexcept = default;
    ~AiThreadCache() noexcept;
    AiThreadCache(const AiThreadCache&) = delete;
    AiThreadCache& operator=(const AiThreadCache&) = delete;
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

// Release lazily-allocated scratch buffers inside an AiThreadCache (safe on VirtualAlloc'd instances).
void release_ai_thread_cache_scratch(AiThreadCache* tc) noexcept;

// Build compact sparse GalaxyHyperlaneGraph (< 0.2 ms, zero O(N^2) allocations).
bool build_galaxy_hyperlane_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyHyperlaneGraph*        out_graph);

inline bool build_galaxy_portal_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyPortalGraph*           out_graph)
{
    return build_galaxy_hyperlane_graph(input, requested_threads, out_graph);
}

// Build merged Forward + Reverse CSR snapshot for a country's directed bypass edges in O(N + E).
bool build_country_bypass_snapshot(
    const GalaxyHyperlaneGraph&              graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryBypassSnapshot*                   out_snap);

inline bool build_country_portal_snapshot(
    const GalaxyPortalGraph&                 graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryPortalSnapshot*                   out_snap)
{
    return build_country_bypass_snapshot(graph, bypass_edges, build_weighted, out_snap);
}

// Exact Hybrid Bidirectional 4-ary Heap Dijkstra + 2nd-touch Resumable Single-Source Dijkstra
// (matches 0x0083c920 -> 0x00841cf0 lexicographic (dist, hops) bit-for-bit).
AiDistResult query_portal_weighted(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Exact Hybrid Bidirectional Level-BFS + 2nd-touch Resumable Single-Source BFS
// (matches 0x0083cc10 / 0x0083d1f0 unweighted hop count bit-for-bit).
AiDistResult query_portal_hops(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Compute LPT descending-work permutation of indices [0..count-1] (deterministic tie-break).
void compute_lpt_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t*        out_order);

// Compute interactive-safe LPT permutation for tpt == 1 when `lead_light > 0`:
// places the `lead_light` lightest indices first (so an immediate main-thread steal never
// traps D3D11 MidTickRender inside a heavy war mega-empire), followed by descending LPT.
void compute_tpt1_interactive_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t         lead_light,
    int32_t*        out_order);

// Parse MTS_AI_VERIFY environment value:
//   unset / "" / "0" / "false" / "off" -> 0
//   "1" / "true" / "on"                -> 256
//   "all"                              -> UINT64_MAX
//   positive integer N                 -> N
uint64_t parse_ai_verify_limit(const wchar_t* value);

// Expose verified hook table for verify_all.py and test_ai.cpp.
size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries);

// Thread-safe telemetry snapshot.
AiStatsSnapshot get_opt_ai_stats();

// ============================================================================
// Stage 3B Optimization Module Entry Points (MtModuleContext contract)
// ============================================================================
OptModuleResult init_opt_ai(const MtContext& ctx);
void            shutdown_opt_ai(bool process_terminating);
void            append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
