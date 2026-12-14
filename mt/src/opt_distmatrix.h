#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) Distance Matrix RVAs
// ============================================================================
// Complete machine-code audit of D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// (ImageBase 0x140000000):
//
//   Outer All-Pairs Galactic Distance Matrix Builder:
//     0x00b4fc70 .. 0x00b50005 (size 0x395)
//     Called from 4 sites (the ONLY writer of the global distance/hop matrices):
//       1) 0x002e534f (in 0x002e4cc0, galaxy init / hyperlane rebuild)
//       2) 0x0098cd25 (in 0x0098bf40, galaxy generator)
//       3) 0x00a15249 (in 0x00a15220, called by RecalcCachedData 0x002f45a0 @ 0x002f4a9f)
//       4) 0x00aa0fe0 (in 0x00aa0d90, save-game loader)
//
//   Why vanilla 0x00b4fc70 takes ~182 s on 5,000 stars and >30 min on 10,000 stars:
//     Instead of running N single-source Dijkstras O(N * E log N), 0x00b4fc70 invokes
//     ParallelFor (0x00b505a0 -> 0x00b521d0 / 0x00b507e0) over ALL O(N^2) pairs (u, v),
//     running single-pair A* (0x00b50ac0) with 3-hop CEntityPool (0x0335a398) lookups on
//     every hyperlane edge, plus allocating & copying a transient second O(N^2)
//     Euclidean heuristic cache matrix (100 MB @ 5k, 400 MB @ 10k).
//
//   Verified Global Output Layout (all in .data):
//     0x02a7da80 : CPdxArray<int64_t>            Nearest bypass distance per system (via 0x00b50060)
//     0x02a7da98 : CTriangularMatrix<int64_t>    Upper-triangular hyperlane distances (CFixedPoint x100000)
//                  - Unreachable sentinel: -100000 (0xfffffffffffe7960)
//     0x02a7dac8 : CTriangularMatrix<uint16_t>   Upper-triangular hyperlane hop counts along shortest path
//                  - Unreachable sentinel: 0xFFFF (65535)
//
//   Exact Upper-Triangular Indexing (verified in 0x00b50510, 0x00b50010, 0x00b4fc00):
//     M = CEntityPool::max_id + 1;  row_offsets.size = M - 1;  values.size = M * (M - 1) / 2
//     For 0 <= u < v < M: index = row_offsets[u] + (v - u - 1)
//
//   Exact Tie-Breaking (verified in 0x00b50fe0..0x00b51026 & 0x00b51830):
//     Shortest weighted distance (sum of int64_t hyperlane weights at [edge+0x10]),
//     tie-broken lexicographically by minimum hop count.
namespace distmatrix_rva {

// Hook target
inline constexpr uint32_t kRecalcGalacticDistanceMatrix = 0x00b4fc70u;

// Audited internal Stellaris helpers invoked directly for 100% allocator & post-pass parity
inline constexpr uint32_t kInitTriangularRowOffsets     = 0x00b50510u;
inline constexpr uint32_t kResizeFillInt64Array         = 0x00312540u;
inline constexpr uint32_t kResizeFillUint16Array        = 0x00831130u;
inline constexpr uint32_t kReserveInt64Array            = 0x0028e030u;
inline constexpr uint32_t kComputeNearestBypassDist     = 0x00b50060u;

// Audited single-pair A* (solely called by 0x00b4fc70 via 0x00b505a0 -> 0x00b507e0 / 0x00b521d0)
inline constexpr uint32_t kSinglePairAStar              = 0x00b50ac0u;

// Audited globals
inline constexpr uint32_t kGalacticObjectPoolPtr        = 0x0335a398u;
inline constexpr uint32_t kNullGalacticObjectPtr        = 0x03359b80u;
inline constexpr uint32_t kGameStatePtr                 = 0x03359b98u;
inline constexpr uint32_t kGlobalNearestBypassArr       = 0x02a7da80u;
inline constexpr uint32_t kGlobalDistMatrix             = 0x02a7da98u;
inline constexpr uint32_t kGlobalHopMatrix              = 0x02a7dac8u;
inline constexpr uint32_t kPreallocPtrArrayVtable       = 0x02536868u;

// Verified struct field offsets
inline constexpr size_t   kPoolSlotsOffset              = 0x18u;
inline constexpr size_t   kPoolCapacityOffset           = 0x20u;
inline constexpr size_t   kPoolMaxIdOffset              = 0x24u;
inline constexpr size_t   kGalObjHandleOffset           = 0x08u;
inline constexpr size_t   kGalObjHyperlanesDataOffset   = 0x650u;
inline constexpr size_t   kGalObjHyperlanesCountOffset  = 0x65cu;
inline constexpr size_t   kHyperlaneStride              = 0x20u;
inline constexpr size_t   kHyperlaneTargetHandleOffset  = 0x08u;
inline constexpr size_t   kHyperlaneWeightOffset        = 0x10u;
inline constexpr size_t   kGameStateGalMgrOffset        = 0x750u;
inline constexpr size_t   kGalMgrMaxIdOffset            = 0x10dcu;

// Verified sentinel constants
inline constexpr int64_t  kUnreachableDist              = -100000LL; // 0xfffffffffffe7960 (CFixedPoint -1.0)
inline constexpr uint16_t kUnreachableHops              = 0xFFFFu;

} // namespace distmatrix_rva

// Exact binary-compatible Clausewitz container layouts verified against stellaris.exe
template <typename T>
struct PdxArrayRaw {
    void*   vtable;
    T*      data;
    int32_t capacity;
    int32_t size;
};
static_assert(sizeof(PdxArrayRaw<int64_t>) == 24, "CPdxArray must be 24 bytes");

template <typename T>
struct PdxTriangularMatrixRaw {
    PdxArrayRaw<T>        values;
    PdxArrayRaw<uint32_t> row_offsets;
};
static_assert(sizeof(PdxTriangularMatrixRaw<int64_t>) == 48, "CTriangularMatrix must be 48 bytes");

struct DistMatrixHookSpec {
    const char* name;
    uint32_t    rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct DistMatrixStatsSnapshot {
    bool     enabled             = false;
    bool     installed           = false;
    uint32_t hooks_ok            = 0;
    uint32_t hooks_failed        = 0;
    uint32_t worker_threads      = 0;
    uint64_t calls               = 0;
    uint64_t fast_calls          = 0;
    uint64_t fallback_calls      = 0;
    double   total_ms            = 0.0;
    double   last_ms             = 0.0;
    uint32_t last_num_systems    = 0;
    uint32_t last_active_systems = 0;
    uint32_t last_num_edges      = 0;
    uint32_t last_num_components = 0;
    char     last_fallback_reason[64] = {};
    // Shadow-verification telemetry (MTS_DISTMATRIX_VERIFY=1 / all)
    uint64_t verify_limit                 = 0;
    uint64_t verify_calls                 = 0;
    uint64_t verify_total_pairs_checked   = 0;
    uint64_t verify_total_bypass_checked  = 0;
    uint64_t verify_dist_mismatches       = 0;
    uint64_t verify_hop_mismatches        = 0;
    uint64_t verify_bypass_mismatches     = 0;
    uint64_t verify_size_mismatches       = 0;
    uint64_t verify_row_offset_mismatches = 0;
    double   verify_vanilla_total_ms      = 0.0;
};

struct DistMatrixVerifyReport {
    bool     size_mismatch        = false;
    bool     row_offset_mismatch  = false;
    uint64_t total_pairs_checked  = 0;
    uint64_t total_bypass_checked = 0;
    uint64_t dist_mismatches      = 0;
    uint64_t hop_mismatches       = 0;
    uint64_t bypass_mismatches    = 0;
};

struct DistMatrixMismatchSample {
    enum class Kind : uint8_t {
        Dist   = 0,
        Hop    = 1,
        Bypass = 2
    };
    Kind    kind        = Kind::Dist;
    int32_t u           = 0;
    int32_t v           = -1; // -1 for Bypass
    int64_t fast_val    = 0;
    int64_t vanilla_val = 0;
};

// ============================================================================
// Pure Flat-CSR Parallel All-Pairs Shortest Path Solver
// ============================================================================
// Exposed cleanly in the header so mt/test/test_distmatrix.cpp exercises the
// EXACT production solver binary code (zero duplicated logic).

struct CsrEdge {
    int64_t  weight; // non-negative CFixedPoint edge weight
    uint32_t to;     // destination node index in [0, num_nodes)
    uint32_t pad;
};
static_assert(sizeof(CsrEdge) == 16, "CsrEdge must be 16 bytes for 4-per-cacheline packing");

struct CsrGraph {
    int32_t               num_nodes    = 0;
    std::vector<uint32_t> row_ptr;       // size num_nodes + 1
    std::vector<CsrEdge>  edges;         // flat outgoing edges (deduplicated min-weight, no self-loops)
    std::vector<uint8_t>  is_endpoint;   // size num_nodes (1 iff system valid & raw hyperlane count > 0)
    bool                  is_symmetric = false;
};

struct CsrSolveMetrics {
    uint32_t num_components = 0;
    uint32_t sources_solved = 0;
    uint32_t threads_used   = 0;
};

// Helper: populate upper-triangular row_offsets[0..M-2] identically to 0x00b50510.
// Returns total upper-triangular entries M * (M - 1) / 2.
uint32_t build_triangular_row_offsets(int32_t num_nodes, uint32_t* out_row_offsets);

// Solve exact All-Pairs Shortest Path (weighted distance, tie-broken by min hops)
// over a flat CSR graph and write into upper-triangular dist_values / hop_values.
// Precondition:
//   - dist_values[0..total-1] pre-initialized to distmatrix_rva::kUnreachableDist (-100000)
//   - hop_values[0..total-1]  pre-initialized to distmatrix_rva::kUnreachableHops  (0xFFFF)
//   - row_offsets[0..M-2]     populated via build_triangular_row_offsets / 0x00b50510
//   - graph.is_symmetric == true and all edge weights >= 0 (no overflow)
// Returns true on success.
bool solve_apsp_csr_parallel(
    const CsrGraph&  graph,
    const uint32_t*  row_offsets,
    int64_t*         dist_values,
    uint16_t*        hop_values,
    uint32_t         requested_threads,
    CsrSolveMetrics* out_metrics = nullptr);

struct DistMatrixPoolLayout {
    size_t pool_slots_off        = distmatrix_rva::kPoolSlotsOffset;
    size_t pool_cap_off          = distmatrix_rva::kPoolCapacityOffset;
    size_t gal_obj_handle_off    = distmatrix_rva::kGalObjHandleOffset;
    size_t gal_obj_hl_data_off   = distmatrix_rva::kGalObjHyperlanesDataOffset;
    size_t gal_obj_hl_count_off  = distmatrix_rva::kGalObjHyperlanesCountOffset;
    size_t hl_stride             = distmatrix_rva::kHyperlaneStride;
    size_t hl_target_off         = distmatrix_rva::kHyperlaneTargetHandleOffset;
    size_t hl_weight_off         = distmatrix_rva::kHyperlaneWeightOffset;
};

// Extract and validate a flat CSR graph from Stellaris's exact CEntityPool / CGalacticObject
// memory layout (+0x18 slots, +0x20 cap, +0x24 max_id, +0x08 handle, +0x650 edges, +0x65c count).
// Returns false with *out_fail_reason set if any precondition fails (triggering safe fallback).
bool extract_and_validate_csr_from_pool(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   num_nodes,
    const std::vector<void*>& systems,
    CsrGraph*                 out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason);

// Layout-parameterized CSR extractor shared between Windows v4.6.2 and macOS Cygnus v4.5.2.
bool extract_and_validate_csr_with_layout(
    const uint8_t*              pool,
    void*                       null_obj,
    int32_t                     num_nodes,
    const std::vector<void*>&   systems,
    const DistMatrixPoolLayout& layout,
    CsrGraph*                   out_graph,
    uint32_t*                   out_active_systems,
    const char**                out_fail_reason);

// Parse MTS_DISTMATRIX_VERIFY environment value:
//   unset / "" / "0" / "false" / "off" -> 0 (disabled)
//   "1" / "true" / "on" / "first"      -> 1 (verify 1st fast call)
//   "all"                              -> UINT64_MAX (verify every fast call)
//   positive integer N                 -> N (verify first N fast calls)
uint64_t parse_distmatrix_verify_limit(const wchar_t* value);

// Byte-exact entry-by-entry comparison of fast CSR vs vanilla 0x00b4fc70 snapshots
// across all 3 global output arrays (0x02a7da98 dists, 0x02a7dac8 hops, 0x02a7da80 bypass)
// plus both triangular row_offsets tables. Records up to max_samples_per_kind mismatches per kind.
DistMatrixVerifyReport compare_distmatrix_snapshots(
    int32_t                                num_nodes,
    const uint32_t*                        fast_dist_row_offsets,
    int32_t                                fast_dist_row_offsets_size,
    const int64_t*                         fast_dists,
    int32_t                                fast_dists_size,
    const uint32_t*                        fast_hop_row_offsets,
    int32_t                                fast_hop_row_offsets_size,
    const uint16_t*                        fast_hops,
    int32_t                                fast_hops_size,
    const int64_t*                         fast_bypass,
    int32_t                                fast_bypass_size,
    const uint32_t*                        van_dist_row_offsets,
    int32_t                                van_dist_row_offsets_size,
    const int64_t*                         van_dists,
    int32_t                                van_dists_size,
    const uint32_t*                        van_hop_row_offsets,
    int32_t                                van_hop_row_offsets_size,
    const uint16_t*                        van_hops,
    int32_t                                van_hops_size,
    const int64_t*                         van_bypass,
    int32_t                                van_bypass_size,
    std::vector<DistMatrixMismatchSample>* out_samples,
    size_t                                 max_samples_per_kind = 10);

// Inspect audited Stellaris hook spec table (1 entry: 0x00b4fc70).
const DistMatrixHookSpec* get_stellaris_distmatrix_hook_specs(size_t* out_count);

// Thread-safe snapshot of module telemetry.
DistMatrixStatsSnapshot get_opt_distmatrix_stats();

} // namespace mts
