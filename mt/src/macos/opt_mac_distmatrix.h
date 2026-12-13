#pragma once

#include "mac_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts::mac {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) macOS arm64 Distance Matrix
// ============================================================================
// Verified instruction-by-instruction against thin arm64 Mach-O slice
// (LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2, unslid ImageBase 0x100000000):
//
//   Outer All-Pairs Galactic Distance Matrix Builder:
//     CGalacticDistanceCache::UpdateHyperlaneDistances @ RVA 0x005bc4ac .. 0x005bc8f0
//     Prologue (12B):
//       0x005bc4ac: E9 23 B9 6D   stp  d9, d8, [sp, #-0x70]!
//       0x005bc4b0: FC 6F 01 A9   stp  x28, x27, [sp, #0x10]
//       0x005bc4b4: FA 67 02 A9   stp  x26, x25, [sp, #0x20]
//     Called from 0x005c303c and 0x005c30b0 with:
//       x0 = &g_GalacticDistanceCache (RVA 0x035afea0)
//       x1 = &g_pGameState->m_GalacticObjects (+0x358, CPdxArray<uint32_t>)
//
//   Verified CGalacticDistanceCache Instance & Global Layout (RVA 0x035afea0):
//     +0x00 (0x035afea0): CPdxArray<int64_t>            m_NearestBypass (24B)
//     +0x18 (0x035afeb8): CTriangularMatrix<int64_t>    m_DistMatrix    (48B)
//                         - Unreachable sentinel: -100000 (0xfffffffffffe7960)
//     +0x48 (0x035afee8): CTriangularMatrix<uint16_t>   m_HopMatrix     (48B)
//                         - Unreachable sentinel: 0xFFFF (65535)
//
//   Critical Clang/libc++ Itanium arm64 ABI Differences vs Windows MSVC x64:
//     - Polymorphic vtable[0..1] are ~T() complete & deleting destructors;
//       CGalacticObject::IsValid() is at vtable[+0x10] (vtbl[2], RVA 0x005e4880),
//       NOT vtable[+0x08]!
//     - CGalacticObject::GetSpatialCoord() is at vtable[+0x58] (RVA 0x005e4888:
//       star + 0x4c8 -> CFixedPoint (x, y) at star + 0x4d0 and star + 0x4d8).
//     - CGalacticObject::m_Hyperlanes CPdxArray<SHyperlane> is at +0x640
//       (data at +0x648, size at +0x654; shifted -0x08 vs MSVC +0x650/+0x65c).
//     - CGalacticObject::m_Bypasses CPdxArray<uint32_t> is at +0x660
//       (data at +0x668, size at +0x674; shifted -0x08 vs MSVC +0x670/+0x67c).
//     - CGameState::m_pGalacticObjectManager is at +0x730 (vs MSVC +0x750), and
//       CGalacticObjectManager::m_nMaxId is at +0x107c (vs MSVC +0x10dc).
namespace mac_distmatrix_rva {

// Hooked target RVA & verified 12-byte ARM64 prologue signature
inline constexpr uintptr_t kRvaRecalcGalacticDistanceMatrix = 0x005bc4acu;
inline constexpr uint8_t   kSigRecalcGalacticDistanceMatrix[12] = {
    0xE9, 0x23, 0xB9, 0x6D, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9
};

// Audited internal Stellaris arm64 helpers invoked directly (NEVER hooked here)
inline constexpr uintptr_t kFnInitResizeDistMatrix     = 0x005bc948u; // (CTriangularMatrix<int64_t>*, int32_t M, const int64_t* fill)
inline constexpr uintptr_t kFnInitResizeHopMatrix      = 0x005bcb68u; // (CTriangularMatrix<uint16_t>*, int32_t M, const uint16_t* fill)
inline constexpr uintptr_t kFnComputeNearestBypassDist = 0x005bcd84u; // (const PdxPreallocArray<void*>*, const CTriangularMatrix<int64_t>*, int64_t* out)
inline constexpr uintptr_t kFnSinglePairAStar          = 0x005bda58u; // Vanilla O(N^2) single-pair A* worker
inline constexpr uintptr_t kFnPdxAlloc                 = 0x02bdba54u; // Clausewitz array heap allocator stub

// Audited Stellaris arm64 globals (__data / __common / __bss)
inline constexpr uintptr_t kGlobalGalacticObjectPoolPtr = 0x035aa848u; // CEntityPool<CGalacticObject>*
inline constexpr uintptr_t kGlobalNullGalacticObjectPtr = 0x035aa760u; // CGalacticObject* null sentinel
inline constexpr uintptr_t kGlobalGameStatePtr          = 0x035f81f8u; // CGameState*
inline constexpr uintptr_t kGlobalDistCache             = 0x035afea0u; // CGalacticDistanceCache singleton
inline constexpr uintptr_t kGlobalNearestBypassArr      = 0x035afea0u; // +0x00 CPdxArray<int64_t>
inline constexpr uintptr_t kGlobalDistMatrix            = 0x035afeb8u; // +0x18 CTriangularMatrix<int64_t>
inline constexpr uintptr_t kGlobalHopMatrix             = 0x035afee8u; // +0x48 CTriangularMatrix<uint16_t>
inline constexpr uintptr_t kGlobalPreallocPtrArrVtable  = 0x032ffc30u; // 0x032ffc20 + 0x10 (Itanium vtable address point)

// Verified arm64 struct field offsets
inline constexpr size_t    kCacheNearestBypassOff       = 0x00u;
inline constexpr size_t    kCacheDistMatrixOff          = 0x18u;
inline constexpr size_t    kCacheHopMatrixOff           = 0x48u;

inline constexpr size_t    kPoolSlotsOffset             = 0x18u;
inline constexpr size_t    kPoolCapacityOffset          = 0x20u;
inline constexpr size_t    kPoolMaxIdOffset             = 0x24u;

inline constexpr size_t    kGalObjVtblIsValidOffset     = 0x10u; // Itanium vtbl[2] (0x005e4880)
inline constexpr size_t    kGalObjVtblGetPosOffset      = 0x58u; // Itanium vtbl[11] (0x005e4888 -> +0x4c8)
inline constexpr size_t    kGalObjHandleOffset          = 0x08u;
inline constexpr size_t    kGalObjPosXOffset            = 0x4d0u; // CFixedPoint int64_t X ([star + 0x4c8 + 0x08])
inline constexpr size_t    kGalObjPosYOffset            = 0x4d8u; // CFixedPoint int64_t Y ([star + 0x4c8 + 0x10])
inline constexpr size_t    kGalObjHyperlanesDataOffset  = 0x648u; // SHyperlane*
inline constexpr size_t    kGalObjHyperlanesCountOffset = 0x654u; // int32_t
inline constexpr size_t    kGalObjBypassesDataOffset    = 0x668u; // uint32_t*
inline constexpr size_t    kGalObjBypassesCountOffset   = 0x674u; // int32_t

inline constexpr size_t    kHyperlaneStride             = 0x20u;
inline constexpr size_t    kHyperlaneTargetHandleOffset = 0x08u;
inline constexpr size_t    kHyperlaneWeightOffset       = 0x10u;

inline constexpr size_t    kGameStateGalObjsOffset      = 0x358u; // CPdxArray<uint32_t>
inline constexpr size_t    kGameStateGalMgrOffset       = 0x730u; // CGalacticObjectManager*
inline constexpr size_t    kGalMgrMaxIdOffset           = 0x107cu; // int32_t

// Verified sentinel constants
inline constexpr int64_t   kUnreachableDist             = -100000LL; // 0xfffffffffffe7960
inline constexpr uint16_t  kUnreachableHops             = 0xFFFFu;

} // namespace mac_distmatrix_rva

// Exact binary-compatible Clausewitz container layouts verified against stellaris_arm64
template <typename T>
struct MacPdxArrayRaw {
    void*   vtable;
    T*      data;
    int32_t capacity;
    int32_t size;
};
static_assert(sizeof(MacPdxArrayRaw<int64_t>) == 24, "CPdxArray must be 24 bytes on arm64");

template <typename T>
struct MacPdxPreallocArrayRaw {
    void*   vtable;
    T*      data;
    int32_t capacity;
    int32_t size;
    T*      prealloc_buf;
    uint8_t is_prealloc;
    uint8_t pad[7];
};
static_assert(sizeof(MacPdxPreallocArrayRaw<void*>) == 40, "CPdxPreAllocatedArray must be 40 bytes on arm64");

template <typename T>
struct MacPdxTriangularMatrixRaw {
    MacPdxArrayRaw<T>        values;
    MacPdxArrayRaw<uint32_t> row_offsets;
};
static_assert(sizeof(MacPdxTriangularMatrixRaw<int64_t>) == 48, "CTriangularMatrix must be 48 bytes on arm64");

struct MacGalacticDistanceCacheRaw {
    MacPdxArrayRaw<int64_t>             nearest_bypass; // +0x00
    MacPdxTriangularMatrixRaw<int64_t>  dist_mat;       // +0x18
    MacPdxTriangularMatrixRaw<uint16_t> hop_mat;        // +0x48
};
static_assert(sizeof(MacGalacticDistanceCacheRaw) == 120, "CGalacticDistanceCache must be 120 bytes on arm64");

struct MacDistMatrixHookSpec {
    const char* name;
    uintptr_t   rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct MacDistMatrixStatsSnapshot {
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
    // Shadow-verification telemetry (MTS_DISTMATRIX_VERIFY=1|all|N)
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

struct MacDistMatrixVerifyReport {
    bool     size_mismatch        = false;
    bool     row_offset_mismatch  = false;
    uint64_t total_pairs_checked  = 0;
    uint64_t total_bypass_checked = 0;
    uint64_t dist_mismatches      = 0;
    uint64_t hop_mismatches       = 0;
    uint64_t bypass_mismatches    = 0;
};

struct MacDistMatrixMismatchSample {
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
// Pure Flat-CSR Parallel All-Pairs Shortest Path Solver (Apple Silicon Tuned)
// ============================================================================

struct MacCsrEdge {
    int64_t  weight; // non-negative CFixedPoint edge weight
    uint32_t to;     // destination node index in [0, num_nodes)
    uint32_t pad;
};
static_assert(sizeof(MacCsrEdge) == 16, "MacCsrEdge must be 16 bytes (8 per 128B Apple cacheline)");

struct MacCsrGraph {
    int32_t                  num_nodes    = 0;
    std::vector<uint32_t>    row_ptr;       // size num_nodes + 1
    std::vector<MacCsrEdge>  edges;         // flat outgoing edges (deduplicated min-weight, no self-loops)
    std::vector<uint8_t>     is_endpoint;   // size num_nodes (1 iff system valid & raw hyperlane count > 0)
    bool                     is_symmetric = false;
};

struct MacCsrSolveMetrics {
    uint32_t num_components = 0;
    uint32_t sources_solved = 0;
    uint32_t threads_used   = 0;
};

uint32_t build_mac_triangular_row_offsets(int32_t num_nodes, uint32_t* out_row_offsets);

bool solve_mac_apsp_csr_parallel(
    const MacCsrGraph&  graph,
    const uint32_t*     row_offsets,
    int64_t*            dist_values,
    uint16_t*           hop_values,
    uint32_t            requested_threads,
    MacCsrSolveMetrics* out_metrics = nullptr);

bool extract_and_validate_mac_csr_from_pool(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   num_nodes,
    const std::vector<void*>& systems,
    MacCsrGraph*              out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason);

uint64_t parse_mac_distmatrix_verify_limit(const char* value);

MacDistMatrixVerifyReport compare_mac_distmatrix_snapshots(
    int32_t                                   num_nodes,
    const uint32_t*                           fast_dist_row_offsets,
    int32_t                                   fast_dist_row_offsets_size,
    const int64_t*                            fast_dists,
    int32_t                                   fast_dists_size,
    const uint32_t*                           fast_hop_row_offsets,
    int32_t                                   fast_hop_row_offsets_size,
    const uint16_t*                           fast_hops,
    int32_t                                   fast_hops_size,
    const int64_t*                            fast_bypass,
    int32_t                                   fast_bypass_size,
    const uint32_t*                           van_dist_row_offsets,
    int32_t                                   van_dist_row_offsets_size,
    const int64_t*                            van_dists,
    int32_t                                   van_dists_size,
    const uint32_t*                           van_hop_row_offsets,
    int32_t                                   van_hop_row_offsets_size,
    const uint16_t*                           van_hops,
    int32_t                                   van_hops_size,
    const int64_t*                            van_bypass,
    int32_t                                   van_bypass_size,
    std::vector<MacDistMatrixMismatchSample>* out_samples,
    size_t                                    max_samples_per_kind = 10);

const MacDistMatrixHookSpec* get_mac_distmatrix_hook_specs(size_t* out_count);
MacDistMatrixStatsSnapshot   get_opt_mac_distmatrix_stats();

// Shared Stage M2 contract entry points
MacModuleStatus init_opt_mac_distmatrix(const MacContext& ctx);
void            shutdown_opt_mac_distmatrix();

} // namespace mts::mac
