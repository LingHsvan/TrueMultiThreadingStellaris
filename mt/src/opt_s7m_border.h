#pragma once

#include "mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>
#include <windows.h>

namespace mts {
namespace s7m {

// ============================================================================
// S7M6: Multi-Source CSR Border Distance (Stellaris v4.6.2 / 9281)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000:
//
//   1. 0x00bbb420 (CCountryBorders::GetBorderDistance, size=0x6d..0x248, pdata=True):
//        - Calls SharesBorder (0x00bbad10); returns 0 immediately if bordering.
//        - Otherwise scans ALL pairs (s_A in country_A+0x3388, s_B in country_B+0x3388):
//          * If sys_A == sys_B -> candidate 0.
//          * Else if (country_A+0x18)->vt[1]() and usable_bypasses > 0 and
//            GetSystemDistanceWeightedWithBypasses (0x0083c920) != -100000 -> uses
//            travel-time weighted distance (0x00854040 hyperlanes + 0x008541ee bypasses).
//          * Else -> reads static Euclidean hyperlane distance matrix 0x02a7da98 via 0x00b50010.
//        - Initial min is INT32_MAX * 100000 (0x0000c34ffffe7960LL).
//        - Rounds final min_dist to nearest integer: (min_dist + 50000) / 100000.
//
//   2. 0x00bbbb30 (CCountryBorders::GetBorderDistanceToSystem, enclosing function
//      entry of .pdata split-unwind chunk 0x00bbbb5a, pdata=True):
//        - If owned_systems.size == 0 -> returns 0 immediately.
//        - Loops s_A in country_A+0x3388:
//          * If hop_matrix.values.size == 0 or !s_A->vt[1]() or !target->vt[1]() -> 0xFFFF.
//          * Else if s_A == target -> 0.
//          * Else if (country_A+0x18)->vt[1]() and
//            GetSystemDistanceAlwaysBypassHops (0x0083d1f0) != 0xFFFF -> uses bypass BFS hops
//            (base hyperlanes + usable_bypasses + always_active bypasses [type+0x666]).
//          * Else -> reads static global hop matrix 0x02a7dac8 via 0x00b4fc00.
//        - Preserves exact vanilla loop accumulator (`if (cand < best || best == 0) best = cand;`
//          starting from `best = 0`).
// ============================================================================

namespace border_rva {

// Exclusive hook targets (zero overlap with all other Stage 3A-7A modules)
inline constexpr uint32_t kGetBorderDistance         = 0x00bbb420u; // CCountryBorders::GetBorderDistance
inline constexpr uint32_t kGetBorderDistanceToSystem = 0x00bbbb30u; // Enclosing prologue of 0x00bbbb5a

// Audited internal helpers (called/verified directly, NEVER hooked by S7M6)
inline constexpr uint32_t kSharesBorder              = 0x00bbad10u;
inline constexpr uint32_t kGetGlobalDistMatrixPtr    = 0x00b50010u;
inline constexpr uint32_t kGetGlobalHopMatrix        = 0x00b4fc00u;
inline constexpr uint32_t kFnRetTrue                 = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kFnRetFalse                = 0x0016e4b0u; // xor al, al; ret

// Audited globals
inline constexpr uint32_t kGameStatePtr              = 0x03359b98u;
inline constexpr uint32_t kGalObjPoolPtr             = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr             = 0x03359b80u;
inline constexpr uint32_t kBypassPoolPtr             = 0x0335a228u;
inline constexpr uint32_t kNullBypassPtr             = 0x03359050u;
inline constexpr uint32_t kGlobalDistMatrix          = 0x02a7da98u; // CTriangularMatrix<int64_t>
inline constexpr uint32_t kGlobalHopMatrix           = 0x02a7dac8u; // CTriangularMatrix<uint16_t>
inline constexpr uint32_t kHyperlaneBaseCostPtr      = 0x03396940u; // int64_t
inline constexpr uint32_t kHyperlaneBaseSpeedPtr     = 0x03396938u; // int64_t

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff              = 0x18u;
inline constexpr size_t   kPoolCapOff                = 0x20u;
inline constexpr size_t   kPoolMaxIdOff              = 0x24u;

inline constexpr size_t   kGameStateDateTicksOff     = 0x0c0u;      // int32_t
inline constexpr size_t   kGameStateAllBpDataOff     = 0x578u;      // uint32_t*
inline constexpr size_t   kGameStateAllBpCntOff      = 0x584u;      // int32_t

inline constexpr size_t   kTriMatValuesDataOff       = 0x08u;
inline constexpr size_t   kTriMatValuesSizeOff       = 0x14u;
inline constexpr size_t   kTriMatRowOffDataOff       = 0x20u;
inline constexpr size_t   kTriMatRowOffSizeOff       = 0x2cu;

inline constexpr size_t   kBordersCountryPtrOff      = 0x00u;       // CCountry* at [borders+0x00]
inline constexpr size_t   kBordersSysDataOff         = 0x28u;       // uint32_t* at [borders+0x28]
inline constexpr size_t   kBordersSysCntOff          = 0x34u;       // int32_t   at [borders+0x34]

inline constexpr size_t   kCountryIfaceOff           = 0x18u;       // bypass interface subobject
inline constexpr size_t   kCountryHandleOff          = 0x20u;       // uint32_t
inline constexpr size_t   kCountryBordersOff         = 0x3360u;
inline constexpr size_t   kCountryBordersSysDataOff  = 0x3388u;     // uint32_t*
inline constexpr size_t   kCountryBordersSysCntOff   = 0x3394u;     // int32_t
inline constexpr size_t   kCountryUsableBpDataOff    = 0x3978u;     // uint32_t*
inline constexpr size_t   kCountryUsableBpCntOff     = 0x3984u;     // int32_t

inline constexpr size_t   kGalObjHandleOff           = 0x08u;
inline constexpr size_t   kGalObjHyperDataOff        = 0x650u;
inline constexpr size_t   kGalObjHyperCntOff         = 0x65cu;
inline constexpr size_t   kHyperlaneStride           = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff        = 0x08u;
inline constexpr size_t   kHyperlaneWeightOff        = 0x10u;
inline constexpr size_t   kGalObjBpDataOff           = 0x670u;
inline constexpr size_t   kGalObjBpCntOff            = 0x67cu;

inline constexpr size_t   kBypassHandleOff           = 0x08u;
inline constexpr size_t   kBypassConnDataOff         = 0x40u;
inline constexpr size_t   kBypassConnCntOff          = 0x4cu;
inline constexpr size_t   kBypassTypePtrOff          = 0x50u;
inline constexpr size_t   kBypassSystemOff           = 0x78u;
inline constexpr size_t   kBpTypeWindupOff           = 0x640u;
inline constexpr size_t   kBpTypeWinddownOff         = 0x644u;
inline constexpr size_t   kBpTypeAlwaysFlagOff       = 0x666u;

// Verified constants & sentinels
inline constexpr int64_t  kFixedOne                  = 100000LL;
inline constexpr int64_t  kFixedHalf                 = 50000LL;
inline constexpr int64_t  kUnreachableDist           = -100000LL;
inline constexpr uint16_t kUnreachableHops           = 0xFFFFu;
inline constexpr int64_t  kVanillaMaxDistFixed       = 0x0000c34ffffe7960LL; // INT32_MAX * 100000LL
inline constexpr int32_t  kMaxBorderNodes            = 16384;
inline constexpr uint32_t kMaxCountrySlots           = 2048u;

} // namespace border_rva

struct S7BorderVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S7BorderStatsSnapshot {
    bool     enabled                 = false;
    bool     installed               = false;
    uint32_t hooks_ok                = 0;
    uint32_t hooks_failed            = 0;
    uint64_t base_graph_builds       = 0;
    uint64_t global_bp_refreshes     = 0;
    uint64_t weighted_table_builds   = 0;
    uint64_t hops_table_builds       = 0;
    uint64_t unsupported_sentinels   = 0;
    uint64_t border_dist_fast        = 0;
    uint64_t border_dist_shares_zero = 0;
    uint64_t border_dist_empty_max   = 0;
    uint64_t border_dist_fallback    = 0;
    uint64_t to_sys_fast             = 0;
    uint64_t to_sys_owned_quirk      = 0;
    uint64_t to_sys_empty_zero       = 0;
    uint64_t to_sys_fallback         = 0;
    uint64_t thread_cache_hits       = 0;
    uint64_t thread_cache_misses     = 0;
    uint64_t verify_limit            = 0;
    uint64_t verify_checks           = 0;
    uint64_t verify_mismatches       = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Data Structures & Solvers
// ============================================================================

struct S7BorderBaseGraph {
    uint64_t              epoch             = 0;
    const void*           dist_mat_data     = nullptr;
    int32_t               dist_mat_size     = 0;
    const void*           dist_row_data     = nullptr;
    int32_t               dist_row_size     = 0;
    const void*           hop_mat_data      = nullptr;
    int32_t               hop_mat_size      = 0;
    const void*           hop_row_data      = nullptr;
    int32_t               hop_row_size      = 0;
    int64_t               base_cost_global  = 0;
    int64_t               base_speed_global = 0;
    int32_t               num_nodes         = 0;
    bool                  is_raw_symmetric  = false;
    bool                  unsupported       = false;
    std::vector<uint32_t> row_ptr;
    std::vector<uint32_t> edge_to;
    std::vector<int64_t>  edge_raw_cost;
    std::vector<int64_t>  edge_travel_cost;
};

struct S7BorderDirectedBypass {
    int32_t src_sys       = -1;
    int32_t dst_sys       = -1;
    int64_t weighted_cost = 0;
};

struct S7BorderCountryCsr {
    int32_t               num_nodes = 0;
    bool                  has_costs = false;
    std::vector<uint32_t> fwd_row_ptr;
    std::vector<uint32_t> fwd_to;
    std::vector<int64_t>  fwd_cost;
};

struct S7BorderWeightedTable {
    uint64_t             uid           = 0;
    uint64_t             base_epoch    = 0;
    uint64_t             bp_epoch      = 0;
    uint64_t             owned_hash    = 0;
    uint64_t             ub_hash       = 0;
    int32_t              num_nodes     = 0;
    bool                 bypass_active = false;
    bool                 unsupported   = false;
    std::vector<int64_t> dist;
};

struct S7BorderHopsTable {
    uint64_t                                 uid               = 0;
    uint64_t                                 base_epoch        = 0;
    uint64_t                                 bp_epoch          = 0;
    uint64_t                                 owned_hash        = 0;
    uint64_t                                 ub_hash           = 0;
    int32_t                                  num_nodes         = 0;
    bool                                     bypass_active     = false;
    bool                                     unsupported       = false;
    bool                                     has_invalid_src   = false;
    int32_t                                  last_valid_source = -1;
    std::vector<uint16_t>                    hops;
    std::vector<uint8_t>                     is_source;
    std::vector<int32_t>                     ordered_sources;
    std::shared_ptr<const S7BorderCountryCsr> csr;
};

struct S7BorderTriangularHopsView {
    const uint16_t* values           = nullptr;
    int32_t         values_size      = 0;
    const uint32_t* row_offsets      = nullptr;
    int32_t         row_offsets_size = 0;
};

struct S7BorderTriangularDistView {
    const int64_t*  values           = nullptr;
    int32_t         values_size      = 0;
    const uint32_t* row_offsets      = nullptr;
    int32_t         row_offsets_size = 0;
};

// Bit-exact match to 0x00854040..0x00854176 hyperlane travel cost.
int64_t s7m_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) noexcept;

// Bit-exact match to 0x008541ee..0x00854209 bypass travel cost.
inline int64_t s7m_calc_bypass_travel_cost(int32_t windup, int32_t winddown) noexcept {
    const int32_t sum = windup + winddown;
    return (static_cast<int64_t>(sum) + 1LL) * border_rva::kFixedOne;
}

// Bit-exact match to 0x00bbb61d..0x00bbb65f fixed-point rounding to int32.
inline int32_t s7m_round_fixed_to_int32(int64_t min_dist_fixed) noexcept {
    const int64_t adj = (min_dist_fixed < 0)
        ? (min_dist_fixed - border_rva::kFixedHalf)
        : (min_dist_fixed + border_rva::kFixedHalf);
    return static_cast<int32_t>(adj / border_rva::kFixedOne);
}

uint64_t s7m_hash_u32_slice(const uint32_t* data, int32_t count) noexcept;
uint64_t parse_s7m_verify_limit(const wchar_t* value);

bool build_s7_base_graph(
    int32_t                       num_nodes,
    const std::vector<uint32_t>&  row_ptr,
    const std::vector<uint32_t>&  edge_to,
    const std::vector<int64_t>&   edge_raw_cost,
    int64_t                       base_cost_global,
    int64_t                       base_speed_global,
    uint64_t                      epoch,
    S7BorderBaseGraph*            out);

bool build_s7_country_csr(
    const S7BorderBaseGraph&                  base,
    const std::vector<S7BorderDirectedBypass>& bypasses,
    bool                                      weighted,
    bool                                      use_raw_weights,
    S7BorderCountryCsr*                       out);

bool solve_multisource_weighted(
    const S7BorderCountryCsr&   csr,
    const std::vector<int32_t>& valid_sources,
    S7BorderWeightedTable*      out);

bool solve_multisource_hops_bfs(
    const std::shared_ptr<const S7BorderCountryCsr>& csr,
    const std::vector<int32_t>&                      ordered_sources,
    S7BorderHopsTable*                               out);

bool solve_multisource_hops_matrix(
    const S7BorderTriangularHopsView& mat,
    int32_t                           num_nodes,
    const std::vector<int32_t>&       ordered_sources,
    S7BorderHopsTable*                out);

int32_t eval_border_distance_weighted(
    const S7BorderWeightedTable& table,
    const int32_t*               target_systems,
    int32_t                      target_count) noexcept;

int32_t eval_border_distance_to_system(
    const S7BorderHopsTable&          table,
    int32_t                           target_sys,
    const S7BorderTriangularHopsView*  mat_for_zero_bp,
    std::vector<uint32_t>&            bfs_gen,
    std::vector<uint16_t>&            bfs_dist,
    std::vector<uint32_t>&            bfs_q,
    uint32_t&                         cur_gen);

// Thread-safe per-country Multi-Source cache (SRWLOCK + negative sentinels + immutable shared_ptr).
class S7BorderMultiSourceCache {
public:
    S7BorderMultiSourceCache();
    ~S7BorderMultiSourceCache();
    S7BorderMultiSourceCache(const S7BorderMultiSourceCache&) = delete;
    S7BorderMultiSourceCache& operator=(const S7BorderMultiSourceCache&) = delete;

    void reset();

    template <typename BuilderFn>
    std::shared_ptr<const S7BorderWeightedTable> get_or_build_weighted(
        uint32_t    country_id,
        uint64_t    base_epoch,
        uint64_t    bp_epoch,
        uint64_t    owned_hash,
        uint64_t    ub_hash,
        bool        bypass_active,
        BuilderFn&& builder)
    {
        if (!slots_ || country_id >= border_rva::kMaxCountrySlots) {
            return nullptr;
        }
        CountrySlot& slot = slots_[country_id];

        AcquireSRWLockShared(&slot.lock);
        std::shared_ptr<const S7BorderWeightedTable> cur =
            bypass_active ? slot.weighted_bp : slot.weighted_std;
        if (cur &&
            cur->base_epoch == base_epoch &&
            cur->bp_epoch == bp_epoch &&
            cur->owned_hash == owned_hash &&
            cur->ub_hash == ub_hash &&
            cur->bypass_active == bypass_active)
        {
            ReleaseSRWLockShared(&slot.lock);
            return cur;
        }
        ReleaseSRWLockShared(&slot.lock);

        AcquireSRWLockExclusive(&slot.lock);
        auto& slot_ref = bypass_active ? slot.weighted_bp : slot.weighted_std;
        cur = slot_ref;
        if (cur &&
            cur->base_epoch == base_epoch &&
            cur->bp_epoch == bp_epoch &&
            cur->owned_hash == owned_hash &&
            cur->ub_hash == ub_hash &&
            cur->bypass_active == bypass_active)
        {
            ReleaseSRWLockExclusive(&slot.lock);
            return cur;
        }

        std::shared_ptr<const S7BorderWeightedTable> built = builder();
        if (built) {
            slot_ref = built;
        }
        ReleaseSRWLockExclusive(&slot.lock);
        return built;
    }

    template <typename BuilderFn>
    std::shared_ptr<const S7BorderHopsTable> get_or_build_hops(
        uint32_t    country_id,
        uint64_t    base_epoch,
        uint64_t    bp_epoch,
        uint64_t    owned_hash,
        uint64_t    ub_hash,
        bool        bypass_active,
        BuilderFn&& builder)
    {
        if (!slots_ || country_id >= border_rva::kMaxCountrySlots) {
            return nullptr;
        }
        CountrySlot& slot = slots_[country_id];

        AcquireSRWLockShared(&slot.lock);
        std::shared_ptr<const S7BorderHopsTable> cur =
            bypass_active ? slot.hops_bp : slot.hops_std;
        if (cur &&
            cur->base_epoch == base_epoch &&
            cur->bp_epoch == bp_epoch &&
            cur->owned_hash == owned_hash &&
            cur->ub_hash == ub_hash &&
            cur->bypass_active == bypass_active)
        {
            ReleaseSRWLockShared(&slot.lock);
            return cur;
        }
        ReleaseSRWLockShared(&slot.lock);

        AcquireSRWLockExclusive(&slot.lock);
        auto& slot_ref = bypass_active ? slot.hops_bp : slot.hops_std;
        cur = slot_ref;
        if (cur &&
            cur->base_epoch == base_epoch &&
            cur->bp_epoch == bp_epoch &&
            cur->owned_hash == owned_hash &&
            cur->ub_hash == ub_hash &&
            cur->bypass_active == bypass_active)
        {
            ReleaseSRWLockExclusive(&slot.lock);
            return cur;
        }

        std::shared_ptr<const S7BorderHopsTable> built = builder();
        if (built) {
            slot_ref = built;
        }
        ReleaseSRWLockExclusive(&slot.lock);
        return built;
    }

private:
#pragma warning(push)
#pragma warning(disable: 4324)
    struct alignas(64) CountrySlot {
        SRWLOCK                                      lock = SRWLOCK_INIT;
        std::shared_ptr<const S7BorderWeightedTable> weighted_std;
        std::shared_ptr<const S7BorderWeightedTable> weighted_bp;
        std::shared_ptr<const S7BorderHopsTable>     hops_std;
        std::shared_ptr<const S7BorderHopsTable>     hops_bp;
    };
#pragma warning(pop)

    CountrySlot* slots_ = nullptr;
};

size_t                get_s7m_border_verify_table(const S7BorderVerifyEntry** out_entries);
S7BorderStatsSnapshot get_s7m_border_stats();

// ============================================================================
// Stage 7A Slice 4 Module Entry Points (namespace mts::s7m)
// ============================================================================
OptModuleResult init_s7m_border(const MtContext& ctx);
void            shutdown_s7m_border(bool process_terminating);
void            append_s7m_border_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace s7m
} // namespace mts
