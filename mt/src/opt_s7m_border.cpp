#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7m_border.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <memory>
#include <new>
#include <vector>

namespace mts {
namespace s7m {

// ============================================================================
// Verified 12-Byte Function Prologues (Stellaris Corona Borealis v4.6.2 / 9281)
// ============================================================================
namespace {

constexpr uint8_t kSigGetBorderDistance[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x56, 0x57, 0x48, 0x83, 0xec, 0x68, 0x48
};
constexpr uint8_t kSigGetBorderDistanceToSystem[12] = {
    0x40, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec
};

constexpr S7BorderVerifyEntry kS7BorderVerifyTable[] = {
    { "S7M6a_GetBorderDistance",         border_rva::kGetBorderDistance,         kSigGetBorderDistance,         sizeof(kSigGetBorderDistance),         false },
    { "S7M6b_GetBorderDistanceToSystem", border_rva::kGetBorderDistanceToSystem, kSigGetBorderDistanceToSystem, sizeof(kSigGetBorderDistanceToSystem), false },
};

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxBorderThreads  = 256u;
constexpr size_t   kThreadRingSize    = 64u;

std::atomic<uint64_t> g_next_table_uid{ 1u };

static bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x5A5A24681357A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

// ============================================================================
// 4-ary Min-Heap for Multi-Source Weighted Dijkstra
// ============================================================================

struct S7HeapEntry {
    int64_t  dist;
    uint32_t node;
    uint32_t pad;
};
static_assert(sizeof(S7HeapEntry) == 16, "S7HeapEntry must be 16 bytes");

static inline void heap4_push(std::vector<S7HeapEntry>& h, const S7HeapEntry& val) {
    size_t pos = h.size();
    h.push_back(val);
    S7HeapEntry* const d = h.data();
    while (pos > 0u) {
        const size_t par = (pos - 1u) >> 2u;
        if (val.dist >= d[par].dist) {
            break;
        }
        d[pos] = d[par];
        pos = par;
    }
    d[pos] = val;
}

static inline S7HeapEntry heap4_pop(std::vector<S7HeapEntry>& h) noexcept {
    S7HeapEntry* const d = h.data();
    const S7HeapEntry top  = d[0];
    const S7HeapEntry last = h.back();
    h.pop_back();
    const size_t sz = h.size();
    if (sz > 0u) {
        size_t pos = 0u;
        for (;;) {
            const size_t c0 = (pos << 2u) + 1u;
            if (c0 >= sz) {
                break;
            }
            size_t best = c0;
            const size_t c_end = (c0 + 4u <= sz) ? (c0 + 4u) : sz;
            for (size_t c = c0 + 1u; c < c_end; ++c) {
                if (d[c].dist < d[best].dist) {
                    best = c;
                }
            }
            if (last.dist <= d[best].dist) {
                break;
            }
            d[pos] = d[best];
            pos = best;
        }
        d[pos] = last;
    }
    return top;
}

static inline uint16_t read_tri_hop_unchecked(
    const S7BorderTriangularHopsView& mat,
    int32_t                          u,
    int32_t                          v) noexcept
{
    if (u == v) {
        return 0u;
    }
    const uint32_t lo = static_cast<uint32_t>((u < v) ? u : v);
    const uint32_t hi = static_cast<uint32_t>((u < v) ? v : u);
    const uint32_t idx = mat.row_offsets[lo] + (hi - lo - 1u);
    return mat.values[idx];
}

} // namespace

// ============================================================================
// Pure Core Algorithms (shared directly with mt/test/test_s7m_border.cpp)
// ============================================================================

int64_t s7m_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) noexcept {
    const int64_t base_c = base_cost_global + border_rva::kFixedOne;
    if (base_speed_global == 0) {
        // 0x00854093: mov ecx, 0xffffffff (zero-extended 64-bit); lea rax, [rbx + rcx]
        return base_c + 0x00000000FFFFFFFFLL;
    }
    const uint64_t shifted = static_cast<uint64_t>(raw_weight) + 0x53e2d6238da3ULL;
    if (shifted <= 0xa7c5ac471b46ULL) {
        return base_c + (raw_weight * border_rva::kFixedOne) / base_speed_global;
    }
    const int64_t abs_speed = (base_speed_global < 0) ? -base_speed_global : base_speed_global;
    if (abs_speed >= 10000000000LL) {
        return base_c + raw_weight / (base_speed_global / border_rva::kFixedOne);
    }
    const int64_t q1        = raw_weight / border_rva::kFixedOne;
    const int64_t q1_scaled = q1 * border_rva::kFixedOne;
    const int64_t rem1      = raw_weight - q1_scaled;
    const int64_t d1        = q1_scaled / base_speed_global;
    const int64_t r1        = q1_scaled % base_speed_global;
    const int64_t part1     = (rem1 * border_rva::kFixedOne) / base_speed_global;
    const int64_t part2     = (r1 * border_rva::kFixedOne) / base_speed_global;
    return base_c + part1 + part2 + d1 * border_rva::kFixedOne;
}

uint64_t s7m_hash_u32_slice(const uint32_t* data, int32_t count) noexcept {
    uint64_t h = 14695981039346656037ULL;
    if (count <= 0 || !data) {
        return fnv1a_mix_u64(h, static_cast<uint64_t>(count));
    }
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(count));
    int32_t i = 0;
    for (; i + 1 < count; i += 2) {
        const uint64_t pair = static_cast<uint64_t>(data[i]) | (static_cast<uint64_t>(data[i + 1]) << 32u);
        h = fnv1a_mix_u64(h, pair);
    }
    if (i < count) {
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(data[i]));
    }
    return h;
}

uint64_t parse_s7m_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') {
        return 0u;
    }
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 || _wcsicmp(value, L"off") == 0) {
        return 0u;
    }
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 || _wcsicmp(value, L"all") == 0) {
        return UINT64_MAX;
    }
    wchar_t* endp = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) {
        return 0u;
    }
    return static_cast<uint64_t>(parsed);
}

bool build_s7_base_graph(
    int32_t                      num_nodes,
    const std::vector<uint32_t>& row_ptr,
    const std::vector<uint32_t>& edge_to,
    const std::vector<int64_t>&  edge_raw_cost,
    int64_t                      base_cost_global,
    int64_t                      base_speed_global,
    uint64_t                     epoch,
    S7BorderBaseGraph*           out)
{
    if (!out || num_nodes <= 0 || num_nodes > border_rva::kMaxBorderNodes) {
        return false;
    }
    if (row_ptr.size() != static_cast<size_t>(num_nodes) + 1u) {
        return false;
    }
    if (row_ptr[0] != 0u || row_ptr[static_cast<size_t>(num_nodes)] != edge_to.size() ||
        edge_to.size() != edge_raw_cost.size()) {
        return false;
    }
    if (base_speed_global < 0) {
        return false;
    }

    out->epoch             = epoch;
    out->base_cost_global  = base_cost_global;
    out->base_speed_global = base_speed_global;
    out->num_nodes         = num_nodes;
    out->unsupported       = false;
    out->row_ptr.assign(static_cast<size_t>(num_nodes) + 1u, 0u);
    out->edge_to.clear();
    out->edge_raw_cost.clear();
    out->edge_travel_cost.clear();
    out->edge_to.reserve(edge_to.size());
    out->edge_raw_cost.reserve(edge_to.size());
    out->edge_travel_cost.reserve(edge_to.size());

    struct RawEdge {
        uint32_t to;
        int64_t  raw_cost;
        int64_t  travel_cost;
    };
    std::vector<RawEdge> tmp;
    tmp.reserve(16u);

    for (int32_t u = 0; u < num_nodes; ++u) {
        const uint32_t eb = row_ptr[static_cast<size_t>(u)];
        const uint32_t ee = row_ptr[static_cast<size_t>(u) + 1u];
        if (ee < eb || ee > edge_to.size()) {
            return false;
        }
        out->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out->edge_to.size());
        if (eb == ee) {
            continue;
        }

        tmp.clear();
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = edge_to[ei];
            const int64_t  rw = edge_raw_cost[ei];
            if (v >= static_cast<uint32_t>(num_nodes) || rw < 0LL) {
                return false;
            }
            if (v == static_cast<uint32_t>(u)) {
                continue;
            }
            const int64_t tw = s7m_calc_hyperlane_travel_cost(rw, base_cost_global, base_speed_global);
            if (tw <= 0LL) {
                return false;
            }
            tmp.push_back({ v, rw, tw });
        }

        std::sort(tmp.begin(), tmp.end(), [](const RawEdge& a, const RawEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.raw_cost < b.raw_cost;
        });

        for (size_t i = 0u; i < tmp.size(); ++i) {
            if (i == 0u || tmp[i].to != tmp[i - 1u].to) {
                out->edge_to.push_back(tmp[i].to);
                out->edge_raw_cost.push_back(tmp[i].raw_cost);
                out->edge_travel_cost.push_back(tmp[i].travel_cost);
            }
        }
    }
    out->row_ptr[static_cast<size_t>(num_nodes)] = static_cast<uint32_t>(out->edge_to.size());

    // Check symmetry of raw hyperlane weights
    bool sym = true;
    const uint32_t* const rp = out->row_ptr.data();
    const uint32_t* const et = out->edge_to.data();
    const int64_t*  const rc = out->edge_raw_cost.data();
    for (int32_t u = 0; u < num_nodes && sym; ++u) {
        const uint32_t eb = rp[u];
        const uint32_t ee = rp[u + 1];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = et[ei];
            const int64_t  c = rc[ei];
            uint32_t lo = rp[v];
            uint32_t hi = rp[v + 1u];
            bool found = false;
            while (lo < hi) {
                const uint32_t mid = lo + ((hi - lo) >> 1u);
                const uint32_t mt  = et[mid];
                if (mt == static_cast<uint32_t>(u)) {
                    found = (rc[mid] == c);
                    break;
                }
                if (mt < static_cast<uint32_t>(u)) lo = mid + 1u;
                else hi = mid;
            }
            if (!found) {
                sym = false;
                break;
            }
        }
    }
    out->is_raw_symmetric = sym;
    return true;
}

bool build_s7_country_csr(
    const S7BorderBaseGraph&                   base,
    const std::vector<S7BorderDirectedBypass>& bypasses,
    bool                                       weighted,
    bool                                       use_raw_weights,
    S7BorderCountryCsr*                        out)
{
    if (!out || base.unsupported || base.num_nodes <= 0 || base.num_nodes > border_rva::kMaxBorderNodes) {
        return false;
    }
    const int32_t n = base.num_nodes;
    if (base.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }

    out->num_nodes = n;
    out->has_costs = weighted;

    std::vector<uint32_t> bp_row_ptr(static_cast<size_t>(n) + 1u, 0u);
    size_t valid_bp = 0u;
    for (const auto& e : bypasses) {
        if (e.src_sys < 0 || e.src_sys >= n || e.dst_sys < 0 || e.dst_sys >= n) {
            return false;
        }
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        if (weighted && e.weighted_cost <= 0LL) {
            return false;
        }
        ++bp_row_ptr[static_cast<size_t>(e.src_sys) + 1u];
        ++valid_bp;
    }

    const std::vector<int64_t>& base_costs = use_raw_weights ? base.edge_raw_cost : base.edge_travel_cost;

    if (valid_bp == 0u) {
        out->fwd_row_ptr = base.row_ptr;
        out->fwd_to      = base.edge_to;
        if (weighted) {
            out->fwd_cost = base_costs;
        } else {
            out->fwd_cost.clear();
            out->fwd_cost.shrink_to_fit();
        }
        return true;
    }

    for (int32_t u = 0; u < n; ++u) {
        bp_row_ptr[static_cast<size_t>(u) + 1u] += bp_row_ptr[static_cast<size_t>(u)];
    }

    struct BpEdge {
        uint32_t to;
        int64_t  cost;
    };
    std::vector<BpEdge>   bp_sorted(valid_bp);
    std::vector<uint32_t> bp_wpos = bp_row_ptr;
    for (const auto& e : bypasses) {
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        const uint32_t pos = bp_wpos[static_cast<size_t>(e.src_sys)]++;
        bp_sorted[pos] = { static_cast<uint32_t>(e.dst_sys), e.weighted_cost };
    }

    const size_t max_edges = base.edge_to.size() + valid_bp;
    out->fwd_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out->fwd_to.clear();
    out->fwd_cost.clear();
    out->fwd_to.reserve(max_edges);
    if (weighted) {
        out->fwd_cost.reserve(max_edges);
    }

    const uint32_t* const h_rp = base.row_ptr.data();
    const uint32_t* const h_to = base.edge_to.data();
    const int64_t*  const h_co = weighted ? base_costs.data() : nullptr;

    for (int32_t u = 0; u < n; ++u) {
        out->fwd_row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out->fwd_to.size());
        const uint32_t hb = h_rp[u];
        const uint32_t he = h_rp[u + 1];
        const uint32_t bb = bp_row_ptr[static_cast<size_t>(u)];
        const uint32_t be = bp_row_ptr[static_cast<size_t>(u) + 1u];

        if (bb == be) {
            if (hb < he) {
                out->fwd_to.insert(out->fwd_to.end(), h_to + hb, h_to + he);
                if (weighted) {
                    out->fwd_cost.insert(out->fwd_cost.end(), h_co + hb, h_co + he);
                }
            }
            continue;
        }

        BpEdge* const b_ptr = bp_sorted.data();
        std::sort(b_ptr + bb, b_ptr + be, [](const BpEdge& a, const BpEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        uint32_t bu = bb;
        for (uint32_t bi = bb; bi < be; ++bi) {
            if (bu == bb || b_ptr[bi].to != b_ptr[bu - 1u].to) {
                b_ptr[bu++] = b_ptr[bi];
            }
        }

        uint32_t hi = hb;
        uint32_t bi = bb;
        while (hi < he && bi < bu) {
            const uint32_t ht = h_to[hi];
            const uint32_t bt = b_ptr[bi].to;
            if (ht < bt) {
                out->fwd_to.push_back(ht);
                if (weighted) out->fwd_cost.push_back(h_co[hi]);
                ++hi;
            } else if (bt < ht) {
                out->fwd_to.push_back(bt);
                if (weighted) out->fwd_cost.push_back(b_ptr[bi].cost);
                ++bi;
            } else {
                out->fwd_to.push_back(ht);
                if (weighted) out->fwd_cost.push_back((std::min)(h_co[hi], b_ptr[bi].cost));
                ++hi;
                ++bi;
            }
        }
        while (hi < he) {
            out->fwd_to.push_back(h_to[hi]);
            if (weighted) out->fwd_cost.push_back(h_co[hi]);
            ++hi;
        }
        while (bi < bu) {
            out->fwd_to.push_back(b_ptr[bi].to);
            if (weighted) out->fwd_cost.push_back(b_ptr[bi].cost);
            ++bi;
        }
    }
    out->fwd_row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out->fwd_to.size());
    return true;
}

bool solve_multisource_weighted(
    const S7BorderCountryCsr&   csr,
    const std::vector<int32_t>& valid_sources,
    S7BorderWeightedTable*      out)
{
    if (!out || !csr.has_costs || csr.num_nodes <= 0 || csr.num_nodes > border_rva::kMaxBorderNodes) {
        return false;
    }
    if (csr.fwd_row_ptr.size() != static_cast<size_t>(csr.num_nodes) + 1u ||
        csr.fwd_to.size() != csr.fwd_cost.size()) {
        return false;
    }

    const int32_t n = csr.num_nodes;
    out->uid         = g_next_table_uid.fetch_add(1u, std::memory_order_relaxed);
    out->num_nodes   = n;
    out->unsupported = false;
    out->dist.assign(static_cast<size_t>(n), border_rva::kVanillaMaxDistFixed);

    if (valid_sources.empty()) {
        return true;
    }

    std::vector<S7HeapEntry> heap;
    heap.reserve((std::min)(static_cast<size_t>(n), valid_sources.size() * 4u + 64u));

    int64_t* const dist_arr = out->dist.data();
    for (int32_t s : valid_sources) {
        if (s < 0 || s >= n) {
            return false;
        }
        if (dist_arr[s] == 0LL) {
            continue;
        }
        dist_arr[s] = 0LL;
        heap4_push(heap, { 0LL, static_cast<uint32_t>(s), 0u });
    }

    const uint32_t* const rp = csr.fwd_row_ptr.data();
    const uint32_t* const to = csr.fwd_to.data();
    const int64_t*  const co = csr.fwd_cost.data();

    while (!heap.empty()) {
        const S7HeapEntry cur = heap4_pop(heap);
        const uint32_t u = cur.node;
        if (cur.dist != dist_arr[u]) {
            continue;
        }
        const uint32_t eb = rp[u];
        const uint32_t ee = rp[u + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const int64_t w = co[ei];
            if (w < 0LL) {
                return false;
            }
            if (cur.dist >= border_rva::kVanillaMaxDistFixed - w) {
                continue;
            }
            const int64_t  nd = cur.dist + w;
            const uint32_t v  = to[ei];
            if (nd < dist_arr[v]) {
                dist_arr[v] = nd;
                heap4_push(heap, { nd, v, 0u });
            }
        }
    }
    return true;
}

bool solve_multisource_hops_bfs(
    const std::shared_ptr<const S7BorderCountryCsr>& csr,
    const std::vector<int32_t>&                      ordered_sources,
    S7BorderHopsTable*                               out)
{
    if (!out || !csr || csr->num_nodes <= 0 || csr->num_nodes > border_rva::kMaxBorderNodes) {
        return false;
    }
    if (csr->fwd_row_ptr.size() != static_cast<size_t>(csr->num_nodes) + 1u) {
        return false;
    }

    const int32_t n = csr->num_nodes;
    out->uid             = g_next_table_uid.fetch_add(1u, std::memory_order_relaxed);
    out->num_nodes       = n;
    out->unsupported     = false;
    out->has_invalid_src = false;
    out->ordered_sources = ordered_sources;
    out->csr             = csr;
    out->hops.assign(static_cast<size_t>(n), border_rva::kUnreachableHops);
    out->is_source.assign(static_cast<size_t>(n), 0u);
    out->last_valid_source = -1;

    if (ordered_sources.empty()) {
        return true;
    }

    std::vector<uint32_t> q;
    q.reserve(static_cast<size_t>(n));

    uint16_t* const hops_arr = out->hops.data();
    uint8_t*  const src_arr  = out->is_source.data();

    for (int32_t s : ordered_sources) {
        if (s < 0 || s >= n) {
            out->has_invalid_src = true;
            return false;
        }
        out->last_valid_source = s;
        src_arr[s] = 1u;
        if (hops_arr[s] != 0u) {
            hops_arr[s] = 0u;
            q.push_back(static_cast<uint32_t>(s));
        }
    }

    const uint32_t* const rp = csr->fwd_row_ptr.data();
    const uint32_t* const to = csr->fwd_to.data();

    size_t qh = 0u;
    while (qh < q.size()) {
        const uint32_t u  = q[qh++];
        const uint32_t nh = static_cast<uint32_t>(hops_arr[u]) + 1u;
        if (nh >= border_rva::kUnreachableHops) {
            continue;
        }
        const uint16_t nh16 = static_cast<uint16_t>(nh);
        const uint32_t eb   = rp[u];
        const uint32_t ee   = rp[u + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = to[ei];
            if (hops_arr[v] == border_rva::kUnreachableHops) {
                hops_arr[v] = nh16;
                q.push_back(v);
            }
        }
    }
    return true;
}

bool solve_multisource_hops_matrix(
    const S7BorderTriangularHopsView& mat,
    int32_t                           num_nodes,
    const std::vector<int32_t>&       ordered_sources,
    S7BorderHopsTable*                out)
{
    if (!out || num_nodes <= 0 || num_nodes > border_rva::kMaxBorderNodes) {
        return false;
    }
    if (!mat.values || !mat.row_offsets || mat.values_size <= 0 || mat.row_offsets_size + 1 != num_nodes) {
        return false;
    }

    const int64_t expected_vals = static_cast<int64_t>(num_nodes) * (static_cast<int64_t>(num_nodes) - 1LL) / 2LL;
    if (mat.values_size < expected_vals) {
        return false;
    }

    out->uid             = g_next_table_uid.fetch_add(1u, std::memory_order_relaxed);
    out->num_nodes       = num_nodes;
    out->unsupported     = false;
    out->has_invalid_src = false;
    out->ordered_sources = ordered_sources;
    out->csr.reset();
    out->hops.assign(static_cast<size_t>(num_nodes), border_rva::kUnreachableHops);
    out->is_source.assign(static_cast<size_t>(num_nodes), 0u);
    out->last_valid_source = -1;

    if (ordered_sources.empty()) {
        return true;
    }

    uint16_t* const       hops_arr = out->hops.data();
    uint8_t*  const       src_arr  = out->is_source.data();
    const uint16_t* const vals     = mat.values;
    const uint32_t* const roff     = mat.row_offsets;

    // Validate row_offsets monotonicity once for safe direct upper-triangular scans
    for (int32_t u = 0; u < num_nodes - 1; ++u) {
        const uint64_t end_off = static_cast<uint64_t>(roff[u]) + static_cast<uint64_t>(num_nodes - u - 1);
        if (end_off > static_cast<uint64_t>(mat.values_size)) {
            return false;
        }
    }

    for (int32_t s : ordered_sources) {
        if (s < 0 || s >= num_nodes) {
            out->has_invalid_src = true;
            return false;
        }
        out->last_valid_source = s;
        src_arr[s] = 1u;
    }

    for (int32_t u = 0; u < num_nodes; ++u) {
        if (!src_arr[u]) {
            continue;
        }
        hops_arr[u] = 0u;
        // Upper triangle entries for v < u: index = roff[v] + (u - v - 1)
        for (int32_t v = 0; v < u; ++v) {
            const uint16_t h = vals[roff[v] + static_cast<uint32_t>(u - v - 1)];
            if (h < hops_arr[v]) {
                hops_arr[v] = h;
            }
        }
        // Upper triangle entries for v > u: contiguous slice vals[roff[u] .. roff[u] + (num_nodes - u - 1))
        if (u + 1 < num_nodes) {
            const uint16_t* const row = vals + roff[u];
            const int32_t         len = num_nodes - u - 1;
            uint16_t* const       dst = hops_arr + (u + 1);
            for (int32_t k = 0; k < len; ++k) {
                const uint16_t h = row[k];
                if (h < dst[k]) {
                    dst[k] = h;
                }
            }
        }
    }
    return true;
}

int32_t eval_border_distance_weighted(
    const S7BorderWeightedTable& table,
    const int32_t*               target_systems,
    int32_t                      target_count) noexcept
{
    if (table.unsupported || table.num_nodes <= 0 || !target_systems || target_count <= 0) {
        return INT32_MAX;
    }
    int64_t min_d = border_rva::kVanillaMaxDistFixed;
    const int64_t* const dist_arr = table.dist.data();
    const int32_t        n        = table.num_nodes;
    for (int32_t i = 0; i < target_count; ++i) {
        const int32_t v = target_systems[i];
        if (v >= 0 && v < n) {
            const int64_t d = dist_arr[v];
            if (d < min_d) {
                min_d = d;
            }
        }
    }
    return s7m_round_fixed_to_int32(min_d);
}

int32_t eval_border_distance_to_system(
    const S7BorderHopsTable&          table,
    int32_t                           target_sys,
    const S7BorderTriangularHopsView*  mat_for_zero_bp,
    std::vector<uint32_t>&            bfs_gen,
    std::vector<uint16_t>&            bfs_dist,
    std::vector<uint32_t>&            bfs_q,
    uint32_t&                         cur_gen)
{
    if (table.ordered_sources.empty()) {
        return 0;
    }
    if (table.unsupported || table.has_invalid_src || target_sys < 0 || target_sys >= table.num_nodes) {
        return static_cast<int32_t>(border_rva::kUnreachableHops);
    }

    // 95%+ common path: target system is NOT in owned_sources -> 1 L1 array load O(1)!
    if (table.is_source[static_cast<size_t>(target_sys)] == 0u) {
        return static_cast<int32_t>(table.hops[static_cast<size_t>(target_sys)]);
    }

    // Exact match to 0x00bbbb30's `if (cand < best || best == 0) best = cand;` state machine:
    // If target_sys is the very last element in owned_sources, it resets best = 0 on final iter.
    if (target_sys == table.last_valid_source) {
        return 0;
    }

    // Find last index where target_sys occurred in ordered_sources;
    // final result is min over suffix [last_occ + 1 .. m - 1].
    const auto& srcs = table.ordered_sources;
    size_t last_occ = srcs.size();
    for (size_t i = srcs.size(); i > 0u; --i) {
        if (srcs[i - 1u] == target_sys) {
            last_occ = i - 1u;
            break;
        }
    }
    if (last_occ + 1u >= srcs.size()) {
        return 0;
    }

    if (!table.bypass_active) {
        if (!mat_for_zero_bp || !mat_for_zero_bp->values || !mat_for_zero_bp->row_offsets ||
            mat_for_zero_bp->row_offsets_size + 1 != table.num_nodes) {
            return static_cast<int32_t>(border_rva::kUnreachableHops);
        }
        uint16_t best = border_rva::kUnreachableHops;
        for (size_t i = last_occ + 1u; i < srcs.size(); ++i) {
            const uint16_t h = read_tri_hop_unchecked(*mat_for_zero_bp, srcs[i], target_sys);
            if (h < best) {
                best = h;
            }
        }
        return static_cast<int32_t>(best);
    }

    // Bypass-active suffix BFS: seed from srcs[last_occ + 1 .. end) and stop on target_sys.
    if (!table.csr || table.csr->num_nodes != table.num_nodes) {
        return static_cast<int32_t>(border_rva::kUnreachableHops);
    }

    const size_t nu = static_cast<size_t>(table.num_nodes);
    if (bfs_gen.size() < nu) {
        bfs_gen.resize(nu, 0u);
        bfs_dist.resize(nu, border_rva::kUnreachableHops);
    }
    ++cur_gen;
    if (cur_gen == 0u) {
        std::fill(bfs_gen.begin(), bfs_gen.end(), 0u);
        cur_gen = 1u;
    }
    const uint32_t gen = cur_gen;

    bfs_q.clear();
    uint32_t* const g_arr = bfs_gen.data();
    uint16_t* const d_arr = bfs_dist.data();

    for (size_t i = last_occ + 1u; i < srcs.size(); ++i) {
        const int32_t s = srcs[i];
        if (s == target_sys) {
            return 0;
        }
        if (g_arr[s] != gen) {
            g_arr[s] = gen;
            d_arr[s] = 0u;
            bfs_q.push_back(static_cast<uint32_t>(s));
        }
    }

    const uint32_t* const rp     = table.csr->fwd_row_ptr.data();
    const uint32_t* const to     = table.csr->fwd_to.data();
    const uint32_t        t_u    = static_cast<uint32_t>(target_sys);
    size_t                qh     = 0u;
    while (qh < bfs_q.size()) {
        const uint32_t u  = bfs_q[qh++];
        const uint32_t nh = static_cast<uint32_t>(d_arr[u]) + 1u;
        if (nh >= border_rva::kUnreachableHops) {
            continue;
        }
        const uint16_t nh16 = static_cast<uint16_t>(nh);
        const uint32_t eb   = rp[u];
        const uint32_t ee   = rp[u + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = to[ei];
            if (v == t_u) {
                return static_cast<int32_t>(nh16);
            }
            if (g_arr[v] != gen) {
                g_arr[v] = gen;
                d_arr[v] = nh16;
                bfs_q.push_back(v);
            }
        }
    }
    return static_cast<int32_t>(border_rva::kUnreachableHops);
}

// ============================================================================
// S7BorderMultiSourceCache Implementation
// ============================================================================

S7BorderMultiSourceCache::S7BorderMultiSourceCache() {
    slots_ = new CountrySlot[border_rva::kMaxCountrySlots];
}

S7BorderMultiSourceCache::~S7BorderMultiSourceCache() {
    delete[] slots_;
    slots_ = nullptr;
}

void S7BorderMultiSourceCache::reset() {
    if (!slots_) {
        return;
    }
    for (uint32_t i = 0u; i < border_rva::kMaxCountrySlots; ++i) {
        AcquireSRWLockExclusive(&slots_[i].lock);
        slots_[i].weighted_std.reset();
        slots_[i].weighted_bp.reset();
        slots_[i].hops_std.reset();
        slots_[i].hops_bp.reset();
        ReleaseSRWLockExclusive(&slots_[i].lock);
    }
}

// ============================================================================
// Production Runtime State, TLS Cache & Detours
// ============================================================================
namespace {

using GetBorderDistFn      = int32_t(__fastcall*)(void* borders_a, const void* country_b);
using GetBorderDistToSysFn = int32_t(__fastcall*)(void* borders_a, const void* target_sys);
using SharesBorderFn       = uint8_t(__fastcall*)(void* borders_a, const void* country_b);

struct S7BorderGlobalBpSnapshot {
    uint64_t                            bp_epoch       = 0;
    uint64_t                            base_epoch     = 0;
    uint64_t                            bp_struct_hash = 0;
    int32_t                             date_ticks     = 0;
    const void*                         all_bp_data    = nullptr;
    int32_t                             all_bp_cnt     = 0;
    int32_t                             bp_pool_max_id = -1;
    bool                                unsupported    = false;
    std::vector<S7BorderDirectedBypass> always_edges;
};

struct S7mThreadWeightedEntry {
    const void*                                  country_ptr   = nullptr;
    uint64_t                                     base_epoch    = 0;
    uint64_t                                     bp_epoch      = 0;
    uint64_t                                     owned_hash    = 0;
    uint64_t                                     ub_hash       = 0;
    bool                                         bypass_active = false;
    std::shared_ptr<const S7BorderWeightedTable> table;
};

struct S7mThreadHopsEntry {
    const void*                              country_ptr   = nullptr;
    uint64_t                                 base_epoch    = 0;
    uint64_t                                 bp_epoch      = 0;
    uint64_t                                 owned_hash    = 0;
    uint64_t                                 ub_hash       = 0;
    bool                                     bypass_active = false;
    std::shared_ptr<const S7BorderHopsTable> table;
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S7mThreadCache {
    std::shared_ptr<const S7BorderBaseGraph>         base_graph;
    std::shared_ptr<const S7BorderGlobalBpSnapshot>  bp_snap;
    S7mThreadWeightedEntry                           weighted_ring[kThreadRingSize]{};
    S7mThreadHopsEntry                               hops_ring[kThreadRingSize]{};

    // Generation-stamped scratch for rare owned-target suffix BFS
    uint32_t              bfs_cur_gen = 0u;
    std::vector<uint32_t> bfs_gen;
    std::vector<uint16_t> bfs_dist;
    std::vector<uint32_t> bfs_q;

    // Zero-contention per-thread telemetry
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
};

struct S7BorderRuntimeState {
    bool      enabled       = false;
    bool      installed     = false;
    uintptr_t exe_base      = 0;
    MtLogFn   log_fn        = nullptr;
    uint32_t  hooks_ok      = 0;
    uint32_t  hooks_failed  = 0;

    // Fast Win32 TLS for zero-lock per-thread S7mThreadCache
    DWORD           tls_idx      = TLS_OUT_OF_INDEXES;
    bool            fast_teb_tls = false;
    volatile LONG   thread_count = 0;
    S7mThreadCache* threads      = nullptr;

    // Immutable snapshots protected by SRWLOCK
    SRWLOCK                                         base_lock  = SRWLOCK_INIT;
    std::shared_ptr<const S7BorderBaseGraph>        active_base;
    uint64_t                                        next_base_epoch = 1u;

    SRWLOCK                                         bp_lock    = SRWLOCK_INIT;
    std::shared_ptr<const S7BorderGlobalBpSnapshot> active_bp;
    uint64_t                                        next_bp_epoch   = 1u;

    S7BorderMultiSourceCache                        country_cache;

    // Global telemetry (updated on rare slow rebuilds)
    std::atomic<uint64_t> base_graph_builds     { 0u };
    std::atomic<uint64_t> global_bp_refreshes   { 0u };
    std::atomic<uint64_t> weighted_table_builds { 0u };
    std::atomic<uint64_t> hops_table_builds     { 0u };
    std::atomic<uint64_t> unsupported_sentinels { 0u };

    // Live shadow verification (MTS_S7_MONTHLY_VERIFY)
    uint64_t              verify_limit      = 0u;
    std::atomic<uint64_t> verify_checks     { 0u };
    std::atomic<uint64_t> verify_mismatches { 0u };
    std::atomic<uint32_t> verify_logged     { 0u };

    // Original trampolines & helpers
    GetBorderDistFn      orig_border_dist        = nullptr;
    GetBorderDistToSysFn orig_border_dist_to_sys = nullptr;
    SharesBorderFn       fn_shares_border        = nullptr;
};
#pragma warning(pop)

S7BorderRuntimeState g_s7b{};

static inline S7mThreadCache* get_s7m_tls_fast() noexcept {
    if (g_s7b.fast_teb_tls) {
        return reinterpret_cast<S7mThreadCache*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_s7b.tls_idx * 8u)));
    }
    if (g_s7b.tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    auto* tc = static_cast<S7mThreadCache*>(TlsGetValue(g_s7b.tls_idx));
    SetLastError(gle);
    return tc;
}

static S7mThreadCache* get_or_alloc_s7m_tls() noexcept {
    S7mThreadCache* tc = get_s7m_tls_fast();
    if (tc) {
        return tc;
    }
    if (g_s7b.tls_idx == TLS_OUT_OF_INDEXES || !g_s7b.threads) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    const LONG idx = InterlockedIncrement(&g_s7b.thread_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxBorderThreads) {
        InterlockedDecrement(&g_s7b.thread_count);
        SetLastError(gle);
        return nullptr;
    }
    tc = new (&g_s7b.threads[idx]) S7mThreadCache();
    TlsSetValue(g_s7b.tls_idx, tc);
    SetLastError(gle);
    return tc;
}

static inline const uint8_t* lookup_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    size_t         entity_handle_offset,
    const uint8_t* null_sentinel) noexcept
{
    if (!pool) {
        return nullptr;
    }
    const uint32_t idx = handle & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + border_rva::kPoolCapOff);
    if (idx >= cap) {
        return nullptr;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + border_rva::kPoolSlotsOff);
    if (!slots) {
        return nullptr;
    }
    const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
    if (!ent || ent == null_sentinel) {
        return nullptr;
    }
    if (*reinterpret_cast<const uint32_t*>(ent + entity_handle_offset) != handle) {
        return nullptr;
    }
    return ent;
}

static inline bool call_vt1_fast(const void* obj, uintptr_t va_true, uintptr_t va_false) noexcept {
    if (!obj) {
        return false;
    }
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    if (!vt || !vt[1]) {
        return false;
    }
    if (vt[1] == va_true) {
        return true;
    }
    if (vt[1] == va_false) {
        return false;
    }
    using Vt1Fn = uint8_t(__fastcall*)(const void*);
    return reinterpret_cast<Vt1Fn>(vt[1])(obj) != 0u;
}

static inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) noexcept {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + border_rva::kGalObjBpCntOff);
    if (bcnt <= 0) {
        return false;
    }
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + border_rva::kGalObjBpDataOff);
    if (!bdata) {
        return false;
    }
    for (int32_t i = 0; i < bcnt; ++i) {
        if (bdata[i] == bp_handle) {
            return true;
        }
    }
    return false;
}

static inline int32_t read_game_date_ticks(uintptr_t exe_base) noexcept {
    const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGameStatePtr);
    if (!gs) {
        return 0;
    }
    return *reinterpret_cast<const int32_t*>(gs + border_rva::kGameStateDateTicksOff);
}

static inline S7BorderTriangularHopsView read_global_hop_matrix_view(uintptr_t exe_base) noexcept {
    const uint8_t* hm = reinterpret_cast<const uint8_t*>(exe_base + border_rva::kGlobalHopMatrix);
    S7BorderTriangularHopsView v{};
    v.values           = *reinterpret_cast<const uint16_t* const*>(hm + border_rva::kTriMatValuesDataOff);
    v.values_size      = *reinterpret_cast<const int32_t*>(hm + border_rva::kTriMatValuesSizeOff);
    v.row_offsets      = *reinterpret_cast<const uint32_t* const*>(hm + border_rva::kTriMatRowOffDataOff);
    v.row_offsets_size = *reinterpret_cast<const int32_t*>(hm + border_rva::kTriMatRowOffSizeOff);
    return v;
}

static std::shared_ptr<const S7BorderBaseGraph> extract_base_graph_locked(
    uintptr_t   exe_base,
    uint64_t    epoch,
    const void* dm_data,
    int32_t     dm_size,
    const void* dm_row_data,
    int32_t     dm_row_size,
    const void* hm_data,
    int32_t     hm_size,
    const void* hm_row_data,
    int32_t     hm_row_size,
    int64_t     base_cost,
    int64_t     base_speed)
{
    auto g = std::make_shared<S7BorderBaseGraph>();
    g->epoch             = epoch;
    g->dist_mat_data     = dm_data;
    g->dist_mat_size     = dm_size;
    g->dist_row_data     = dm_row_data;
    g->dist_row_size     = dm_row_size;
    g->hop_mat_data      = hm_data;
    g->hop_mat_size      = hm_size;
    g->hop_row_data      = hm_row_data;
    g->hop_row_size      = hm_row_size;
    g->base_cost_global  = base_cost;
    g->base_speed_global = base_speed;
    g->unsupported       = true;

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGalObjPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullGalObjPtr);
    if (!gal_pool) {
        g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        return g;
    }

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + border_rva::kPoolCapOff);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + border_rva::kPoolMaxIdOff);
    const int32_t  n      = max_id + 1;
    if (n <= 0 || n > border_rva::kMaxBorderNodes || static_cast<uint32_t>(n) > cap) {
        g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        return g;
    }
    if (dm_row_size + 1 != n || hm_row_size + 1 != n) {
        g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        return g;
    }

    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + border_rva::kPoolSlotsOff);
    if (!slots) {
        g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        return g;
    }

    std::vector<uint32_t> row_ptr(static_cast<size_t>(n) + 1u, 0u);
    std::vector<uint32_t> edge_to;
    std::vector<int64_t>  edge_raw;
    edge_to.reserve(static_cast<size_t>(n) * 4u);
    edge_raw.reserve(static_cast<size_t>(n) * 4u);

    for (int32_t u = 0; u < n; ++u) {
        row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(edge_to.size());
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!sys || sys == null_gal) {
            continue;
        }
        const uint32_t sys_h = *reinterpret_cast<const uint32_t*>(sys + border_rva::kGalObjHandleOff);
        if ((sys_h & 0x00FFFFFFu) != static_cast<uint32_t>(u)) {
            continue;
        }

        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + border_rva::kGalObjHyperCntOff);
        if (hcnt < 0 || hcnt > 4096) {
            g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
            return g;
        }
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + border_rva::kGalObjHyperDataOff);
            if (!hdata) {
                g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                return g;
            }
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr = hdata + static_cast<size_t>(i) * border_rva::kHyperlaneStride;
                const uint32_t th   = *reinterpret_cast<const uint32_t*>(eptr + border_rva::kHyperlaneTargetOff);
                const uint32_t tidx = th & 0x00FFFFFFu;
                if (tidx >= static_cast<uint32_t>(n) || tidx == static_cast<uint32_t>(u)) {
                    continue;
                }
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, border_rva::kGalObjHandleOff, null_gal);
                if (!tsys) {
                    continue;
                }
                const int64_t rw = *reinterpret_cast<const int64_t*>(eptr + border_rva::kHyperlaneWeightOff);
                if (rw < 0LL) {
                    g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                    return g;
                }
                edge_to.push_back(tidx);
                edge_raw.push_back(rw);
            }
        }
    }
    row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(edge_to.size());

    if (!build_s7_base_graph(n, row_ptr, edge_to, edge_raw, base_cost, base_speed, epoch, g.get())) {
        g->unsupported = true;
        g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        return g;
    }

    g->unsupported = false;
    g_s7b.base_graph_builds.fetch_add(1u, std::memory_order_relaxed);
    return g;
}

static std::shared_ptr<const S7BorderBaseGraph> get_or_build_base_graph(S7mThreadCache* tc) {
    const uintptr_t base = g_s7b.exe_base;
    const auto* dm = reinterpret_cast<const uint8_t*>(base + border_rva::kGlobalDistMatrix);
    const auto* hm = reinterpret_cast<const uint8_t*>(base + border_rva::kGlobalHopMatrix);

    const void*   dm_data     = *reinterpret_cast<const void* const*>(dm + border_rva::kTriMatValuesDataOff);
    const int32_t dm_size     = *reinterpret_cast<const int32_t*>(dm + border_rva::kTriMatValuesSizeOff);
    const void*   dm_row_data = *reinterpret_cast<const void* const*>(dm + border_rva::kTriMatRowOffDataOff);
    const int32_t dm_row_size = *reinterpret_cast<const int32_t*>(dm + border_rva::kTriMatRowOffSizeOff);
    const void*   hm_data     = *reinterpret_cast<const void* const*>(hm + border_rva::kTriMatValuesDataOff);
    const int32_t hm_size     = *reinterpret_cast<const int32_t*>(hm + border_rva::kTriMatValuesSizeOff);
    const void*   hm_row_data = *reinterpret_cast<const void* const*>(hm + border_rva::kTriMatRowOffDataOff);
    const int32_t hm_row_size = *reinterpret_cast<const int32_t*>(hm + border_rva::kTriMatRowOffSizeOff);
    const int64_t base_cost   = *reinterpret_cast<const int64_t*>(base + border_rva::kHyperlaneBaseCostPtr);
    const int64_t base_speed  = *reinterpret_cast<const int64_t*>(base + border_rva::kHyperlaneBaseSpeedPtr);

    auto matches = [&](const S7BorderBaseGraph* g) noexcept -> bool {
        return g != nullptr &&
               g->dist_mat_data == dm_data &&
               g->dist_mat_size == dm_size &&
               g->dist_row_data == dm_row_data &&
               g->dist_row_size == dm_row_size &&
               g->hop_mat_data == hm_data &&
               g->hop_mat_size == hm_size &&
               g->hop_row_data == hm_row_data &&
               g->hop_row_size == hm_row_size &&
               g->base_cost_global == base_cost &&
               g->base_speed_global == base_speed;
    };

    if (tc && matches(tc->base_graph.get())) {
        return tc->base_graph;
    }

    AcquireSRWLockShared(&g_s7b.base_lock);
    std::shared_ptr<const S7BorderBaseGraph> cur = g_s7b.active_base;
    ReleaseSRWLockShared(&g_s7b.base_lock);

    if (matches(cur.get())) {
        if (tc) tc->base_graph = cur;
        return cur;
    }

    AcquireSRWLockExclusive(&g_s7b.base_lock);
    cur = g_s7b.active_base;
    if (!matches(cur.get())) {
        const uint64_t ep = g_s7b.next_base_epoch++;
        cur = extract_base_graph_locked(
            base, ep,
            dm_data, dm_size, dm_row_data, dm_row_size,
            hm_data, hm_size, hm_row_data, hm_row_size,
            base_cost, base_speed);
        g_s7b.active_base = cur;
    }
    ReleaseSRWLockExclusive(&g_s7b.base_lock);

    if (tc && cur) {
        tc->base_graph = cur;
    }
    return cur;
}

static std::shared_ptr<const S7BorderGlobalBpSnapshot> get_or_build_global_bp(
    S7mThreadCache*          tc,
    const S7BorderBaseGraph& base,
    int32_t                  cur_ticks)
{
    const uintptr_t exe_base = g_s7b.exe_base;
    const uint8_t*  gs       = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGameStatePtr);
    const uint8_t*  bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kBypassPoolPtr);
    const void*     all_data = gs ? *reinterpret_cast<const void* const*>(gs + border_rva::kGameStateAllBpDataOff) : nullptr;
    const int32_t   all_cnt  = gs ? *reinterpret_cast<const int32_t*>(gs + border_rva::kGameStateAllBpCntOff) : 0;
    const int32_t   bp_maxid = bp_pool ? *reinterpret_cast<const int32_t*>(bp_pool + border_rva::kPoolMaxIdOff) : -1;

    auto matches = [&](const S7BorderGlobalBpSnapshot* s) noexcept -> bool {
        return s != nullptr &&
               s->base_epoch == base.epoch &&
               s->date_ticks == cur_ticks &&
               s->all_bp_data == all_data &&
               s->all_bp_cnt == all_cnt &&
               s->bp_pool_max_id == bp_maxid;
    };

    if (tc && matches(tc->bp_snap.get())) {
        return tc->bp_snap;
    }

    AcquireSRWLockShared(&g_s7b.bp_lock);
    std::shared_ptr<const S7BorderGlobalBpSnapshot> cur = g_s7b.active_bp;
    ReleaseSRWLockShared(&g_s7b.bp_lock);

    if (matches(cur.get())) {
        if (tc) tc->bp_snap = cur;
        return cur;
    }

    AcquireSRWLockExclusive(&g_s7b.bp_lock);
    cur = g_s7b.active_bp;
    if (!matches(cur.get())) {
        auto fresh = std::make_shared<S7BorderGlobalBpSnapshot>();
        fresh->base_epoch     = base.epoch;
        fresh->date_ticks     = cur_ticks;
        fresh->all_bp_data    = all_data;
        fresh->all_bp_cnt     = all_cnt;
        fresh->bp_pool_max_id = bp_maxid;

        const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGalObjPoolPtr);
        const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullGalObjPtr);
        const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullBypassPtr);

        uint64_t h = 14695981039346656037ULL;
        h = fnv1a_mix_u64(h, base.epoch);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(bp_maxid));

        if (!gs || !gal_pool || !bp_pool || all_cnt < 0 || all_cnt > 500000 || (all_cnt > 0 && !all_data)) {
            fresh->unsupported = true;
            g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
        } else if (all_cnt > 0) {
            const auto* bp_handles = static_cast<const uint32_t*>(all_data);
            for (int32_t i = 0; i < all_cnt; ++i) {
                const uint32_t bph = bp_handles[i];
                h = fnv1a_mix_u64(h, bph);
                const uint8_t* bp = lookup_pool_entity(bp_pool, bph, border_rva::kBypassHandleOff, null_bp);
                if (!bp) {
                    continue;
                }
                const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(bp + border_rva::kBypassSystemOff);
                const uint8_t* type      = *reinterpret_cast<const uint8_t* const*>(bp + border_rva::kBypassTypePtrOff);
                const int32_t  ccnt      = *reinterpret_cast<const int32_t*>(bp + border_rva::kBypassConnCntOff);
                const uint32_t* cdata    = *reinterpret_cast<const uint32_t* const*>(bp + border_rva::kBypassConnDataOff);

                h = fnv1a_mix_u64(h, src_sys_h);
                h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));

                uint8_t always_flag = 0u;
                if (type) {
                    const uint32_t wu = *reinterpret_cast<const uint32_t*>(type + border_rva::kBpTypeWindupOff);
                    const uint32_t wd = *reinterpret_cast<const uint32_t*>(type + border_rva::kBpTypeWinddownOff);
                    always_flag       = *reinterpret_cast<const uint8_t*>(type + border_rva::kBpTypeAlwaysFlagOff);
                    h = fnv1a_mix_u64(h, static_cast<uint64_t>(wu) | (static_cast<uint64_t>(wd) << 32u));
                    h = fnv1a_mix_u64(h, always_flag);
                }

                if (ccnt > 0 && cdata) {
                    for (int32_t ci = 0; ci < ccnt; ++ci) {
                        h = fnv1a_mix_u64(h, cdata[ci]);
                    }
                }

                // Pre-extract always_active directed edges (valid for Mode 3: 0x00bbbb30 / 0x0083d1f0)
                if (always_flag != 0u && ccnt > 0 && cdata) {
                    const uint32_t src_idx = src_sys_h & 0x00FFFFFFu;
                    if (src_idx < static_cast<uint32_t>(base.num_nodes)) {
                        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, border_rva::kGalObjHandleOff, null_gal);
                        if (src_sys && sys_contains_bypass(src_sys, bph)) {
                            for (int32_t ci = 0; ci < ccnt; ++ci) {
                                const uint8_t* dst_bp = lookup_pool_entity(bp_pool, cdata[ci], border_rva::kBypassHandleOff, null_bp);
                                if (!dst_bp) continue;
                                const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + border_rva::kBypassSystemOff);
                                const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
                                if (dst_idx >= static_cast<uint32_t>(base.num_nodes) || dst_idx == src_idx) continue;
                                const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, border_rva::kGalObjHandleOff, null_gal);
                                if (!dst_sys) continue;
                                fresh->always_edges.push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), border_rva::kFixedOne });
                            }
                        }
                    }
                }
            }
        }

        fresh->bp_struct_hash = h;
        // Preserve bp_epoch across ticks if zero bypasses changed anywhere in the galaxy!
        if (cur && !cur->unsupported && !fresh->unsupported &&
            cur->base_epoch == fresh->base_epoch && cur->bp_struct_hash == fresh->bp_struct_hash) {
            fresh->bp_epoch = cur->bp_epoch;
        } else {
            fresh->bp_epoch = g_s7b.next_bp_epoch++;
        }
        cur = std::move(fresh);
        g_s7b.active_bp = cur;
        g_s7b.global_bp_refreshes.fetch_add(1u, std::memory_order_relaxed);
    }
    ReleaseSRWLockExclusive(&g_s7b.bp_lock);

    if (tc && cur) {
        tc->bp_snap = cur;
    }
    return cur;
}

static bool extract_usable_bypass_edges_for_country(
    uintptr_t                            exe_base,
    int32_t                              num_nodes,
    const uint8_t*                       country,
    std::vector<S7BorderDirectedBypass>* out_edges)
{
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGalObjPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullGalObjPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullBypassPtr);
    if (!gal_pool || !bp_pool) {
        return false;
    }

    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + border_rva::kCountryUsableBpDataOff);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + border_rva::kCountryUsableBpCntOff);
    if (ub_cnt < 0 || ub_cnt > 500000 || (ub_cnt > 0 && !ub_data)) {
        return false;
    }
    if (ub_cnt == 0) {
        return true;
    }

    std::vector<uint32_t> sorted_ub(ub_data, ub_data + ub_cnt);
    if (!std::is_sorted(sorted_ub.begin(), sorted_ub.end())) {
        std::sort(sorted_ub.begin(), sorted_ub.end());
    }
    const uint32_t* const ub_ptr = sorted_ub.data();

    for (int32_t i = 0; i < ub_cnt; ++i) {
        const uint32_t src_bph = ub_ptr[i];
        const uint8_t* src_bp  = lookup_pool_entity(bp_pool, src_bph, border_rva::kBypassHandleOff, null_bp);
        if (!src_bp) continue;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + border_rva::kBypassSystemOff);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(num_nodes)) continue;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, border_rva::kGalObjHandleOff, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) continue;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + border_rva::kBypassConnCntOff);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + border_rva::kBypassConnDataOff);
        if (ccnt <= 0 || !cdata) continue;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!std::binary_search(ub_ptr, ub_ptr + ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, border_rva::kBypassHandleOff, null_bp);
            if (!dst_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + border_rva::kBypassSystemOff);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (dst_idx >= static_cast<uint32_t>(num_nodes) || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, border_rva::kGalObjHandleOff, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = border_rva::kFixedOne;
            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + border_rva::kBypassTypePtrOff);
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + border_rva::kBpTypeWindupOff);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + border_rva::kBpTypeWinddownOff);
                w_cost = s7m_calc_bypass_travel_cost(windup, winddown);
            }
            out_edges->push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), w_cost });
        }
    }
    return true;
}

static bool extract_country_owned_systems(
    uintptr_t             exe_base,
    int32_t               num_nodes,
    const uint32_t*       sys_handles,
    int32_t               sys_cnt,
    bool                  keep_invalid_order,
    std::vector<int32_t>* out_indices,
    bool*                 out_had_invalid)
{
    out_indices->clear();
    if (out_had_invalid) *out_had_invalid = false;
    if (sys_cnt <= 0) {
        return true;
    }
    if (!sys_handles || sys_cnt > 500000) {
        return false;
    }

    const uint8_t*  gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kGalObjPoolPtr);
    const uint8_t*  null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + border_rva::kNullGalObjPtr);
    const uintptr_t va_true  = exe_base + border_rva::kFnRetTrue;
    const uintptr_t va_false = exe_base + border_rva::kFnRetFalse;

    out_indices->reserve(static_cast<size_t>(sys_cnt));
    for (int32_t i = 0; i < sys_cnt; ++i) {
        const uint32_t h   = sys_handles[i];
        const uint8_t* sys = lookup_pool_entity(gal_pool, h, border_rva::kGalObjHandleOff, null_gal);
        const bool     ok  = sys != nullptr && call_vt1_fast(sys, va_true, va_false);
        if (!ok) {
            if (out_had_invalid) *out_had_invalid = true;
            if (keep_invalid_order) {
                return false;
            }
            continue;
        }
        const uint32_t idx = h & 0x00FFFFFFu;
        if (idx >= static_cast<uint32_t>(num_nodes)) {
            return false;
        }
        out_indices->push_back(static_cast<int32_t>(idx));
    }
    return true;
}

static std::shared_ptr<const S7BorderWeightedTable> get_weighted_table_for_country(
    S7mThreadCache*                 tc,
    const S7BorderBaseGraph&        base,
    const S7BorderGlobalBpSnapshot& bp_snap,
    const uint8_t*                  country,
    uint32_t                        cid,
    const uint32_t*                 owned_data,
    int32_t                         owned_cnt,
    uint64_t                        owned_hash,
    uint64_t                        ub_hash,
    bool                            bypass_active)
{
    const size_t ring_idx = static_cast<size_t>(cid) & (kThreadRingSize - 1u);
    if (tc) {
        const auto& e = tc->weighted_ring[ring_idx];
        if (e.table &&
            e.country_ptr == country &&
            e.base_epoch == base.epoch &&
            e.bp_epoch == bp_snap.bp_epoch &&
            e.owned_hash == owned_hash &&
            e.ub_hash == ub_hash &&
            e.bypass_active == bypass_active)
        {
            ++tc->thread_cache_hits;
            return e.table;
        }
        ++tc->thread_cache_misses;
    }

    auto tbl = g_s7b.country_cache.get_or_build_weighted(
        cid, base.epoch, bp_snap.bp_epoch, owned_hash, ub_hash, bypass_active,
        [&]() -> std::shared_ptr<const S7BorderWeightedTable> {
            auto fresh = std::make_shared<S7BorderWeightedTable>();
            fresh->uid           = g_next_table_uid.fetch_add(1u, std::memory_order_relaxed);
            fresh->base_epoch    = base.epoch;
            fresh->bp_epoch      = bp_snap.bp_epoch;
            fresh->owned_hash    = owned_hash;
            fresh->ub_hash       = ub_hash;
            fresh->num_nodes     = base.num_nodes;
            fresh->bypass_active = bypass_active;
            fresh->unsupported   = true;

            if (base.unsupported || bp_snap.unsupported) {
                return fresh;
            }
            if (!bypass_active && !base.is_raw_symmetric) {
                g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                return fresh;
            }

            std::vector<int32_t> valid_sources;
            if (!extract_country_owned_systems(
                    g_s7b.exe_base, base.num_nodes, owned_data, owned_cnt, false, &valid_sources, nullptr))
            {
                g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                return fresh;
            }

            std::vector<S7BorderDirectedBypass> bypass_edges;
            if (bypass_active) {
                if (!extract_usable_bypass_edges_for_country(
                        g_s7b.exe_base, base.num_nodes, country, &bypass_edges))
                {
                    g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                    return fresh;
                }
            }

            S7BorderCountryCsr csr{};
            const bool use_raw = !bypass_active;
            if (!build_s7_country_csr(base, bypass_edges, true, use_raw, &csr) ||
                !solve_multisource_weighted(csr, valid_sources, fresh.get()))
            {
                fresh->unsupported = true;
                g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                return fresh;
            }

            fresh->base_epoch    = base.epoch;
            fresh->bp_epoch      = bp_snap.bp_epoch;
            fresh->owned_hash    = owned_hash;
            fresh->ub_hash       = ub_hash;
            fresh->bypass_active = bypass_active;
            fresh->unsupported   = false;
            g_s7b.weighted_table_builds.fetch_add(1u, std::memory_order_relaxed);
            return fresh;
        });

    if (tc && tbl) {
        tc->weighted_ring[ring_idx] = {
            country, base.epoch, bp_snap.bp_epoch, owned_hash, ub_hash, bypass_active, tbl
        };
    }
    return tbl;
}

static std::shared_ptr<const S7BorderHopsTable> get_hops_table_for_country(
    S7mThreadCache*                 tc,
    const S7BorderBaseGraph&        base,
    const S7BorderGlobalBpSnapshot& bp_snap,
    const uint8_t*                  country,
    uint32_t                        cid,
    const uint32_t*                 owned_data,
    int32_t                         owned_cnt,
    uint64_t                        owned_hash,
    uint64_t                        ub_hash,
    bool                            bypass_active)
{
    const size_t ring_idx = static_cast<size_t>(cid) & (kThreadRingSize - 1u);
    if (tc) {
        const auto& e = tc->hops_ring[ring_idx];
        if (e.table &&
            e.country_ptr == country &&
            e.base_epoch == base.epoch &&
            e.bp_epoch == bp_snap.bp_epoch &&
            e.owned_hash == owned_hash &&
            e.ub_hash == ub_hash &&
            e.bypass_active == bypass_active)
        {
            ++tc->thread_cache_hits;
            return e.table;
        }
        ++tc->thread_cache_misses;
    }

    auto tbl = g_s7b.country_cache.get_or_build_hops(
        cid, base.epoch, bp_snap.bp_epoch, owned_hash, ub_hash, bypass_active,
        [&]() -> std::shared_ptr<const S7BorderHopsTable> {
            auto fresh = std::make_shared<S7BorderHopsTable>();
            fresh->uid           = g_next_table_uid.fetch_add(1u, std::memory_order_relaxed);
            fresh->base_epoch    = base.epoch;
            fresh->bp_epoch      = bp_snap.bp_epoch;
            fresh->owned_hash    = owned_hash;
            fresh->ub_hash       = ub_hash;
            fresh->num_nodes     = base.num_nodes;
            fresh->bypass_active = bypass_active;
            fresh->unsupported   = true;

            if (base.unsupported || bp_snap.unsupported) {
                return fresh;
            }

            std::vector<int32_t> ordered_sources;
            bool had_invalid = false;
            if (!extract_country_owned_systems(
                    g_s7b.exe_base, base.num_nodes, owned_data, owned_cnt, true, &ordered_sources, &had_invalid))
            {
                fresh->has_invalid_src = had_invalid;
                g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                return fresh;
            }

            if (!bypass_active) {
                const S7BorderTriangularHopsView mat = read_global_hop_matrix_view(g_s7b.exe_base);
                if (!solve_multisource_hops_matrix(mat, base.num_nodes, ordered_sources, fresh.get())) {
                    fresh->unsupported = true;
                    g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                    return fresh;
                }
            } else {
                std::vector<S7BorderDirectedBypass> bypass_edges = bp_snap.always_edges;
                if (!extract_usable_bypass_edges_for_country(
                        g_s7b.exe_base, base.num_nodes, country, &bypass_edges))
                {
                    g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                    return fresh;
                }
                auto csr = std::make_shared<S7BorderCountryCsr>();
                if (!build_s7_country_csr(base, bypass_edges, false, false, csr.get()) ||
                    !solve_multisource_hops_bfs(csr, ordered_sources, fresh.get()))
                {
                    fresh->unsupported = true;
                    g_s7b.unsupported_sentinels.fetch_add(1u, std::memory_order_relaxed);
                    return fresh;
                }
            }

            fresh->base_epoch    = base.epoch;
            fresh->bp_epoch      = bp_snap.bp_epoch;
            fresh->owned_hash    = owned_hash;
            fresh->ub_hash       = ub_hash;
            fresh->bypass_active = bypass_active;
            fresh->unsupported   = false;
            g_s7b.hops_table_builds.fetch_add(1u, std::memory_order_relaxed);
            return fresh;
        });

    if (tc && tbl) {
        tc->hops_ring[ring_idx] = {
            country, base.epoch, bp_snap.bp_epoch, owned_hash, ub_hash, bypass_active, tbl
        };
    }
    return tbl;
}

static inline void verify_border_result(
    const char* tag,
    int32_t     fast_val,
    int32_t     van_val,
    uint32_t    cid_a,
    int32_t     arg_b) noexcept
{
    if (fast_val != van_val) {
        g_s7b.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        const uint32_t lid = g_s7b.verify_logged.fetch_add(1u, std::memory_order_relaxed);
        if (lid < 16u && g_s7b.log_fn) {
            g_s7b.log_fn("S7M6_BORDER VERIFY MISMATCH #%u [%s] cid_a=%u arg_b=%d fast=%d van=%d",
                         lid + 1u, tag, cid_a, arg_b, fast_val, van_val);
        }
    }
}

// ============================================================================
// Detour 1: 0x00bbb420 (CCountryBorders::GetBorderDistance)
// ============================================================================
static int32_t __fastcall detour_get_border_distance(void* borders_a, const void* country_b_v) {
    if (!borders_a || !country_b_v) {
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    S7mThreadCache* const tc = get_or_alloc_s7m_tls();

    // 1. Exact SharesBorder (0x00bbad10) check (handles subject borders recursively!)
    if (g_s7b.fn_shares_border(borders_a, country_b_v) != 0u) {
        if (tc) ++tc->border_dist_shares_zero;
        if (g_s7b.verify_limit > 0u) {
            const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (c < g_s7b.verify_limit) {
                const int32_t van = g_s7b.orig_border_dist(borders_a, country_b_v);
                verify_border_result("SharesBorderZero", 0, van, 0u, 0);
                return van;
            }
            g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
        }
        return 0;
    }

    const auto* ba        = static_cast<const uint8_t*>(borders_a);
    const auto* country_a = *reinterpret_cast<const uint8_t* const*>(ba + border_rva::kBordersCountryPtrOff);
    const auto* country_b = static_cast<const uint8_t*>(country_b_v);
    if (!country_a) {
        if (tc) ++tc->border_dist_fallback;
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    const uint32_t* owned_a = *reinterpret_cast<const uint32_t* const*>(ba + border_rva::kBordersSysDataOff);
    const int32_t   cnt_a   = *reinterpret_cast<const int32_t*>(ba + border_rva::kBordersSysCntOff);
    const uint32_t* owned_b = *reinterpret_cast<const uint32_t* const*>(country_b + border_rva::kCountryBordersSysDataOff);
    const int32_t   cnt_b   = *reinterpret_cast<const int32_t*>(country_b + border_rva::kCountryBordersSysCntOff);
    const int32_t   dm_vsz  = *reinterpret_cast<const int32_t*>(
        g_s7b.exe_base + border_rva::kGlobalDistMatrix + border_rva::kTriMatValuesSizeOff);

    if (cnt_a <= 0 || cnt_b <= 0 || dm_vsz == 0) {
        if (tc) ++tc->border_dist_empty_max;
        if (g_s7b.verify_limit > 0u) {
            const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (c < g_s7b.verify_limit) {
                const int32_t van = g_s7b.orig_border_dist(borders_a, country_b_v);
                verify_border_result("EmptyOrZeroMat", INT32_MAX, van, 0u, cnt_b);
                return van;
            }
            g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
        }
        return INT32_MAX;
    }
    if (!owned_a || !owned_b || cnt_a > 500000 || cnt_b > 500000) {
        if (tc) ++tc->border_dist_fallback;
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    const uint32_t cid_a = *reinterpret_cast<const uint32_t*>(country_a + border_rva::kCountryHandleOff) & 0x00FFFFFFu;
    if (cid_a >= border_rva::kMaxCountrySlots) {
        if (tc) ++tc->border_dist_fallback;
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    const auto base = get_or_build_base_graph(tc);
    if (!base || base->unsupported) {
        if (tc) ++tc->border_dist_fallback;
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    const uintptr_t va_true  = g_s7b.exe_base + border_rva::kFnRetTrue;
    const uintptr_t va_false = g_s7b.exe_base + border_rva::kFnRetFalse;
    const bool      iface_ok = call_vt1_fast(country_a + border_rva::kCountryIfaceOff, va_true, va_false);
    const int32_t   ub_cnt   = *reinterpret_cast<const int32_t*>(country_a + border_rva::kCountryUsableBpCntOff);
    const uint32_t* ub_data  = *reinterpret_cast<const uint32_t* const*>(country_a + border_rva::kCountryUsableBpDataOff);
    const bool      bp_act   = iface_ok && (ub_cnt > 0);

    S7BorderGlobalBpSnapshot static_no_bp{};
    static_no_bp.base_epoch  = base->epoch;
    static_no_bp.bp_epoch    = 0ULL;
    static_no_bp.unsupported = false;

    std::shared_ptr<const S7BorderGlobalBpSnapshot> bp_snap_ptr;
    const S7BorderGlobalBpSnapshot* bp_snap_ref = &static_no_bp;
    if (bp_act) {
        const int32_t cur_ticks = read_game_date_ticks(g_s7b.exe_base);
        bp_snap_ptr = get_or_build_global_bp(tc, *base, cur_ticks);
        if (!bp_snap_ptr || bp_snap_ptr->unsupported) {
            if (tc) ++tc->border_dist_fallback;
            return g_s7b.orig_border_dist(borders_a, country_b_v);
        }
        bp_snap_ref = bp_snap_ptr.get();
    }

    const uint64_t  own_h    = s7m_hash_u32_slice(owned_a, cnt_a);
    const uint64_t  ub_h     = bp_act ? s7m_hash_u32_slice(ub_data, ub_cnt) : 0ULL;

    const auto tbl = get_weighted_table_for_country(
        tc, *base, *bp_snap_ref, country_a, cid_a, owned_a, cnt_a, own_h, ub_h, bp_act);
    if (!tbl || tbl->unsupported) {
        if (tc) ++tc->border_dist_fallback;
        return g_s7b.orig_border_dist(borders_a, country_b_v);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_s7b.exe_base + border_rva::kGalObjPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_s7b.exe_base + border_rva::kNullGalObjPtr);
    const int32_t  n_nodes  = tbl->num_nodes;
    const int64_t* dist_arr = tbl->dist.data();
    int64_t        min_d    = border_rva::kVanillaMaxDistFixed;

    for (int32_t j = 0; j < cnt_b; ++j) {
        const uint32_t h_b   = owned_b[j];
        const uint8_t* sys_b = lookup_pool_entity(gal_pool, h_b, border_rva::kGalObjHandleOff, null_gal);
        if (!sys_b || !call_vt1_fast(sys_b, va_true, va_false)) {
            continue;
        }
        const uint32_t idx_b = h_b & 0x00FFFFFFu;
        if (idx_b >= static_cast<uint32_t>(n_nodes)) {
            if (tc) ++tc->border_dist_fallback;
            return g_s7b.orig_border_dist(borders_a, country_b_v);
        }
        const int64_t d = dist_arr[idx_b];
        if (d < min_d) {
            min_d = d;
        }
    }

    const int32_t fast_res = s7m_round_fixed_to_int32(min_d);
    if (tc) ++tc->border_dist_fast;

    if (g_s7b.verify_limit > 0u) {
        const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (c < g_s7b.verify_limit) {
            const int32_t van = g_s7b.orig_border_dist(borders_a, country_b_v);
            verify_border_result(bp_act ? "WeightedBp" : "WeightedStatic", fast_res, van, cid_a, cnt_b);
            return van;
        }
        g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
    }
    return fast_res;
}

// ============================================================================
// Detour 2: 0x00bbbb30 (CCountryBorders::GetBorderDistanceToSystem,
//           enclosing clean prologue of 0x00bbbb5a)
// ============================================================================
static int32_t __fastcall detour_get_border_distance_to_sys(void* borders_a, const void* target_sys_v) {
    if (!borders_a || !target_sys_v) {
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    S7mThreadCache* const tc = get_or_alloc_s7m_tls();

    const auto*    ba      = static_cast<const uint8_t*>(borders_a);
    const uint32_t* owned_a = *reinterpret_cast<const uint32_t* const*>(ba + border_rva::kBordersSysDataOff);
    const int32_t   cnt_a   = *reinterpret_cast<const int32_t*>(ba + border_rva::kBordersSysCntOff);

    if (cnt_a == 0) {
        if (tc) ++tc->to_sys_empty_zero;
        if (g_s7b.verify_limit > 0u) {
            const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (c < g_s7b.verify_limit) {
                const int32_t van = g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
                verify_border_result("ToSysEmpty", 0, van, 0u, 0);
                return van;
            }
            g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
        }
        return 0;
    }

    const int32_t hm_vsz = *reinterpret_cast<const int32_t*>(
        g_s7b.exe_base + border_rva::kGlobalHopMatrix + border_rva::kTriMatValuesSizeOff);
    const uintptr_t va_true  = g_s7b.exe_base + border_rva::kFnRetTrue;
    const uintptr_t va_false = g_s7b.exe_base + border_rva::kFnRetFalse;

    if (cnt_a > 0 && (hm_vsz == 0 || !call_vt1_fast(target_sys_v, va_true, va_false))) {
        constexpr int32_t kUnreach = static_cast<int32_t>(border_rva::kUnreachableHops);
        if (tc) ++tc->to_sys_fast;
        if (g_s7b.verify_limit > 0u) {
            const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (c < g_s7b.verify_limit) {
                const int32_t van = g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
                verify_border_result("ToSysInvalidTarget", kUnreach, van, 0u, -1);
                return van;
            }
            g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
        }
        return kUnreach;
    }

    const auto* country_a = *reinterpret_cast<const uint8_t* const*>(ba + border_rva::kBordersCountryPtrOff);
    if (!country_a || !owned_a || cnt_a < 0 || cnt_a > 500000) {
        if (tc) ++tc->to_sys_fallback;
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    const uint32_t cid_a = *reinterpret_cast<const uint32_t*>(country_a + border_rva::kCountryHandleOff) & 0x00FFFFFFu;
    if (cid_a >= border_rva::kMaxCountrySlots) {
        if (tc) ++tc->to_sys_fallback;
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    const auto base = get_or_build_base_graph(tc);
    if (!base || base->unsupported) {
        if (tc) ++tc->to_sys_fallback;
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    // Verify target_sys pointer resolves inside CEntityPool<CGalacticObject>
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_s7b.exe_base + border_rva::kGalObjPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_s7b.exe_base + border_rva::kNullGalObjPtr);
    const uint32_t tgt_h    = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(target_sys_v) + border_rva::kGalObjHandleOff);
    const uint32_t tgt_idx  = tgt_h & 0x00FFFFFFu;
    if (tgt_idx >= static_cast<uint32_t>(base->num_nodes) ||
        lookup_pool_entity(gal_pool, tgt_h, border_rva::kGalObjHandleOff, null_gal) != target_sys_v)
    {
        if (tc) ++tc->to_sys_fallback;
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    const bool      iface_ok = call_vt1_fast(country_a + border_rva::kCountryIfaceOff, va_true, va_false);
    const int32_t   ub_cnt   = *reinterpret_cast<const int32_t*>(country_a + border_rva::kCountryUsableBpCntOff);
    const uint32_t* ub_data  = *reinterpret_cast<const uint32_t* const*>(country_a + border_rva::kCountryUsableBpDataOff);
    const bool      bp_act   = iface_ok && (ub_cnt > 0);

    // Direct O(cnt_a) zero-build hop-matrix fast path when !bp_act and cnt_a * 16 < num_nodes:
    // avoids scanning the entire 25 MB triangular matrix (cnt_a * num_nodes strided loads) for
    // countries queried only a handful of times between border changes on 5,000-star galaxies.
    if (!bp_act && cnt_a > 0 &&
        static_cast<int64_t>(cnt_a) * 16LL < static_cast<int64_t>(base->num_nodes))
    {
        const S7BorderTriangularHopsView mat = read_global_hop_matrix_view(g_s7b.exe_base);
        const int64_t expected_vals =
            static_cast<int64_t>(base->num_nodes) * (static_cast<int64_t>(base->num_nodes) - 1LL) / 2LL;
        if (mat.values && mat.row_offsets &&
            mat.row_offsets_size + 1 == base->num_nodes &&
            mat.values_size >= expected_vals)
        {
            uint16_t best   = 0u;
            bool     all_ok = true;
            bool     saw_eq = false;
            for (int32_t i = 0; i < cnt_a; ++i) {
                const uint32_t h_s   = owned_a[i];
                const uint8_t* sys_s = lookup_pool_entity(gal_pool, h_s, border_rva::kGalObjHandleOff, null_gal);
                if (!sys_s || !call_vt1_fast(sys_s, va_true, va_false)) {
                    all_ok = false;
                    break;
                }
                const uint32_t s_idx = h_s & 0x00FFFFFFu;
                if (s_idx >= static_cast<uint32_t>(base->num_nodes)) {
                    all_ok = false;
                    break;
                }
                if (s_idx == tgt_idx) {
                    saw_eq = true;
                }
                const uint16_t cand = read_tri_hop_unchecked(
                    mat, static_cast<int32_t>(s_idx), static_cast<int32_t>(tgt_idx));
                if (cand < best || best == 0u) {
                    best = cand;
                }
            }
            if (all_ok) {
                if (saw_eq && tc) ++tc->to_sys_owned_quirk;
                if (tc) ++tc->to_sys_fast;
                const int32_t fast_res = static_cast<int32_t>(best);
                if (g_s7b.verify_limit > 0u) {
                    const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
                    if (c < g_s7b.verify_limit) {
                        const int32_t van = g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
                        verify_border_result("ToSysDirectMat", fast_res, van, cid_a, static_cast<int32_t>(tgt_idx));
                        return van;
                    }
                    g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
                }
                return fast_res;
            }
        }
    }

    S7BorderGlobalBpSnapshot static_no_bp{};
    static_no_bp.base_epoch  = base->epoch;
    static_no_bp.bp_epoch    = 0ULL;
    static_no_bp.unsupported = false;

    std::shared_ptr<const S7BorderGlobalBpSnapshot> bp_snap_ptr;
    const S7BorderGlobalBpSnapshot* bp_snap_ref = &static_no_bp;
    if (bp_act) {
        const int32_t cur_ticks = read_game_date_ticks(g_s7b.exe_base);
        bp_snap_ptr = get_or_build_global_bp(tc, *base, cur_ticks);
        if (!bp_snap_ptr || bp_snap_ptr->unsupported) {
            if (tc) ++tc->to_sys_fallback;
            return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
        }
        bp_snap_ref = bp_snap_ptr.get();
    }

    const uint64_t  own_h    = s7m_hash_u32_slice(owned_a, cnt_a);
    const uint64_t  ub_h     = bp_act ? s7m_hash_u32_slice(ub_data, ub_cnt) : 0ULL;

    const auto tbl = get_hops_table_for_country(
        tc, *base, *bp_snap_ref, country_a, cid_a, owned_a, cnt_a, own_h, ub_h, bp_act);
    if (!tbl || tbl->unsupported || tbl->has_invalid_src) {
        if (tc) ++tc->to_sys_fallback;
        return g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
    }

    int32_t fast_res = 0;
    if (tbl->is_source[tgt_idx] == 0u) {
        // 1 L1 array load O(1)!
        fast_res = static_cast<int32_t>(tbl->hops[tgt_idx]);
    } else {
        if (tc) ++tc->to_sys_owned_quirk;
        const S7BorderTriangularHopsView mat = read_global_hop_matrix_view(g_s7b.exe_base);
        if (tc) {
            fast_res = eval_border_distance_to_system(
                *tbl, static_cast<int32_t>(tgt_idx), &mat,
                tc->bfs_gen, tc->bfs_dist, tc->bfs_q, tc->bfs_cur_gen);
        } else {
            std::vector<uint32_t> l_gen;
            std::vector<uint16_t> l_dist;
            std::vector<uint32_t> l_q;
            uint32_t l_cgen = 0u;
            fast_res = eval_border_distance_to_system(
                *tbl, static_cast<int32_t>(tgt_idx), &mat,
                l_gen, l_dist, l_q, l_cgen);
        }
    }
    if (tc) ++tc->to_sys_fast;

    if (g_s7b.verify_limit > 0u) {
        const uint64_t c = g_s7b.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (c < g_s7b.verify_limit) {
            const int32_t van = g_s7b.orig_border_dist_to_sys(borders_a, target_sys_v);
            verify_border_result(bp_act ? "ToSysBp" : "ToSysStatic", fast_res, van, cid_a, static_cast<int32_t>(tgt_idx));
            return van;
        }
        g_s7b.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
    }
    return fast_res;
}

} // namespace

// ============================================================================
// Verify Table, Telemetry & Lifecycle (namespace mts::s7m)
// ============================================================================

size_t get_s7m_border_verify_table(const S7BorderVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kS7BorderVerifyTable;
    }
    return sizeof(kS7BorderVerifyTable) / sizeof(kS7BorderVerifyTable[0]);
}

S7BorderStatsSnapshot get_s7m_border_stats() {
    S7BorderStatsSnapshot s{};
    s.enabled               = g_s7b.enabled;
    s.installed             = g_s7b.installed;
    s.hooks_ok              = g_s7b.hooks_ok;
    s.hooks_failed          = g_s7b.hooks_failed;
    s.base_graph_builds     = g_s7b.base_graph_builds.load(std::memory_order_relaxed);
    s.global_bp_refreshes   = g_s7b.global_bp_refreshes.load(std::memory_order_relaxed);
    s.weighted_table_builds = g_s7b.weighted_table_builds.load(std::memory_order_relaxed);
    s.hops_table_builds     = g_s7b.hops_table_builds.load(std::memory_order_relaxed);
    s.unsupported_sentinels = g_s7b.unsupported_sentinels.load(std::memory_order_relaxed);
    s.verify_limit          = g_s7b.verify_limit;
    s.verify_checks         = g_s7b.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches     = g_s7b.verify_mismatches.load(std::memory_order_relaxed);

    if (g_s7b.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&g_s7b.thread_count), 0, 0)),
            kMaxBorderThreads);
        for (uint32_t i = 0u; i < nt; ++i) {
            const S7mThreadCache& tc = g_s7b.threads[i];
            s.border_dist_fast        += tc.border_dist_fast;
            s.border_dist_shares_zero += tc.border_dist_shares_zero;
            s.border_dist_empty_max   += tc.border_dist_empty_max;
            s.border_dist_fallback    += tc.border_dist_fallback;
            s.to_sys_fast             += tc.to_sys_fast;
            s.to_sys_owned_quirk      += tc.to_sys_owned_quirk;
            s.to_sys_empty_zero       += tc.to_sys_empty_zero;
            s.to_sys_fallback         += tc.to_sys_fallback;
            s.thread_cache_hits       += tc.thread_cache_hits;
            s.thread_cache_misses     += tc.thread_cache_misses;
        }
    }
    return s;
}

OptModuleResult init_s7m_border(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s7m_border";

    const bool master    = mts_env_bool(L"MTS_OPT_S7_MONTHLY", false);
    const bool border_on = mts_env_bool(L"MTS_OPT_S7_MONTHLY_BORDER", master);
    if (!border_on) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S7_MONTHLY=0)");
        return res;
    }

    res.enabled        = true;
    g_s7b.enabled      = true;
    g_s7b.exe_base     = ctx.exe_base;
    g_s7b.log_fn       = ctx.log_fn;
    g_s7b.hooks_ok     = 0u;
    g_s7b.hooks_failed = 0u;

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S7_MONTHLY_VERIFY", vbuf, _countof(vbuf));
    g_s7b.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_s7m_verify_limit(vbuf) : 0u;

    g_s7b.threads = static_cast<S7mThreadCache*>(
        VirtualAlloc(nullptr, sizeof(S7mThreadCache) * kMaxBorderThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (g_s7b.threads) {
        g_s7b.tls_idx = TlsAlloc();
        if (g_s7b.tls_idx != TLS_OUT_OF_INDEXES) {
            g_s7b.fast_teb_tls = probe_fast_teb_tls(g_s7b.tls_idx);
        }
    }

    g_s7b.fn_shares_border = reinterpret_cast<SharesBorderFn>(ctx.exe_base + border_rva::kSharesBorder);
    const HookTxMark tx = mts_hook_tx_begin();

    if (mts_install_detour(
            "S7M6a_GetBorderDistance",
            ctx.exe_base + border_rva::kGetBorderDistance,
            reinterpret_cast<void*>(&detour_get_border_distance),
            reinterpret_cast<void**>(&g_s7b.orig_border_dist),
            kSigGetBorderDistance,
            sizeof(kSigGetBorderDistance)))
    {
        ++g_s7b.hooks_ok;
    } else {
        ++g_s7b.hooks_failed;
    }

    if (mts_install_detour(
            "S7M6b_GetBorderDistanceToSystem",
            ctx.exe_base + border_rva::kGetBorderDistanceToSystem,
            reinterpret_cast<void*>(&detour_get_border_distance_to_sys),
            reinterpret_cast<void**>(&g_s7b.orig_border_dist_to_sys),
            kSigGetBorderDistanceToSystem,
            sizeof(kSigGetBorderDistanceToSystem)))
    {
        ++g_s7b.hooks_ok;
    } else {
        ++g_s7b.hooks_failed;
    }

    if (g_s7b.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s7b.orig_border_dist        = nullptr;
        g_s7b.orig_border_dist_to_sys = nullptr;
        g_s7b.hooks_ok                = 0u;
    }

    g_s7b.installed  = (g_s7b.hooks_ok > 0u && g_s7b.hooks_failed == 0u);
    res.installed    = g_s7b.installed;
    res.hooks_ok     = g_s7b.hooks_ok;
    res.hooks_failed = g_s7b.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "multisource_csr=1 verify=%llu fast_tls=%d",
        static_cast<unsigned long long>(g_s7b.verify_limit),
        g_s7b.fast_teb_tls ? 1 : 0);
    return res;
}

void shutdown_s7m_border(bool process_terminating) {
    if (!g_s7b.enabled) {
        return;
    }
    if (!process_terminating) {
        AcquireSRWLockExclusive(&g_s7b.base_lock);
        g_s7b.active_base.reset();
        ReleaseSRWLockExclusive(&g_s7b.base_lock);

        AcquireSRWLockExclusive(&g_s7b.bp_lock);
        g_s7b.active_bp.reset();
        ReleaseSRWLockExclusive(&g_s7b.bp_lock);

        g_s7b.country_cache.reset();

        if (g_s7b.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s7b.tls_idx);
            g_s7b.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_s7b.threads) {
            const uint32_t nt = (std::min<uint32_t>)(
                static_cast<uint32_t>(InterlockedExchange(&g_s7b.thread_count, 0)),
                kMaxBorderThreads);
            for (uint32_t i = 0u; i < nt; ++i) {
                g_s7b.threads[i].~S7mThreadCache();
            }
            VirtualFree(g_s7b.threads, 0, MEM_RELEASE);
            g_s7b.threads = nullptr;
        }
    }
    g_s7b.installed = false;
}

void append_s7m_border_json(char* buf, size_t buf_cap, size_t* pos) {
    const S7BorderStatsSnapshot s = get_s7m_border_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"base_graph_builds\": %llu, \"global_bp_refreshes\": %llu, "
        "\"weighted_table_builds\": %llu, \"hops_table_builds\": %llu, \"unsupported_sentinels\": %llu, "
        "\"border_dist_fast\": %llu, \"border_dist_shares_zero\": %llu, "
        "\"border_dist_empty_max\": %llu, \"border_dist_fallback\": %llu, "
        "\"to_sys_fast\": %llu, \"to_sys_owned_quirk\": %llu, "
        "\"to_sys_empty_zero\": %llu, \"to_sys_fallback\": %llu, "
        "\"thread_cache_hits\": %llu, \"thread_cache_misses\": %llu, "
        "\"verify_limit\": %llu, \"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.base_graph_builds),
        static_cast<unsigned long long>(s.global_bp_refreshes),
        static_cast<unsigned long long>(s.weighted_table_builds),
        static_cast<unsigned long long>(s.hops_table_builds),
        static_cast<unsigned long long>(s.unsupported_sentinels),
        static_cast<unsigned long long>(s.border_dist_fast),
        static_cast<unsigned long long>(s.border_dist_shares_zero),
        static_cast<unsigned long long>(s.border_dist_empty_max),
        static_cast<unsigned long long>(s.border_dist_fallback),
        static_cast<unsigned long long>(s.to_sys_fast),
        static_cast<unsigned long long>(s.to_sys_owned_quirk),
        static_cast<unsigned long long>(s.to_sys_empty_zero),
        static_cast<unsigned long long>(s.to_sys_fallback),
        static_cast<unsigned long long>(s.thread_cache_hits),
        static_cast<unsigned long long>(s.thread_cache_misses),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace s7m
} // namespace mts
