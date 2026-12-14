// Pure C++20 Galactic Distance Matrix Kernel (shared between Windows & macOS)
// Must be included inside `namespace mts { ... }` after <algorithm>, <atomic>,
// <cstdint>, <cstring>, <limits>, <thread>, <vector>, and "pal/pal_env.h".

namespace detail_dm {

inline void* resolve_galactic_object_layout(
    const uint8_t*              pool,
    void*                       null_obj,
    uint32_t                    handle,
    const DistMatrixPoolLayout& layout) noexcept
{
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + layout.pool_cap_off);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + layout.pool_slots_off);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_handle = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + layout.gal_obj_handle_off);
                    if (obj_handle == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

// 4-ary Min-Heap for Cache-Resident Dijkstra (Lexicographic on (dist, hops)).
struct alignas(16) HeapNode {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(HeapNode) == 16, "HeapNode must be 16 bytes");

inline bool heap_less(const HeapNode& a, const HeapNode& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

class FourAryMinHeap {
public:
    void reserve(size_t cap) { data_.reserve(cap); }
    void clear() noexcept { data_.clear(); }
    bool empty() const noexcept { return data_.empty(); }

    inline void push(int64_t dist, uint32_t node, uint16_t hops) {
        size_t idx = data_.size();
        data_.push_back(HeapNode{dist, node, hops, 0});
        HeapNode* const arr = data_.data();
        const HeapNode item = arr[idx];
        while (idx > 0) {
            const size_t parent = (idx - 1u) >> 2;
            if (!heap_less(item, arr[parent])) break;
            arr[idx] = arr[parent];
            idx = parent;
        }
        arr[idx] = item;
    }

    inline HeapNode pop() noexcept {
        HeapNode* const arr = data_.data();
        const HeapNode top = arr[0];
        const size_t n = data_.size() - 1u;
        if (n == 0) {
            data_.pop_back();
            return top;
        }
        const HeapNode last = arr[n];
        data_.pop_back();

        size_t idx = 0;
        for (;;) {
            const size_t c0 = (idx << 2) + 1u;
            if (c0 >= n) break;

            size_t best = c0;
            const size_t end = (c0 + 4u < n) ? (c0 + 4u) : n;
            for (size_t c = c0 + 1u; c < end; ++c) {
                if (heap_less(arr[c], arr[best])) {
                    best = c;
                }
            }
            if (!heap_less(arr[best], last)) break;
            arr[idx] = arr[best];
            idx = best;
        }
        arr[idx] = last;
        return top;
    }

private:
    std::vector<HeapNode> data_;
};

} // namespace detail_dm

bool extract_and_validate_csr_with_layout(
    const uint8_t*              pool,
    void*                       null_obj,
    int32_t                     M,
    const std::vector<void*>&   systems,
    const DistMatrixPoolLayout& layout,
    CsrGraph*                   out_graph,
    uint32_t*                   out_active_systems,
    const char**                out_fail_reason)
{
    constexpr int64_t kMaxTotalWeight = (std::numeric_limits<int64_t>::max)() / 4;

    CsrGraph g{};
    g.num_nodes = M;
    g.row_ptr.assign(static_cast<size_t>(M) + 1u, 0u);
    g.is_endpoint.assign(static_cast<size_t>(M), 0u);

    uint32_t active_count = 0;
    size_t raw_edge_budget = 0;

    for (int32_t u = 0; u < M; ++u) {
        void* sys = systems[static_cast<size_t>(u)];
        if (!sys) continue;
        const auto* sys_bytes = static_cast<const uint8_t*>(sys);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(sys_bytes + layout.gal_obj_hl_count_off);
        if (raw_deg < 0) {
            *out_fail_reason = "negative_hyperlane_count";
            return false;
        }
        if (raw_deg > 0) {
            const void* edges_ptr = *reinterpret_cast<const void* const*>(sys_bytes + layout.gal_obj_hl_data_off);
            if (!edges_ptr) {
                *out_fail_reason = "null_hyperlane_data";
                return false;
            }
            g.is_endpoint[static_cast<size_t>(u)] = 1u;
            ++active_count;
            raw_edge_budget += static_cast<size_t>(raw_deg);
        }
    }

    g.edges.reserve(raw_edge_budget);

    std::vector<CsrEdge> local_edges;
    local_edges.reserve(32);

    int64_t total_weight_sum = 0;

    for (int32_t u = 0; u < M; ++u) {
        g.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(g.edges.size());
        if (!g.is_endpoint[static_cast<size_t>(u)]) continue;

        const auto* sys_bytes = static_cast<const uint8_t*>(systems[static_cast<size_t>(u)]);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(sys_bytes + layout.gal_obj_hl_count_off);
        const auto* raw_edges = *reinterpret_cast<const uint8_t* const*>(sys_bytes + layout.gal_obj_hl_data_off);

        local_edges.clear();
        for (int32_t k = 0; k < raw_deg; ++k) {
            const uint8_t* e = raw_edges + static_cast<size_t>(k) * layout.hl_stride;
            const uint32_t target_handle = *reinterpret_cast<const uint32_t*>(e + layout.hl_target_off);
            const int64_t  weight        = *reinterpret_cast<const int64_t*>(e + layout.hl_weight_off);

            void* target_obj = detail_dm::resolve_galactic_object_layout(pool, null_obj, target_handle, layout);
            const uint32_t target_obj_handle = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(target_obj) + layout.gal_obj_handle_off);
            const int16_t tid16 = static_cast<int16_t>(target_obj_handle & 0xFFFFu);
            if (tid16 < 0 || static_cast<int32_t>(tid16) >= M) {
                continue;
            }
            const int32_t v = static_cast<int32_t>(tid16);

            if (systems[static_cast<size_t>(v)] != target_obj) {
                *out_fail_reason = "hyperlane_target_not_in_systems";
                return false;
            }
            if (weight < 0) {
                *out_fail_reason = "negative_edge_weight";
                return false;
            }
            if (v == u) {
                continue;
            }
            local_edges.push_back(CsrEdge{weight, static_cast<uint32_t>(v), 0u});
        }

        if (!local_edges.empty()) {
            std::sort(local_edges.begin(), local_edges.end(),
                      [](const CsrEdge& a, const CsrEdge& b) {
                          return (a.to < b.to) || (a.to == b.to && a.weight < b.weight);
                      });
            uint32_t prev_to = UINT32_MAX;
            for (const CsrEdge& e : local_edges) {
                if (e.to == prev_to) continue;
                prev_to = e.to;
                if (e.weight > kMaxTotalWeight - total_weight_sum) {
                    *out_fail_reason = "edge_weight_overflow";
                    return false;
                }
                total_weight_sum += e.weight;
                g.edges.push_back(e);
            }
        }
    }
    g.row_ptr[static_cast<size_t>(M)] = static_cast<uint32_t>(g.edges.size());

    bool symmetric = true;
    for (int32_t u = 0; u < M && symmetric; ++u) {
        const uint32_t begin_u = g.row_ptr[static_cast<size_t>(u)];
        const uint32_t end_u   = g.row_ptr[static_cast<size_t>(u) + 1u];
        for (uint32_t ei = begin_u; ei < end_u; ++ei) {
            const uint32_t v = g.edges[ei].to;
            const int64_t  w = g.edges[ei].weight;
            const uint32_t begin_v = g.row_ptr[v];
            const uint32_t end_v   = g.row_ptr[v + 1u];
            bool found = false;
            for (uint32_t ej = begin_v; ej < end_v; ++ej) {
                if (g.edges[ej].to == static_cast<uint32_t>(u)) {
                    found = (g.edges[ej].weight == w);
                    break;
                }
                if (g.edges[ej].to > static_cast<uint32_t>(u)) break;
            }
            if (!found) {
                symmetric = false;
                break;
            }
        }
    }

    if (!symmetric) {
        *out_fail_reason = "asymmetric_hyperlanes";
        return false;
    }

    g.is_symmetric = true;
    *out_graph = std::move(g);
    if (out_active_systems) *out_active_systems = active_count;
    return true;
}

bool extract_and_validate_csr_from_pool(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   num_nodes,
    const std::vector<void*>& systems,
    CsrGraph*                 out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason)
{
    const DistMatrixPoolLayout win_layout{};
    return extract_and_validate_csr_with_layout(
        pool, null_obj, num_nodes, systems, win_layout,
        out_graph, out_active_systems, out_fail_reason);
}

uint32_t build_triangular_row_offsets(int32_t num_nodes, uint32_t* out_row_offsets) {
    if (num_nodes <= 1) return 0u;
    const uint32_t rows = static_cast<uint32_t>(num_nodes - 1);
    uint32_t acc = 0u;
    for (uint32_t r = 0u; r < rows; ++r) {
        if (out_row_offsets) {
            out_row_offsets[r] = acc;
        }
        acc += (rows - r);
    }
    return acc;
}

bool solve_apsp_csr_parallel(
    const CsrGraph&  graph,
    const uint32_t*  row_offsets,
    int64_t*         dist_values,
    uint16_t*        hop_values,
    uint32_t         requested_threads,
    CsrSolveMetrics* out_metrics)
{
    const int32_t M = graph.num_nodes;
    if (M <= 1) {
        if (out_metrics) *out_metrics = CsrSolveMetrics{};
        return true;
    }
    if (!row_offsets || !dist_values || !hop_values) return false;
    if (!graph.is_symmetric) return false;
    if (static_cast<int32_t>(graph.row_ptr.size()) != M + 1) return false;
    if (static_cast<int32_t>(graph.is_endpoint.size()) != M) return false;

    std::vector<int32_t> comp_id(static_cast<size_t>(M), -1);
    std::vector<int32_t> comp_size;
    std::vector<int32_t> bfs_q;
    bfs_q.reserve(static_cast<size_t>(M));

    const uint32_t* const row_ptr     = graph.row_ptr.data();
    const CsrEdge*  const edges       = graph.edges.data();
    const uint8_t*  const is_endpoint = graph.is_endpoint.data();

    for (int32_t start = 0; start < M; ++start) {
        if (comp_id[static_cast<size_t>(start)] != -1) continue;
        if (!is_endpoint[static_cast<size_t>(start)]) continue;

        const int32_t cid = static_cast<int32_t>(comp_size.size());
        bfs_q.clear();
        bfs_q.push_back(start);
        comp_id[static_cast<size_t>(start)] = cid;

        size_t head = 0;
        while (head < bfs_q.size()) {
            const int32_t u = bfs_q[head++];
            const uint32_t e0 = row_ptr[static_cast<size_t>(u)];
            const uint32_t e1 = row_ptr[static_cast<size_t>(u) + 1u];
            for (uint32_t ei = e0; ei < e1; ++ei) {
                const int32_t v = static_cast<int32_t>(edges[ei].to);
                if (comp_id[static_cast<size_t>(v)] == -1) {
                    comp_id[static_cast<size_t>(v)] = cid;
                    bfs_q.push_back(v);
                }
            }
        }
        comp_size.push_back(static_cast<int32_t>(bfs_q.size()));
    }

    const uint32_t num_components = static_cast<uint32_t>(comp_size.size());

    std::vector<int32_t> rem_targets_gt_u(static_cast<size_t>(M), 0);
    std::vector<int32_t> comp_seen_after(num_components, 0);
    std::vector<int32_t> active_sources;
    active_sources.reserve(static_cast<size_t>(M));

    for (int32_t u = M - 1; u >= 0; --u) {
        if (!is_endpoint[static_cast<size_t>(u)]) continue;
        const int32_t cid = comp_id[static_cast<size_t>(u)];
        if (cid < 0) continue;
        const int32_t rem = comp_seen_after[static_cast<size_t>(cid)];
        rem_targets_gt_u[static_cast<size_t>(u)] = rem;
        comp_seen_after[static_cast<size_t>(cid)] = rem + 1;
        if (rem > 0) {
            active_sources.push_back(u);
        }
    }

    std::reverse(active_sources.begin(), active_sources.end());
    const int32_t num_sources = static_cast<int32_t>(active_sources.size());

    if (num_sources == 0) {
        if (out_metrics) {
            out_metrics->num_components = num_components;
            out_metrics->sources_solved = 0;
            out_metrics->threads_used   = 1;
        }
        return true;
    }

    uint32_t num_threads = requested_threads;
    if (num_threads == 0) {
        num_threads = std::thread::hardware_concurrency();
        if (num_threads == 0) num_threads = 1;
    }
    if (num_threads > 32u) num_threads = 32u;
    if (static_cast<int32_t>(num_threads) > num_sources) {
        num_threads = static_cast<uint32_t>(num_sources);
    }
    if (num_threads == 0) num_threads = 1u;

    constexpr int32_t kChunkSize = 8;
    std::atomic<int32_t> cursor{0};

    auto worker_fn = [&](bool is_spawned_worker) {
        if (is_spawned_worker) {
            mts_set_current_thread_qos(MtsThreadRole::ComputeWorker);
        }
        std::vector<int64_t>      dist(static_cast<size_t>(M), 0);
        std::vector<uint16_t>     hops(static_cast<size_t>(M), 0);
        std::vector<uint32_t>     seen_gen(static_cast<size_t>(M), 0u);
        std::vector<int32_t>      sparse_targets;
        detail_dm::FourAryMinHeap heap;
        heap.reserve(static_cast<size_t>(M));
        sparse_targets.reserve(256);

        uint32_t gen = 0u;

        for (;;) {
            const int32_t start_idx = cursor.fetch_add(kChunkSize, std::memory_order_relaxed);
            if (start_idx >= num_sources) break;
            const int32_t end_idx = (start_idx + kChunkSize < num_sources)
                ? (start_idx + kChunkSize) : num_sources;

            for (int32_t si = start_idx; si < end_idx; ++si) {
                const int32_t src = active_sources[static_cast<size_t>(si)];
                const int32_t cid = comp_id[static_cast<size_t>(src)];
                int32_t remaining = rem_targets_gt_u[static_cast<size_t>(src)];
                const int32_t row_len = M - 1 - src;
                const bool use_sparse_write = (comp_size[static_cast<size_t>(cid)] * 4 < row_len);

                ++gen;
                if (gen == 0u) {
                    std::fill(seen_gen.begin(), seen_gen.end(), 0u);
                    gen = 1u;
                }

                heap.clear();
                if (use_sparse_write) {
                    sparse_targets.clear();
                }

                seen_gen[static_cast<size_t>(src)] = gen;
                dist[static_cast<size_t>(src)]     = 0;
                hops[static_cast<size_t>(src)]     = 0u;
                heap.push(0, static_cast<uint32_t>(src), 0u);

                while (!heap.empty()) {
                    const detail_dm::HeapNode cur = heap.pop();
                    const uint32_t u = cur.node;
                    if (cur.dist != dist[u] || cur.hops != hops[u]) {
                        continue;
                    }

                    if (static_cast<int32_t>(u) > src && is_endpoint[u]) {
                        if (use_sparse_write) {
                            sparse_targets.push_back(static_cast<int32_t>(u));
                        }
                        --remaining;
                        if (remaining == 0) {
                            break;
                        }
                    }

                    const uint32_t e0 = row_ptr[u];
                    const uint32_t e1 = row_ptr[u + 1u];
                    const int64_t  du = cur.dist;
                    const uint16_t nh = static_cast<uint16_t>(cur.hops + 1u);

                    for (uint32_t ei = e0; ei < e1; ++ei) {
                        const uint32_t v  = edges[ei].to;
                        const int64_t  nd = du + edges[ei].weight;
                        if (seen_gen[v] != gen) {
                            seen_gen[v] = gen;
                            dist[v]     = nd;
                            hops[v]     = nh;
                            heap.push(nd, v, nh);
                        } else {
                            const int64_t old_d = dist[v];
                            if (nd < old_d || (nd == old_d && nh < hops[v])) {
                                dist[v] = nd;
                                hops[v] = nh;
                                heap.push(nd, v, nh);
                            }
                        }
                    }
                }

                const size_t row_base = static_cast<size_t>(row_offsets[static_cast<size_t>(src)]);
                int64_t*  const out_d = dist_values + row_base;
                uint16_t* const out_h = hop_values  + row_base;

                if (use_sparse_write) {
                    for (const int32_t v : sparse_targets) {
                        const size_t col = static_cast<size_t>(v - src - 1);
                        out_d[col] = dist[static_cast<size_t>(v)];
                        out_h[col] = hops[static_cast<size_t>(v)];
                    }
                } else {
                    const int32_t offset = src + 1;
                    for (int32_t v = offset; v < M; ++v) {
                        if (seen_gen[static_cast<size_t>(v)] == gen && is_endpoint[static_cast<size_t>(v)]) {
                            const size_t col = static_cast<size_t>(v - offset);
                            out_d[col] = dist[static_cast<size_t>(v)];
                            out_h[col] = hops[static_cast<size_t>(v)];
                        }
                    }
                }
            }
        }
    };

    if (num_threads == 1u) {
        worker_fn(false);
    } else {
        std::vector<std::thread> workers;
        workers.reserve(num_threads - 1u);
        for (uint32_t t = 1u; t < num_threads; ++t) {
            workers.emplace_back(worker_fn, true);
        }
        worker_fn(false);
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    }

    if (out_metrics) {
        out_metrics->num_components = num_components;
        out_metrics->sources_solved = static_cast<uint32_t>(num_sources);
        out_metrics->threads_used   = num_threads;
    }
    return true;
}

uint64_t parse_distmatrix_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') return 0ULL;
    if (mts_wide_ieq(value, L"0") || mts_wide_ieq(value, L"false") || mts_wide_ieq(value, L"off")) {
        return 0ULL;
    }
    if (mts_wide_ieq(value, L"all")) {
        return (std::numeric_limits<uint64_t>::max)();
    }
    if (mts_wide_ieq(value, L"1") || mts_wide_ieq(value, L"true") ||
        mts_wide_ieq(value, L"on") || mts_wide_ieq(value, L"first")) {
        return 1ULL;
    }
    wchar_t* end = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &end, 10);
    if (end != value && *end == L'\0') {
        return static_cast<uint64_t>(parsed);
    }
    return 0ULL;
}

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
    size_t                                 max_samples_per_kind)
{
    DistMatrixVerifyReport rep{};
    if (out_samples) out_samples->clear();

    if (fast_dist_row_offsets_size != van_dist_row_offsets_size ||
        fast_hop_row_offsets_size  != van_hop_row_offsets_size  ||
        fast_dists_size            != van_dists_size            ||
        fast_hops_size             != van_hops_size             ||
        fast_bypass_size           != van_bypass_size) {
        rep.size_mismatch = true;
    }

    const int32_t common_doff = (std::min)(fast_dist_row_offsets_size, van_dist_row_offsets_size);
    if (common_doff > 0) {
        if (!fast_dist_row_offsets || !van_dist_row_offsets ||
            std::memcmp(fast_dist_row_offsets, van_dist_row_offsets,
                        static_cast<size_t>(common_doff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }
    const int32_t common_hoff = (std::min)(fast_hop_row_offsets_size, van_hop_row_offsets_size);
    if (common_hoff > 0) {
        if (!fast_hop_row_offsets || !van_hop_row_offsets ||
            std::memcmp(fast_hop_row_offsets, van_hop_row_offsets,
                        static_cast<size_t>(common_hoff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }

    size_t dist_samples_logged   = 0;
    size_t hop_samples_logged    = 0;
    size_t bypass_samples_logged = 0;

    const int32_t common_dists = (std::min)(fast_dists_size, van_dists_size);
    const int32_t common_hops  = (std::min)(fast_hops_size,  van_hops_size);
    const uint32_t* ref_off    = van_dist_row_offsets ? van_dist_row_offsets : fast_dist_row_offsets;
    const int32_t rows         = (num_nodes > 1) ? (std::min)(num_nodes - 1, common_doff) : 0;

    if (ref_off && rows > 0) {
        for (int32_t u = 0; u < rows; ++u) {
            const uint32_t base = ref_off[static_cast<size_t>(u)];
            for (int32_t v = u + 1; v < num_nodes; ++v) {
                const uint32_t idx = base + static_cast<uint32_t>(v - u - 1);
                if (static_cast<int32_t>(idx) < common_dists && fast_dists && van_dists) {
                    ++rep.total_pairs_checked;
                    if (fast_dists[idx] != van_dists[idx]) {
                        ++rep.dist_mismatches;
                        if (out_samples && dist_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(DistMatrixMismatchSample{
                                DistMatrixMismatchSample::Kind::Dist, u, v, fast_dists[idx], van_dists[idx]});
                            ++dist_samples_logged;
                        }
                    }
                }
                if (static_cast<int32_t>(idx) < common_hops && fast_hops && van_hops) {
                    if (fast_hops[idx] != van_hops[idx]) {
                        ++rep.hop_mismatches;
                        if (out_samples && hop_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(DistMatrixMismatchSample{
                                DistMatrixMismatchSample::Kind::Hop, u, v,
                                static_cast<int64_t>(fast_hops[idx]), static_cast<int64_t>(van_hops[idx])});
                            ++hop_samples_logged;
                        }
                    }
                }
            }
        }
    }

    if (fast_dists_size != van_dists_size) {
        const int64_t diff = static_cast<int64_t>(fast_dists_size) - static_cast<int64_t>(van_dists_size);
        rep.dist_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }
    if (fast_hops_size != van_hops_size) {
        const int64_t diff = static_cast<int64_t>(fast_hops_size) - static_cast<int64_t>(van_hops_size);
        rep.hop_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    const int32_t common_bypass = (std::min)(fast_bypass_size, van_bypass_size);
    if (common_bypass > 0 && fast_bypass && van_bypass) {
        for (int32_t u = 0; u < common_bypass; ++u) {
            ++rep.total_bypass_checked;
            if (fast_bypass[u] != van_bypass[u]) {
                ++rep.bypass_mismatches;
                if (out_samples && bypass_samples_logged < max_samples_per_kind) {
                    out_samples->push_back(DistMatrixMismatchSample{
                        DistMatrixMismatchSample::Kind::Bypass, u, -1, fast_bypass[u], van_bypass[u]});
                    ++bypass_samples_logged;
                }
            }
        }
    }
    if (fast_bypass_size != van_bypass_size) {
        const int64_t diff = static_cast<int64_t>(fast_bypass_size) - static_cast<int64_t>(van_bypass_size);
        rep.bypass_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    return rep;
}
