// Pure C++20 AI Bypass CSR & Bidir/Resumable Dijkstra/BFS Kernel
// Shared between Windows opt_ai.cpp and macOS kernel_ai.cpp.

namespace detail_ai {

static inline std::atomic<uint64_t> g_next_snap_uid{ 1u };

static inline bool lex_less(int64_t d1, uint32_t h1, int64_t d2, uint32_t h2) noexcept {
    return (d1 < d2) || (d1 == d2 && h1 < h2);
}

struct AiHeapEntry {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(AiHeapEntry) == 16, "AiHeapEntry must be 16 bytes");

static inline bool heap_entry_less(const AiHeapEntry& a, const AiHeapEntry& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

static inline void heap4_push(std::vector<AiHeapEntry>& h, const AiHeapEntry& val) {
    size_t pos = h.size();
    h.push_back(val);
    AiHeapEntry* const d = h.data();
    while (pos > 0u) {
        const size_t par = (pos - 1u) >> 2u;
        if (!heap_entry_less(val, d[par])) {
            break;
        }
        d[pos] = d[par];
        pos = par;
    }
    d[pos] = val;
}

static inline AiHeapEntry heap4_pop(std::vector<AiHeapEntry>& h) noexcept {
    AiHeapEntry* const d = h.data();
    const AiHeapEntry top  = d[0];
    const AiHeapEntry last = h.back();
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
                if (heap_entry_less(d[c], d[best])) {
                    best = c;
                }
            }
            if (!heap_entry_less(d[best], last)) {
                break;
            }
            d[pos] = d[best];
            pos = best;
        }
        d[pos] = last;
    }
    return top;
}

struct AiBidirScratch {
    uint32_t                 cur_gen = 0u;
    std::vector<uint32_t>    gen_f;
    std::vector<uint32_t>    gen_b;
    std::vector<int64_t>     dist_f;
    std::vector<int64_t>     dist_b;
    std::vector<uint16_t>    hops_f;
    std::vector<uint16_t>    hops_b;
    std::vector<AiHeapEntry> pq_f;
    std::vector<AiHeapEntry> pq_b;
    std::vector<uint32_t>    bfs_qf;
    std::vector<uint32_t>    bfs_qb;

    void ensure_capacity(int32_t n) {
        const size_t nu = static_cast<size_t>(n);
        if (gen_f.size() < nu) {
            gen_f.resize(nu, 0u);
            gen_b.resize(nu, 0u);
            dist_f.resize(nu, ai_rva::kInfDist);
            dist_b.resize(nu, ai_rva::kInfDist);
            hops_f.resize(nu, ai_rva::kUnreachableHops);
            hops_b.resize(nu, ai_rva::kUnreachableHops);
            bfs_qf.resize(nu);
            bfs_qb.resize(nu);
            if (pq_f.capacity() < 256u) {
                pq_f.reserve(256u);
                pq_b.reserve(256u);
            }
        }
    }

    uint32_t next_gen() {
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(gen_f.begin(), gen_f.end(), 0u);
            std::fill(gen_b.begin(), gen_b.end(), 0u);
            cur_gen = 1u;
        }
        return cur_gen;
    }
};

struct AiResumableSlotData {
    uint32_t                 cur_gen   = 0u;
    bool                     exhausted = false;
    uint32_t                 bfs_head  = 0u;
    std::vector<uint32_t>    node_gen;
    std::vector<uint8_t>     state; // 1 = open, 2 = settled
    std::vector<int64_t>     dist;
    std::vector<uint16_t>    hops;
    std::vector<AiHeapEntry> heap;
    std::vector<uint32_t>    bfs_q;

    uint32_t reset_for(int32_t n, uint8_t mode) {
        const size_t nu = static_cast<size_t>(n);
        if (node_gen.size() < nu) {
            node_gen.resize(nu, 0u);
            state.resize(nu, 0u);
            hops.resize(nu, ai_rva::kUnreachableHops);
        }
        if (mode == 0u && dist.size() < nu) {
            dist.resize(nu, ai_rva::kInfDist);
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(node_gen.begin(), node_gen.end(), 0u);
            cur_gen = 1u;
        }
        exhausted = false;
        bfs_head  = 0u;
        heap.clear();
        bfs_q.clear();
        return cur_gen;
    }
};

} // namespace detail_ai

struct AiQueryScratch {
    detail_ai::AiBidirScratch      bidir;
    detail_ai::AiResumableSlotData slots[AiThreadCache::kResumableSlots];
};

AiThreadCache::~AiThreadCache() noexcept {
    delete scratch;
    scratch = nullptr;
}

void release_ai_thread_cache_scratch(AiThreadCache* tc) noexcept {
    if (tc && tc->scratch) {
        delete tc->scratch;
        tc->scratch = nullptr;
    }
}

namespace detail_ai {

static inline AiQueryScratch* ensure_query_scratch(AiThreadCache* tc) {
    if (!tc) {
        return nullptr;
    }
    if (!tc->scratch) {
        tc->scratch = new AiQueryScratch();
    }
    return tc->scratch;
}

static inline size_t recent_tag_set_idx(int32_t anchor, uint8_t mode) noexcept {
    const uint32_t h = (static_cast<uint32_t>(anchor) * 2654435761u) ^ (static_cast<uint32_t>(mode) * 2246822519u);
    return static_cast<size_t>((h >> 24u) ^ h) & (AiThreadCache::kTagSets - 1u);
}

static constexpr uint64_t kRecentPromoteWindow = 32ULL;

static inline bool lookup_recent_tag(
    const AiRecentAnchorTag (&table)[AiThreadCache::kTagSets][AiThreadCache::kTagWays],
    uint64_t snap_uid,
    uint64_t tls_gen,
    uint64_t cur_qseq,
    int32_t  anchor,
    uint8_t  mode,
    uint8_t  dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(anchor, mode);
    const AiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < AiThreadCache::kTagWays; ++w) {
        if (ways[w].anchor == anchor &&
            ways[w].snap_uid == snap_uid &&
            ways[w].tls_gen == tls_gen &&
            ways[w].mode == mode &&
            ways[w].dir == dir &&
            (cur_qseq - ways[w].last_seq) <= kRecentPromoteWindow) {
            return true;
        }
    }
    return false;
}

static inline void insert_recent_tag(
    AiRecentAnchorTag (&table)[AiThreadCache::kTagSets][AiThreadCache::kTagWays],
    uint8_t           (&hands)[AiThreadCache::kTagSets],
    uint64_t          snap_uid,
    uint64_t          tls_gen,
    uint64_t          cur_qseq,
    int32_t           anchor,
    uint8_t           mode,
    uint8_t           dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(anchor, mode);
    AiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < AiThreadCache::kTagWays; ++w) {
        if (ways[w].anchor == anchor &&
            ways[w].snap_uid == snap_uid &&
            ways[w].tls_gen == tls_gen &&
            ways[w].mode == mode &&
            ways[w].dir == dir) {
            ways[w].last_seq = cur_qseq;
            return;
        }
    }
    const size_t way_i = static_cast<size_t>(hands[set_i]++) & (AiThreadCache::kTagWays - 1u);
    ways[way_i] = { snap_uid, tls_gen, cur_qseq, anchor, mode, dir, 0u };
}

static inline size_t pick_resumable_evict_slot(const AiThreadCache* tc, uint64_t tls_gen) noexcept {
    size_t   best_s    = 0u;
    uint64_t best_tick = UINT64_MAX;
    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        const AiResumableSlotMeta& m = tc->slots[s];
        if (!m.snap || m.tls_gen != tls_gen) {
            return s;
        }
        if (m.lru_tick < best_tick) {
            best_tick = m.lru_tick;
            best_s    = s;
        }
    }
    return best_s;
}

static AiDistResult run_bidir_weighted(
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiBidirScratch&              sc)
{
    const int32_t n = snap.num_nodes;
    sc.ensure_capacity(n);
    const uint32_t gen = sc.next_gen();

    uint32_t* const gen_f  = sc.gen_f.data();
    uint32_t* const gen_b  = sc.gen_b.data();
    int64_t*  const dist_f = sc.dist_f.data();
    int64_t*  const dist_b = sc.dist_b.data();
    uint16_t* const hops_f = sc.hops_f.data();
    uint16_t* const hops_b = sc.hops_b.data();

    auto& pq_f = sc.pq_f;
    auto& pq_b = sc.pq_b;
    pq_f.clear();
    pq_b.clear();

    const uint32_t s_u = static_cast<uint32_t>(src_sys);
    const uint32_t t_u = static_cast<uint32_t>(dst_sys);

    gen_f[s_u]  = gen;
    dist_f[s_u] = 0LL;
    hops_f[s_u] = 0u;
    pq_f.push_back({ 0LL, s_u, 0u, 0u });

    gen_b[t_u]  = gen;
    dist_b[t_u] = 0LL;
    hops_b[t_u] = 0u;
    pq_b.push_back({ 0LL, t_u, 0u, 0u });

    int64_t  best_d = ai_rva::kInfDist;
    uint32_t best_h = ai_rva::kUnreachableHops;

    const uint32_t* const f_rp = snap.fwd_row_ptr.data();
    const uint32_t* const f_to = snap.fwd_to.data();
    const int64_t*  const f_co = snap.fwd_cost.data();

    const uint32_t* const r_rp = snap.rev_row_ptr.data();
    const uint32_t* const r_fr = snap.rev_from.data();
    const int64_t*  const r_co = snap.rev_cost.data();

    for (;;) {
        while (!pq_f.empty()) {
            const AiHeapEntry& tf = pq_f[0];
            if (tf.dist == dist_f[tf.node] && tf.hops == hops_f[tf.node]) {
                break;
            }
            heap4_pop(pq_f);
        }
        while (!pq_b.empty()) {
            const AiHeapEntry& tb = pq_b[0];
            if (tb.dist == dist_b[tb.node] && tb.hops == hops_b[tb.node]) {
                break;
            }
            heap4_pop(pq_b);
        }

        if (pq_f.empty() || pq_b.empty()) {
            break;
        }

        if (best_d < ai_rva::kInfDist && (pq_f[0].dist + pq_b[0].dist > best_d)) {
            break;
        }

        const bool expand_fwd = (pq_f[0].dist < pq_b[0].dist) ||
                                (pq_f[0].dist == pq_b[0].dist && pq_f.size() <= pq_b.size());

        if (expand_fwd) {
            const AiHeapEntry cur = heap4_pop(pq_f);
            const uint32_t u  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                continue;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);

            const uint32_t eb = f_rp[u];
            const uint32_t ee = f_rp[u + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v  = f_to[ei];
                const int64_t  nd = cur.dist + f_co[ei];
                bool improved = false;
                if (gen_f[v] != gen) {
                    gen_f[v]  = gen;
                    dist_f[v] = nd;
                    hops_f[v] = nh16;
                    improved  = true;
                } else if (nd < dist_f[v] || (nd == dist_f[v] && nh16 < hops_f[v])) {
                    dist_f[v] = nd;
                    hops_f[v] = nh16;
                    improved  = true;
                }
                if (improved) {
                    if (gen_b[v] == gen) {
                        const int64_t  md = nd + dist_b[v];
                        const uint32_t mh = nh + static_cast<uint32_t>(hops_b[v]);
                        if (lex_less(md, mh, best_d, best_h)) {
                            best_d = md;
                            best_h = mh;
                        }
                    }
                    if (nd <= best_d) {
                        heap4_push(pq_f, { nd, v, nh16, 0u });
                    }
                }
            }
        } else {
            const AiHeapEntry cur = heap4_pop(pq_b);
            const uint32_t v  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                continue;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);

            const uint32_t eb = r_rp[v];
            const uint32_t ee = r_rp[v + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t u  = r_fr[ei];
                const int64_t  nd = cur.dist + r_co[ei];
                bool improved = false;
                if (gen_b[u] != gen) {
                    gen_b[u]  = gen;
                    dist_b[u] = nd;
                    hops_b[u] = nh16;
                    improved  = true;
                } else if (nd < dist_b[u] || (nd == dist_b[u] && nh16 < hops_b[u])) {
                    dist_b[u] = nd;
                    hops_b[u] = nh16;
                    improved  = true;
                }
                if (improved) {
                    if (gen_f[u] == gen) {
                        const int64_t  md = dist_f[u] + nd;
                        const uint32_t mh = static_cast<uint32_t>(hops_f[u]) + nh;
                        if (lex_less(md, mh, best_d, best_h)) {
                            best_d = md;
                            best_h = mh;
                        }
                    }
                    if (nd <= best_d) {
                        heap4_push(pq_b, { nd, u, nh16, 0u });
                    }
                }
            }
        }
    }

    if (best_d >= ai_rva::kInfDist || best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { best_d, static_cast<uint16_t>(best_h), 0u, 0u };
}

static AiDistResult run_bidir_hops(
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiBidirScratch&              sc)
{
    const int32_t n = snap.num_nodes;
    sc.ensure_capacity(n);
    const uint32_t gen = sc.next_gen();

    uint32_t* const gen_f  = sc.gen_f.data();
    uint32_t* const gen_b  = sc.gen_b.data();
    uint16_t* const hops_f = sc.hops_f.data();
    uint16_t* const hops_b = sc.hops_b.data();
    uint32_t* const q_f    = sc.bfs_qf.data();
    uint32_t* const q_b    = sc.bfs_qb.data();

    const uint32_t s_u = static_cast<uint32_t>(src_sys);
    const uint32_t t_u = static_cast<uint32_t>(dst_sys);

    gen_f[s_u]  = gen;
    hops_f[s_u] = 0u;
    size_t qh_f = 0u;
    size_t qt_f = 0u;
    q_f[qt_f++] = s_u;

    gen_b[t_u]  = gen;
    hops_b[t_u] = 0u;
    size_t qh_b = 0u;
    size_t qt_b = 0u;
    q_b[qt_b++] = t_u;

    uint32_t best_h = ai_rva::kUnreachableHops;

    const uint32_t* const f_rp = snap.fwd_row_ptr.data();
    const uint32_t* const f_to = snap.fwd_to.data();
    const uint32_t* const r_rp = snap.rev_row_ptr.data();
    const uint32_t* const r_fr = snap.rev_from.data();

    while (qh_f < qt_f && qh_b < qt_b) {
        const uint32_t lvl_f = hops_f[q_f[qh_f]];
        const uint32_t lvl_b = hops_b[q_b[qh_b]];
        if (lvl_f + lvl_b + 1u >= best_h) {
            break;
        }

        if ((qt_f - qh_f) <= (qt_b - qh_b)) {
            const size_t   lvl_end = qt_f;
            const uint32_t nh      = lvl_f + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                break;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            while (qh_f < lvl_end) {
                const uint32_t u  = q_f[qh_f++];
                const uint32_t eb = f_rp[u];
                const uint32_t ee = f_rp[u + 1u];
                for (uint32_t ei = eb; ei < ee; ++ei) {
                    const uint32_t v = f_to[ei];
                    if (gen_f[v] != gen) {
                        gen_f[v]    = gen;
                        hops_f[v]   = nh16;
                        q_f[qt_f++] = v;
                        if (gen_b[v] == gen) {
                            const uint32_t cand = nh + static_cast<uint32_t>(hops_b[v]);
                            if (cand < best_h) {
                                best_h = cand;
                            }
                        }
                    }
                }
            }
        } else {
            const size_t   lvl_end = qt_b;
            const uint32_t nh      = lvl_b + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                break;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            while (qh_b < lvl_end) {
                const uint32_t v  = q_b[qh_b++];
                const uint32_t eb = r_rp[v];
                const uint32_t ee = r_rp[v + 1u];
                for (uint32_t ei = eb; ei < ee; ++ei) {
                    const uint32_t u = r_fr[ei];
                    if (gen_b[u] != gen) {
                        gen_b[u]    = gen;
                        hops_b[u]   = nh16;
                        q_b[qt_b++] = u;
                        if (gen_f[u] == gen) {
                            const uint32_t cand = static_cast<uint32_t>(hops_f[u]) + nh;
                            if (cand < best_h) {
                                best_h = cand;
                            }
                        }
                    }
                }
            }
        }
    }

    if (best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { static_cast<int64_t>(best_h) * ai_rva::kFixedOne, static_cast<uint16_t>(best_h), 0u, 0u };
}

static void init_resumable_weighted_slot(
    AiResumableSlotMeta&         meta,
    AiResumableSlotData&         data,
    const CountryBypassSnapshot& snap,
    uint64_t                     tls_gen,
    uint64_t                     lru_tick,
    int32_t                      anchor,
    uint8_t                      dir)
{
    const uint32_t gen = data.reset_for(snap.num_nodes, 0u);
    const uint32_t a_u = static_cast<uint32_t>(anchor);
    data.node_gen[a_u] = gen;
    data.state[a_u]    = 1u;
    data.dist[a_u]     = 0LL;
    data.hops[a_u]     = 0u;
    data.heap.push_back({ 0LL, a_u, 0u, 0u });

    meta.snap     = &snap;
    meta.snap_uid = snap.snap_uid;
    meta.tls_gen  = tls_gen;
    meta.lru_tick = lru_tick;
    meta.anchor   = anchor;
    meta.mode     = 0u;
    meta.dir      = dir;
}

static AiDistResult query_resumable_weighted_slot(
    const CountryBypassSnapshot& snap,
    AiResumableSlotData&         data,
    uint8_t                      dir,
    int32_t                      target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen  = data.node_gen.data();
    uint8_t*  const state = data.state.data();
    int64_t*  const dist  = data.dist.data();
    uint16_t* const hops  = data.hops.data();

    if (ngen[t_u] == gen && state[t_u] == 2u) {
        return { dist[t_u], hops[t_u], 0u, 0u };
    }
    if (data.exhausted) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }

    const uint32_t* const rp = (dir == 0u) ? snap.fwd_row_ptr.data() : snap.rev_row_ptr.data();
    const uint32_t* const nb = (dir == 0u) ? snap.fwd_to.data()      : snap.rev_from.data();
    const int64_t*  const co = (dir == 0u) ? snap.fwd_cost.data()    : snap.rev_cost.data();
    auto&                 pq = data.heap;

    while (!pq.empty()) {
        const AiHeapEntry cur = heap4_pop(pq);
        const uint32_t u = cur.node;
        if (state[u] == 2u || cur.dist != dist[u] || cur.hops != hops[u]) {
            continue;
        }
        state[u] = 2u;

        const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
        if (nh < ai_rva::kUnreachableHops) {
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            const uint32_t eb   = rp[u];
            const uint32_t ee   = rp[u + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v  = nb[ei];
                const int64_t  nd = cur.dist + co[ei];
                if (ngen[v] != gen) {
                    ngen[v]  = gen;
                    state[v] = 1u;
                    dist[v]  = nd;
                    hops[v]  = nh16;
                    heap4_push(pq, { nd, v, nh16, 0u });
                } else if (state[v] != 2u && (nd < dist[v] || (nd == dist[v] && nh16 < hops[v]))) {
                    dist[v] = nd;
                    hops[v] = nh16;
                    heap4_push(pq, { nd, v, nh16, 0u });
                }
            }
        }

        if (u == t_u) {
            return { cur.dist, cur.hops, 0u, 0u };
        }
    }

    data.exhausted = true;
    return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
}

static void init_resumable_hops_slot(
    AiResumableSlotMeta&         meta,
    AiResumableSlotData&         data,
    const CountryBypassSnapshot& snap,
    uint64_t                     tls_gen,
    uint64_t                     lru_tick,
    int32_t                      anchor,
    uint8_t                      dir)
{
    const uint32_t gen = data.reset_for(snap.num_nodes, 1u);
    const uint32_t a_u = static_cast<uint32_t>(anchor);
    data.node_gen[a_u] = gen;
    data.hops[a_u]     = 0u;
    data.bfs_q.push_back(a_u);

    meta.snap     = &snap;
    meta.snap_uid = snap.snap_uid;
    meta.tls_gen  = tls_gen;
    meta.lru_tick = lru_tick;
    meta.anchor   = anchor;
    meta.mode     = 1u;
    meta.dir      = dir;
}

static AiDistResult query_resumable_hops_slot(
    const CountryBypassSnapshot& snap,
    AiResumableSlotData&         data,
    uint8_t                      dir,
    int32_t                      target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen = data.node_gen.data();
    uint16_t* const hops = data.hops.data();

    if (ngen[t_u] == gen) {
        const uint16_t h = hops[t_u];
        return { static_cast<int64_t>(h) * ai_rva::kFixedOne, h, 0u, 0u };
    }
    if (data.exhausted) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }

    const uint32_t* const rp = (dir == 0u) ? snap.fwd_row_ptr.data() : snap.rev_row_ptr.data();
    const uint32_t* const nb = (dir == 0u) ? snap.fwd_to.data()      : snap.rev_from.data();
    auto&                 q  = data.bfs_q;

    while (data.bfs_head < static_cast<uint32_t>(q.size())) {
        const uint32_t u  = q[data.bfs_head++];
        const uint32_t nh = static_cast<uint32_t>(hops[u]) + 1u;
        if (nh >= ai_rva::kUnreachableHops) {
            continue;
        }
        const uint16_t nh16 = static_cast<uint16_t>(nh);
        const uint32_t eb   = rp[u];
        const uint32_t ee   = rp[u + 1u];
        bool found_target   = false;

        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = nb[ei];
            if (ngen[v] != gen) {
                ngen[v] = gen;
                hops[v] = nh16;
                q.push_back(v);
                if (v == t_u) {
                    found_target = true;
                }
            }
        }
        if (found_target) {
            return { static_cast<int64_t>(nh16) * ai_rva::kFixedOne, nh16, 0u, 0u };
        }
    }

    data.exhausted = true;
    return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
}

} // namespace detail_ai

int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) {
    const int64_t base_c = base_cost_global + ai_rva::kFixedOne;
    if (base_speed_global == 0) {
        return base_c + 0x00000000FFFFFFFFLL;
    }
    const uint64_t shifted = static_cast<uint64_t>(raw_weight) + 0x53e2d6238da3ULL;
    if (shifted <= 0xa7c5ac471b46ULL) {
        return base_c + (raw_weight * ai_rva::kFixedOne) / base_speed_global;
    }
    const int64_t abs_speed = (base_speed_global < 0) ? -base_speed_global : base_speed_global;
    if (abs_speed >= 10000000000LL) {
        return base_c + raw_weight / (base_speed_global / ai_rva::kFixedOne);
    }
    const int64_t q1        = raw_weight / ai_rva::kFixedOne;
    const int64_t q1_scaled = q1 * ai_rva::kFixedOne;
    const int64_t rem1      = raw_weight - q1_scaled;
    const int64_t d1        = q1_scaled / base_speed_global;
    const int64_t r1        = q1_scaled % base_speed_global;
    const int64_t part1     = (rem1 * ai_rva::kFixedOne) / base_speed_global;
    const int64_t part2     = (r1 * ai_rva::kFixedOne) / base_speed_global;
    return base_c + part1 + part2 + d1 * ai_rva::kFixedOne;
}

bool build_galaxy_hyperlane_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyHyperlaneGraph*        out_graph)
{
    (void)requested_threads;
    if (!out_graph) {
        return false;
    }
    const int32_t n = input.num_nodes;
    if (n <= 0 || n > kAiMaxApspNodes) {
        return false;
    }
    if (input.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }
    if (input.row_ptr[0] != 0u || input.row_ptr[static_cast<size_t>(n)] != input.edges.size()) {
        return false;
    }

    out_graph->num_nodes = n;
    out_graph->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_graph->edge_to.clear();
    out_graph->edge_cost.clear();
    out_graph->edge_to.reserve(input.edges.size());
    out_graph->edge_cost.reserve(input.edges.size());

    std::vector<AiCsrEdge> row_tmp;
    row_tmp.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = input.row_ptr[static_cast<size_t>(u)];
        const uint32_t ee = input.row_ptr[static_cast<size_t>(u) + 1u];
        if (ee < eb || ee > input.edges.size()) {
            return false;
        }
        out_graph->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_graph->edge_to.size());
        if (eb == ee) {
            continue;
        }

        bool already_clean = true;
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const AiCsrEdge& e = input.edges[ei];
            if (e.cost <= 0LL || e.to >= static_cast<uint32_t>(n) || e.to == static_cast<uint32_t>(u)) {
                already_clean = false;
                break;
            }
            if (ei > eb && e.to <= input.edges[ei - 1u].to) {
                already_clean = false;
                break;
            }
        }

        if (already_clean) {
            for (uint32_t ei = eb; ei < ee; ++ei) {
                out_graph->edge_to.push_back(input.edges[ei].to);
                out_graph->edge_cost.push_back(input.edges[ei].cost);
            }
        } else {
            row_tmp.clear();
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const AiCsrEdge& e = input.edges[ei];
                if (e.cost <= 0LL || e.to >= static_cast<uint32_t>(n)) {
                    return false;
                }
                if (e.to == static_cast<uint32_t>(u)) {
                    continue;
                }
                row_tmp.push_back(e);
            }
            std::sort(row_tmp.begin(), row_tmp.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
                if (a.to != b.to) return a.to < b.to;
                return a.cost < b.cost;
            });
            for (size_t i = 0u; i < row_tmp.size(); ++i) {
                if (i == 0u || row_tmp[i].to != row_tmp[i - 1u].to) {
                    out_graph->edge_to.push_back(row_tmp[i].to);
                    out_graph->edge_cost.push_back(row_tmp[i].cost);
                }
            }
        }
    }
    out_graph->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_graph->edge_to.size());

    bool sym = true;
    const uint32_t* const rp = out_graph->row_ptr.data();
    const uint32_t* const et = out_graph->edge_to.data();
    const int64_t*  const ec = out_graph->edge_cost.data();
    for (int32_t u = 0; u < n && sym; ++u) {
        const uint32_t eb = rp[u];
        const uint32_t ee = rp[u + 1];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = et[ei];
            const int64_t  c = ec[ei];
            uint32_t lo = rp[v];
            uint32_t hi = rp[v + 1u];
            bool found = false;
            while (lo < hi) {
                const uint32_t mid = lo + ((hi - lo) >> 1u);
                const uint32_t mt  = et[mid];
                if (mt == static_cast<uint32_t>(u)) {
                    found = (ec[mid] == c);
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

    out_graph->is_symmetric = sym;
    if (sym) {
        out_graph->rev_row_ptr.clear();
        out_graph->rev_row_ptr.shrink_to_fit();
        out_graph->rev_edge_from.clear();
        out_graph->rev_edge_from.shrink_to_fit();
        out_graph->rev_edge_cost.clear();
        out_graph->rev_edge_cost.shrink_to_fit();
    } else {
        const size_t total_e = out_graph->edge_to.size();
        out_graph->rev_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
        for (size_t ei = 0u; ei < total_e; ++ei) {
            ++out_graph->rev_row_ptr[static_cast<size_t>(et[ei]) + 1u];
        }
        for (int32_t u = 0; u < n; ++u) {
            out_graph->rev_row_ptr[static_cast<size_t>(u) + 1u] += out_graph->rev_row_ptr[static_cast<size_t>(u)];
        }
        out_graph->rev_edge_from.resize(total_e);
        out_graph->rev_edge_cost.resize(total_e);
        std::vector<uint32_t> wpos = out_graph->rev_row_ptr;
        for (int32_t u = 0; u < n; ++u) {
            const uint32_t eb = rp[u];
            const uint32_t ee = rp[u + 1];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v   = et[ei];
                const uint32_t pos = wpos[v]++;
                out_graph->rev_edge_from[pos] = static_cast<uint32_t>(u);
                out_graph->rev_edge_cost[pos] = ec[ei];
            }
        }
    }

    std::vector<uint8_t> seen_portal(static_cast<size_t>(n), 0u);
    uint32_t g_cnt = 0u;
    for (int32_t psys : input.global_portal_sys) {
        if (psys >= 0 && psys < n && seen_portal[static_cast<size_t>(psys)] == 0u) {
            seen_portal[static_cast<size_t>(psys)] = 1u;
            ++g_cnt;
        }
    }
    out_graph->num_global_portals = g_cnt;
    return true;
}

bool build_country_bypass_snapshot(
    const GalaxyHyperlaneGraph&              graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryBypassSnapshot*                   out_snap)
{
    if (!out_snap) {
        return false;
    }
    const int32_t n = graph.num_nodes;
    if (n <= 0 || n > kAiMaxApspNodes || graph.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }

    out_snap->snap_uid    = detail_ai::g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
    out_snap->graph_epoch = graph.epoch;
    out_snap->num_nodes   = n;
    out_snap->k           = 0u;
    out_snap->has_time    = build_weighted;
    out_snap->unsupported = false;

    std::vector<uint32_t> bp_row_ptr(static_cast<size_t>(n) + 1u, 0u);
    std::vector<uint8_t>  is_portal(static_cast<size_t>(n), 0u);
    size_t   valid_bp_edges = 0u;
    uint32_t portal_cnt     = 0u;

    for (const auto& e : bypass_edges) {
        if (e.src_sys < 0 || e.src_sys >= n || e.dst_sys < 0 || e.dst_sys >= n) {
            return false;
        }
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        if (e.weighted_cost <= 0LL) {
            return false;
        }
        ++bp_row_ptr[static_cast<size_t>(e.src_sys) + 1u];
        ++valid_bp_edges;
        if (is_portal[static_cast<size_t>(e.src_sys)] == 0u) {
            is_portal[static_cast<size_t>(e.src_sys)] = 1u;
            ++portal_cnt;
        }
        if (is_portal[static_cast<size_t>(e.dst_sys)] == 0u) {
            is_portal[static_cast<size_t>(e.dst_sys)] = 1u;
            ++portal_cnt;
        }
    }

    out_snap->k = portal_cnt;

    if (valid_bp_edges == 0u) {
        out_snap->fwd_row_ptr = graph.row_ptr;
        out_snap->fwd_to      = graph.edge_to;
        if (build_weighted) {
            out_snap->fwd_cost = graph.edge_cost;
        } else {
            out_snap->fwd_cost.clear();
            out_snap->fwd_cost.shrink_to_fit();
        }

        if (graph.is_symmetric) {
            out_snap->rev_row_ptr = graph.row_ptr;
            out_snap->rev_from    = graph.edge_to;
            if (build_weighted) {
                out_snap->rev_cost = graph.edge_cost;
            } else {
                out_snap->rev_cost.clear();
                out_snap->rev_cost.shrink_to_fit();
            }
        } else {
            out_snap->rev_row_ptr = graph.rev_row_ptr;
            out_snap->rev_from    = graph.rev_edge_from;
            if (build_weighted) {
                out_snap->rev_cost = graph.rev_edge_cost;
            } else {
                out_snap->rev_cost.clear();
                out_snap->rev_cost.shrink_to_fit();
            }
        }
        return true;
    }

    for (int32_t u = 0; u < n; ++u) {
        bp_row_ptr[static_cast<size_t>(u) + 1u] += bp_row_ptr[static_cast<size_t>(u)];
    }

    struct BpTargetCost {
        uint32_t to;
        int64_t  cost;
    };
    std::vector<BpTargetCost> bp_sorted(valid_bp_edges);
    std::vector<uint32_t>     bp_wpos = bp_row_ptr;
    for (const auto& e : bypass_edges) {
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        const uint32_t pos = bp_wpos[static_cast<size_t>(e.src_sys)]++;
        bp_sorted[pos] = { static_cast<uint32_t>(e.dst_sys), e.weighted_cost };
    }

    const size_t max_merged = graph.edge_to.size() + valid_bp_edges;
    out_snap->fwd_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_snap->fwd_to.clear();
    out_snap->fwd_cost.clear();
    out_snap->fwd_to.reserve(max_merged);
    if (build_weighted) {
        out_snap->fwd_cost.reserve(max_merged);
    }

    const uint32_t* const h_rp = graph.row_ptr.data();
    const uint32_t* const h_to = graph.edge_to.data();
    const int64_t*  const h_co = graph.edge_cost.data();

    for (int32_t u = 0; u < n; ++u) {
        out_snap->fwd_row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_snap->fwd_to.size());
        const uint32_t hb = h_rp[u];
        const uint32_t he = h_rp[u + 1];
        const uint32_t bb = bp_row_ptr[static_cast<size_t>(u)];
        const uint32_t be = bp_row_ptr[static_cast<size_t>(u) + 1u];

        if (bb == be) {
            if (hb < he) {
                out_snap->fwd_to.insert(out_snap->fwd_to.end(), h_to + hb, h_to + he);
                if (build_weighted) {
                    out_snap->fwd_cost.insert(out_snap->fwd_cost.end(), h_co + hb, h_co + he);
                }
            }
            continue;
        }

        BpTargetCost* const b_ptr = bp_sorted.data();
        std::sort(b_ptr + bb, b_ptr + be, [](const BpTargetCost& a, const BpTargetCost& b) {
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
                out_snap->fwd_to.push_back(ht);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back(h_co[hi]);
                }
                ++hi;
            } else if (bt < ht) {
                out_snap->fwd_to.push_back(bt);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back(b_ptr[bi].cost);
                }
                ++bi;
            } else {
                out_snap->fwd_to.push_back(ht);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back((std::min)(h_co[hi], b_ptr[bi].cost));
                }
                ++hi;
                ++bi;
            }
        }
        while (hi < he) {
            out_snap->fwd_to.push_back(h_to[hi]);
            if (build_weighted) {
                out_snap->fwd_cost.push_back(h_co[hi]);
            }
            ++hi;
        }
        while (bi < bu) {
            out_snap->fwd_to.push_back(b_ptr[bi].to);
            if (build_weighted) {
                out_snap->fwd_cost.push_back(b_ptr[bi].cost);
            }
            ++bi;
        }
    }
    out_snap->fwd_row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_snap->fwd_to.size());

    const size_t total_e = out_snap->fwd_to.size();
    if (out_snap->fwd_to.capacity() > total_e + 256u) {
        out_snap->fwd_to.shrink_to_fit();
        if (build_weighted) {
            out_snap->fwd_cost.shrink_to_fit();
        }
    }
    if (!build_weighted) {
        out_snap->fwd_cost.shrink_to_fit();
    }

    out_snap->rev_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    const uint32_t* const f_rp = out_snap->fwd_row_ptr.data();
    const uint32_t* const f_to = out_snap->fwd_to.data();
    const int64_t*  const f_co = build_weighted ? out_snap->fwd_cost.data() : nullptr;

    for (size_t ei = 0u; ei < total_e; ++ei) {
        ++out_snap->rev_row_ptr[static_cast<size_t>(f_to[ei]) + 1u];
    }
    for (int32_t u = 0; u < n; ++u) {
        out_snap->rev_row_ptr[static_cast<size_t>(u) + 1u] += out_snap->rev_row_ptr[static_cast<size_t>(u)];
    }

    out_snap->rev_from.resize(total_e);
    if (build_weighted) {
        out_snap->rev_cost.resize(total_e);
    } else {
        out_snap->rev_cost.clear();
        out_snap->rev_cost.shrink_to_fit();
    }

    std::vector<uint32_t> rev_wpos = out_snap->rev_row_ptr;
    uint32_t* const r_fr = out_snap->rev_from.data();
    int64_t*  const r_co = build_weighted ? out_snap->rev_cost.data() : nullptr;

    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = f_rp[u];
        const uint32_t ee = f_rp[u + 1];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v   = f_to[ei];
            const uint32_t pos = rev_wpos[v]++;
            r_fr[pos] = static_cast<uint32_t>(u);
            if (build_weighted) {
                r_co[pos] = f_co[ei];
            }
        }
    }

    return true;
}

AiDistResult query_portal_weighted(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || !snap.has_time || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    if (!tls_cache) {
        detail_ai::AiBidirScratch local_sc;
        return detail_ai::run_bidir_weighted(snap, src_sys, dst_sys, local_sc);
    }

    AiQueryScratch* const sc = detail_ai::ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        AiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 0u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return detail_ai::query_resumable_weighted_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return detail_ai::query_resumable_weighted_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    if (detail_ai::lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 0u, 0u)) {
        const size_t ev = detail_ai::pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        detail_ai::init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return detail_ai::query_resumable_weighted_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (detail_ai::lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u)) {
        detail_ai::insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
        const size_t ev = detail_ai::pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        detail_ai::init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return detail_ai::query_resumable_weighted_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    detail_ai::insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
    detail_ai::insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u);
    ++tls_cache->queries_bidir_cold;
    return detail_ai::run_bidir_weighted(snap, src_sys, dst_sys, sc->bidir);
}

AiDistResult query_portal_hops(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    if (!tls_cache) {
        detail_ai::AiBidirScratch local_sc;
        return detail_ai::run_bidir_hops(snap, src_sys, dst_sys, local_sc);
    }

    AiQueryScratch* const sc = detail_ai::ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        AiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 1u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return detail_ai::query_resumable_hops_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return detail_ai::query_resumable_hops_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    if (detail_ai::lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 1u, 0u)) {
        const size_t ev = detail_ai::pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        detail_ai::init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return detail_ai::query_resumable_hops_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (detail_ai::lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u)) {
        detail_ai::insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
        const size_t ev = detail_ai::pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        detail_ai::init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return detail_ai::query_resumable_hops_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    detail_ai::insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
    detail_ai::insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u);
    ++tls_cache->queries_bidir_cold;
    return detail_ai::run_bidir_hops(snap, src_sys, dst_sys, sc->bidir);
}

void compute_lpt_order(const uint64_t* weights, int32_t count, int32_t* out_order) {
    if (!out_order || count <= 0) {
        return;
    }
    for (int32_t i = 0; i < count; ++i) {
        out_order[i] = i;
    }
    if (!weights || count < 2) {
        return;
    }
    std::sort(out_order, out_order + count, [weights](int32_t a, int32_t b) {
        if (weights[a] != weights[b]) {
            return weights[a] > weights[b];
        }
        return a < b;
    });
}

void compute_tpt1_interactive_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t         lead_light,
    int32_t*        out_order)
{
    compute_lpt_order(weights, count, out_order);
    if (!weights || !out_order || count <= 2 || lead_light <= 0) {
        return;
    }
    const int32_t k = (lead_light < count - 1) ? lead_light : (count - 1);
    int32_t light_buf[8];
    const int32_t clamped_k = (k <= 8) ? k : 8;
    for (int32_t i = 0; i < clamped_k; ++i) {
        light_buf[i] = out_order[count - 1 - i];
    }
    std::memmove(out_order + clamped_k, out_order, static_cast<size_t>(count - clamped_k) * sizeof(int32_t));
    for (int32_t i = 0; i < clamped_k; ++i) {
        out_order[i] = light_buf[i];
    }
}

uint64_t parse_ai_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') {
        return 0u;
    }
    if (mts_wide_ieq(value, L"0") || mts_wide_ieq(value, L"false") || mts_wide_ieq(value, L"off")) {
        return 0u;
    }
    if (mts_wide_ieq(value, L"all")) {
        return UINT64_MAX;
    }
    if (mts_wide_ieq(value, L"1") || mts_wide_ieq(value, L"true") || mts_wide_ieq(value, L"on")) {
        return 256u;
    }
    wchar_t* endp = nullptr;
    unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) {
        return 0u;
    }
    return static_cast<uint64_t>(parsed);
}
