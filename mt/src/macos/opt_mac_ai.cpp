#include "opt_mac_ai.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <vector>

#if defined(__APPLE__)
#include <pthread.h>
#include <strings.h>
#endif

namespace mts::mac {

namespace {

// ============================================================================
// Verified 12-Byte ARM64 Function Prologues (Stellaris v4.6.2 / 9281, arm64)
// ============================================================================
constexpr MacAiHookSpec kMacAiHookSpecs[] = {
    {
        "GetBypassDistWeighted",
        0x002c5120u,
        {0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9},
        12
    },
    {
        "GetBypassDistHops",
        0x002c53e8u,
        {0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9},
        12
    },
    {
        "GetBypassDistAlwaysBp",
        0x002c5978u,
        {0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9},
        12
    },
    {
        "ComputeNearestBypass",
        0x005bcd84u,
        {0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9},
        12
    },
    {
        "AiParallelDispatchTptN",
        0x0106c430u,
        {0xFF, 0x43, 0x02, 0xD1, 0xFA, 0x67, 0x04, 0xA9, 0xF8, 0x5F, 0x05, 0xA9},
        12
    },
    {
        "AiParallelDispatchTpt1",
        0x0106d74cu,
        {0xFA, 0x67, 0xBB, 0xA9, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9},
        12
    },
    {
        "DiploParallelChunk",
        0x01069558u,
        {0xF8, 0x5F, 0xBC, 0xA9, 0xF6, 0x57, 0x01, 0xA9, 0xF4, 0x4F, 0x02, 0xA9},
        12
    },
    {
        "BypassCanCountryUse",
        0x000ff2a4u,
        {0xFF, 0xC3, 0x03, 0xD1, 0xFC, 0x6F, 0x09, 0xA9, 0xFA, 0x67, 0x0A, 0xA9},
        12
    },
};

static_assert(kMacAiHookSpecs[0].rva == mac_ai_rva::kRvaGetBypassDistWeighted, "RVA mismatch");
static_assert(kMacAiHookSpecs[1].rva == mac_ai_rva::kRvaGetBypassDistHops, "RVA mismatch");
static_assert(kMacAiHookSpecs[2].rva == mac_ai_rva::kRvaGetBypassDistAlwaysBp, "RVA mismatch");
static_assert(kMacAiHookSpecs[3].rva == mac_ai_rva::kRvaComputeNearestBypass, "RVA mismatch");
static_assert(kMacAiHookSpecs[4].rva == mac_ai_rva::kRvaAiParallelDispatchTptN, "RVA mismatch");
static_assert(kMacAiHookSpecs[5].rva == mac_ai_rva::kRvaAiParallelDispatchTpt1, "RVA mismatch");
static_assert(kMacAiHookSpecs[6].rva == mac_ai_rva::kRvaDiploParallelChunk, "RVA mismatch");
static_assert(kMacAiHookSpecs[7].rva == mac_ai_rva::kRvaBypassCanCountryUse, "RVA mismatch");

constexpr uint32_t kMaxAiThreads    = 128u;
constexpr uint32_t kMaxCountrySlots = 2048u;

std::atomic<uint64_t> g_next_snap_uid{1u};

inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

inline bool lex_less(int64_t d1, uint32_t h1, int64_t d2, uint32_t h2) noexcept {
    return (d1 < d2) || (d1 == d2 && h1 < h2);
}

inline uint64_t read_ticks_now() noexcept {
#if defined(__aarch64__)
    uint64_t v = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

inline double ticks_elapsed_ms(uint64_t dt_ticks, uint64_t freq) noexcept {
    if (freq == 0) return 0.0;
    return static_cast<double>(dt_ticks) * 1000.0 / static_cast<double>(freq);
}

inline int ascii_strcasecmp(const char* a, const char* b) noexcept {
#if defined(__APPLE__)
    return ::strcasecmp(a, b);
#else
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a - 'A' + 'a') : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b - 'A' + 'a') : *b;
        if (ca != cb) return static_cast<unsigned char>(ca) - static_cast<unsigned char>(cb);
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
#endif
}

// ============================================================================
// 4-ary Min-Heap, Generation-Stamped L2 Scratch & Frozen-Epoch Bypass Cache
// ============================================================================

struct AiHeapEntry {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(AiHeapEntry) == 16, "AiHeapEntry must be 16 bytes");

inline bool heap_entry_less(const AiHeapEntry& a, const AiHeapEntry& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

inline void heap4_push(std::vector<AiHeapEntry>& h, const AiHeapEntry& val) {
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

inline AiHeapEntry heap4_pop(std::vector<AiHeapEntry>& h) noexcept {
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
            dist_f.resize(nu, mac_ai_rva::kInfDist);
            dist_b.resize(nu, mac_ai_rva::kInfDist);
            hops_f.resize(nu, mac_ai_rva::kUnreachableHops);
            hops_b.resize(nu, mac_ai_rva::kUnreachableHops);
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
            hops.resize(nu, mac_ai_rva::kUnreachableHops);
        }
        if (mode == 0u && dist.size() < nu) {
            dist.resize(nu, mac_ai_rva::kInfDist);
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

struct MacAiBypassCacheEntry {
    const void* bp      = nullptr;
    const void* country = nullptr;
    uint64_t    epoch   = 0;
    int32_t     mode    = 0;
    uint8_t     val     = 0;
    uint8_t     pad[3]  = {};
};
static_assert(sizeof(MacAiBypassCacheEntry) == 32, "MacAiBypassCacheEntry must be 32 bytes");

struct MacAiBypassEpochCache {
    static constexpr uint32_t kTableSize = 4096u; // 128 KB per active worker -> fits in P-cluster L2!
    static constexpr uint32_t kTableMask = kTableSize - 1u;
    static constexpr uint32_t kMaxProbe  = 4u;

    MacAiBypassCacheEntry entries[kTableSize]{};
    uint32_t              evict_rr = 0u;

    static inline uint32_t hash_key(const void* bp, const void* country, int32_t mode) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(bp) * 0x9E3779B97F4A7C15ULL;
        x ^= reinterpret_cast<uintptr_t>(country) * 0xBF58476D1CE4E5B9ULL;
        x ^= static_cast<uint64_t>(static_cast<uint32_t>(mode)) * 0x94D049BB133111EBULL;
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        return static_cast<uint32_t>(x) & kTableMask;
    }

    inline bool lookup(uint64_t epoch, const void* bp, const void* country, int32_t mode, uint8_t* out_val) const noexcept {
        const uint32_t base = hash_key(bp, country, mode);
        for (uint32_t p = 0u; p < kMaxProbe; ++p) {
            const MacAiBypassCacheEntry& e = entries[(base + p) & kTableMask];
            if (e.epoch == epoch && e.bp == bp && e.country == country && e.mode == mode) {
                *out_val = e.val;
                return true;
            }
        }
        return false;
    }

    inline void store(uint64_t epoch, const void* bp, const void* country, int32_t mode, uint8_t val) noexcept {
        const uint32_t base = hash_key(bp, country, mode);
        for (uint32_t p = 0u; p < kMaxProbe; ++p) {
            MacAiBypassCacheEntry& e = entries[(base + p) & kTableMask];
            if (e.epoch != epoch || (e.bp == bp && e.country == country && e.mode == mode)) {
                e.bp      = bp;
                e.country = country;
                e.epoch   = epoch;
                e.mode    = mode;
                e.val     = val;
                return;
            }
        }
        MacAiBypassCacheEntry& victim = entries[(base + (evict_rr++ & (kMaxProbe - 1u))) & kTableMask];
        victim.bp      = bp;
        victim.country = country;
        victim.epoch   = epoch;
        victim.mode    = mode;
        victim.val     = val;
    }
};

} // namespace

struct MacAiQueryScratch {
    AiBidirScratch        bidir;
    AiResumableSlotData   slots[MacAiThreadCache::kResumableSlots];
    MacAiBypassEpochCache bp_cache;
};

MacAiThreadCache::~MacAiThreadCache() noexcept {
    delete scratch;
    scratch = nullptr;
}

void release_mac_ai_thread_cache_scratch(MacAiThreadCache* tc) noexcept {
    if (tc && tc->scratch) {
        delete tc->scratch;
        tc->scratch = nullptr;
    }
}

namespace {

inline MacAiQueryScratch* ensure_query_scratch(MacAiThreadCache* tc) {
    if (!tc) return nullptr;
    if (!tc->scratch) {
        tc->scratch = new MacAiQueryScratch();
    }
    return tc->scratch;
}

inline size_t recent_tag_set_idx(int32_t anchor, uint8_t mode) noexcept {
    const uint32_t h = (static_cast<uint32_t>(anchor) * 2654435761u) ^ (static_cast<uint32_t>(mode) * 2246822519u);
    return static_cast<size_t>((h >> 24u) ^ h) & (MacAiThreadCache::kTagSets - 1u);
}

constexpr uint64_t kRecentPromoteWindow = 32ULL;

inline bool lookup_recent_tag(
    const MacAiRecentAnchorTag (&table)[MacAiThreadCache::kTagSets][MacAiThreadCache::kTagWays],
    uint64_t snap_uid,
    uint64_t tls_gen,
    uint64_t cur_qseq,
    int32_t  anchor,
    uint8_t  mode,
    uint8_t  dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(anchor, mode);
    const MacAiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < MacAiThreadCache::kTagWays; ++w) {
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

inline void insert_recent_tag(
    MacAiRecentAnchorTag (&table)[MacAiThreadCache::kTagSets][MacAiThreadCache::kTagWays],
    uint8_t              (&hands)[MacAiThreadCache::kTagSets],
    uint64_t             snap_uid,
    uint64_t             tls_gen,
    uint64_t             cur_qseq,
    int32_t              anchor,
    uint8_t              mode,
    uint8_t              dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(anchor, mode);
    MacAiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < MacAiThreadCache::kTagWays; ++w) {
        if (ways[w].anchor == anchor &&
            ways[w].snap_uid == snap_uid &&
            ways[w].tls_gen == tls_gen &&
            ways[w].mode == mode &&
            ways[w].dir == dir) {
            ways[w].last_seq = cur_qseq;
            return;
        }
    }
    const size_t way_i = static_cast<size_t>(hands[set_i]++) & (MacAiThreadCache::kTagWays - 1u);
    ways[way_i] = {snap_uid, tls_gen, cur_qseq, anchor, mode, dir, 0u};
}

inline size_t pick_resumable_evict_slot(const MacAiThreadCache* tc, uint64_t tls_gen) noexcept {
    size_t   best_s    = 0u;
    uint64_t best_tick = UINT64_MAX;
    for (size_t s = 0u; s < MacAiThreadCache::kResumableSlots; ++s) {
        const MacAiResumableSlotMeta& m = tc->slots[s];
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

MacAiDistResult run_bidir_weighted(
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    AiBidirScratch&                 sc)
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
    pq_f.push_back({0LL, s_u, 0u, 0u});

    gen_b[t_u]  = gen;
    dist_b[t_u] = 0LL;
    hops_b[t_u] = 0u;
    pq_b.push_back({0LL, t_u, 0u, 0u});

    int64_t  best_d = mac_ai_rva::kInfDist;
    uint32_t best_h = mac_ai_rva::kUnreachableHops;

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

        // Strict `>` guarantees every equal-distance path with fewer hops is explored!
        if (best_d < mac_ai_rva::kInfDist && (pq_f[0].dist + pq_b[0].dist > best_d)) {
            break;
        }

        const bool expand_fwd = (pq_f[0].dist < pq_b[0].dist) ||
                                (pq_f[0].dist == pq_b[0].dist && pq_f.size() <= pq_b.size());

        if (expand_fwd) {
            const AiHeapEntry cur = heap4_pop(pq_f);
            const uint32_t u  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= mac_ai_rva::kUnreachableHops) {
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
                        heap4_push(pq_f, {nd, v, nh16, 0u});
                    }
                }
            }
        } else {
            const AiHeapEntry cur = heap4_pop(pq_b);
            const uint32_t v  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= mac_ai_rva::kUnreachableHops) {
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
                        heap4_push(pq_b, {nd, u, nh16, 0u});
                    }
                }
            }
        }
    }

    if (best_d >= mac_ai_rva::kInfDist || best_h >= mac_ai_rva::kUnreachableHops) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
    }
    return {best_d, static_cast<uint16_t>(best_h), 0u, 0u};
}

MacAiDistResult run_bidir_hops(
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    AiBidirScratch&                 sc)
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

    uint32_t best_h = mac_ai_rva::kUnreachableHops;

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
            if (nh >= mac_ai_rva::kUnreachableHops) {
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
            if (nh >= mac_ai_rva::kUnreachableHops) {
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

    if (best_h >= mac_ai_rva::kUnreachableHops) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
    }
    return {static_cast<int64_t>(best_h) * mac_ai_rva::kFixedOne, static_cast<uint16_t>(best_h), 0u, 0u};
}

void init_resumable_weighted_slot(
    MacAiResumableSlotMeta&         meta,
    AiResumableSlotData&            data,
    const MacCountryBypassSnapshot& snap,
    uint64_t                        tls_gen,
    uint64_t                        lru_tick,
    int32_t                         anchor,
    uint8_t                         dir)
{
    const uint32_t gen = data.reset_for(snap.num_nodes, 0u);
    const uint32_t a_u = static_cast<uint32_t>(anchor);
    data.node_gen[a_u] = gen;
    data.state[a_u]    = 1u;
    data.dist[a_u]     = 0LL;
    data.hops[a_u]     = 0u;
    data.heap.push_back({0LL, a_u, 0u, 0u});

    meta.snap     = &snap;
    meta.snap_uid = snap.snap_uid;
    meta.tls_gen  = tls_gen;
    meta.lru_tick = lru_tick;
    meta.anchor   = anchor;
    meta.mode     = 0u;
    meta.dir      = dir;
}

MacAiDistResult query_resumable_weighted_slot(
    const MacCountryBypassSnapshot& snap,
    AiResumableSlotData&            data,
    uint8_t                         dir,
    int32_t                         target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen  = data.node_gen.data();
    uint8_t*  const state = data.state.data();
    int64_t*  const dist  = data.dist.data();
    uint16_t* const hops  = data.hops.data();

    if (ngen[t_u] == gen && state[t_u] == 2u) {
        return {dist[t_u], hops[t_u], 0u, 0u};
    }
    if (data.exhausted) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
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
        if (nh < mac_ai_rva::kUnreachableHops) {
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
                    heap4_push(pq, {nd, v, nh16, 0u});
                } else if (state[v] != 2u && (nd < dist[v] || (nd == dist[v] && nh16 < hops[v]))) {
                    dist[v] = nd;
                    hops[v] = nh16;
                    heap4_push(pq, {nd, v, nh16, 0u});
                }
            }
        }

        if (u == t_u) {
            return {cur.dist, cur.hops, 0u, 0u};
        }
    }

    data.exhausted = true;
    return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
}

void init_resumable_hops_slot(
    MacAiResumableSlotMeta&         meta,
    AiResumableSlotData&            data,
    const MacCountryBypassSnapshot& snap,
    uint64_t                        tls_gen,
    uint64_t                        lru_tick,
    int32_t                         anchor,
    uint8_t                         dir)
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

MacAiDistResult query_resumable_hops_slot(
    const MacCountryBypassSnapshot& snap,
    AiResumableSlotData&            data,
    uint8_t                         dir,
    int32_t                         target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen = data.node_gen.data();
    uint16_t* const hops = data.hops.data();

    if (ngen[t_u] == gen) {
        const uint16_t h = hops[t_u];
        return {static_cast<int64_t>(h) * mac_ai_rva::kFixedOne, h, 0u, 0u};
    }
    if (data.exhausted) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
    }

    const uint32_t* const rp = (dir == 0u) ? snap.fwd_row_ptr.data() : snap.rev_row_ptr.data();
    const uint32_t* const nb = (dir == 0u) ? snap.fwd_to.data()      : snap.rev_from.data();
    auto&                 q  = data.bfs_q;

    while (data.bfs_head < static_cast<uint32_t>(q.size())) {
        const uint32_t u  = q[data.bfs_head++];
        const uint32_t nh = static_cast<uint32_t>(hops[u]) + 1u;
        if (nh >= mac_ai_rva::kUnreachableHops) {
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
            return {static_cast<int64_t>(nh16) * mac_ai_rva::kFixedOne, nh16, 0u, 0u};
        }
    }

    data.exhausted = true;
    return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
}

} // namespace

// ============================================================================
// Pure, Unit-Testable Core Implementations
// ============================================================================

int64_t mac_ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) {
    const int64_t base_c = base_cost_global + mac_ai_rva::kFixedOne;
    if (base_speed_global == 0) {
        // Verified at 0x00310258: mov w9, #-1 (zero-extended 32-bit 0xFFFFFFFF); add x0, x8, x9
        return base_c + 0x00000000FFFFFFFFLL;
    }
    const uint64_t shifted = static_cast<uint64_t>(raw_weight) + 0x53e2d6238da3ULL;
    if (shifted <= 0xa7c5ac471b46ULL) {
        return base_c + (raw_weight * mac_ai_rva::kFixedOne) / base_speed_global;
    }
    const int64_t abs_speed = (base_speed_global < 0) ? -base_speed_global : base_speed_global;
    if (abs_speed >= 10000000000LL) {
        return base_c + raw_weight / (base_speed_global / mac_ai_rva::kFixedOne);
    }
    const int64_t q1        = raw_weight / mac_ai_rva::kFixedOne;
    const int64_t q1_scaled = q1 * mac_ai_rva::kFixedOne;
    const int64_t rem1      = raw_weight - q1_scaled;
    const int64_t d1        = q1_scaled / base_speed_global;
    const int64_t r1        = q1_scaled % base_speed_global;
    const int64_t part1     = (rem1 * mac_ai_rva::kFixedOne) / base_speed_global;
    const int64_t part2     = (r1 * mac_ai_rva::kFixedOne) / base_speed_global;
    return base_c + part1 + part2 + d1 * mac_ai_rva::kFixedOne;
}

bool build_mac_galaxy_hyperlane_graph(
    const MacAiHyperlaneGraphInput& input,
    uint32_t                        requested_threads,
    MacGalaxyHyperlaneGraph*        out_graph)
{
    (void)requested_threads;
    if (!out_graph) return false;
    const int32_t n = input.num_nodes;
    if (n <= 0 || n > kMacAiMaxApspNodes) return false;
    if (input.row_ptr.size() != static_cast<size_t>(n) + 1u) return false;
    if (input.row_ptr[0] != 0u || input.row_ptr[static_cast<size_t>(n)] != input.edges.size()) return false;

    out_graph->num_nodes = n;
    out_graph->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_graph->edge_to.clear();
    out_graph->edge_cost.clear();
    out_graph->edge_to.reserve(input.edges.size());
    out_graph->edge_cost.reserve(input.edges.size());

    std::vector<MacAiCsrEdge> row_tmp;
    row_tmp.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = input.row_ptr[static_cast<size_t>(u)];
        const uint32_t ee = input.row_ptr[static_cast<size_t>(u) + 1u];
        if (ee < eb || ee > input.edges.size()) return false;
        out_graph->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_graph->edge_to.size());
        if (eb == ee) continue;

        bool already_clean = true;
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const MacAiCsrEdge& e = input.edges[ei];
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
                const MacAiCsrEdge& e = input.edges[ei];
                if (e.cost <= 0LL || e.to >= static_cast<uint32_t>(n)) return false;
                if (e.to == static_cast<uint32_t>(u)) continue;
                row_tmp.push_back(e);
            }
            std::sort(row_tmp.begin(), row_tmp.end(), [](const MacAiCsrEdge& a, const MacAiCsrEdge& b) {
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

bool build_mac_country_bypass_snapshot(
    const MacGalaxyHyperlaneGraph&              graph,
    const std::vector<MacAiDirectedBypassEdge>& bypass_edges,
    bool                                        build_weighted,
    MacCountryBypassSnapshot*                   out_snap)
{
    if (!out_snap) return false;
    const int32_t n = graph.num_nodes;
    if (n <= 0 || n > kMacAiMaxApspNodes || graph.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }

    out_snap->snap_uid    = g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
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
        if (e.src_sys < 0 || e.src_sys >= n || e.dst_sys < 0 || e.dst_sys >= n) return false;
        if (e.src_sys == e.dst_sys) continue;
        if (e.weighted_cost <= 0LL) return false;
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
        if (e.src_sys == e.dst_sys) continue;
        const uint32_t pos = bp_wpos[static_cast<size_t>(e.src_sys)]++;
        bp_sorted[pos] = {static_cast<uint32_t>(e.dst_sys), e.weighted_cost};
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
                if (build_weighted) out_snap->fwd_cost.push_back(h_co[hi]);
                ++hi;
            } else if (bt < ht) {
                out_snap->fwd_to.push_back(bt);
                if (build_weighted) out_snap->fwd_cost.push_back(b_ptr[bi].cost);
                ++bi;
            } else {
                out_snap->fwd_to.push_back(ht);
                if (build_weighted) out_snap->fwd_cost.push_back((std::min)(h_co[hi], b_ptr[bi].cost));
                ++hi;
                ++bi;
            }
        }
        while (hi < he) {
            out_snap->fwd_to.push_back(h_to[hi]);
            if (build_weighted) out_snap->fwd_cost.push_back(h_co[hi]);
            ++hi;
        }
        while (bi < bu) {
            out_snap->fwd_to.push_back(b_ptr[bi].to);
            if (build_weighted) out_snap->fwd_cost.push_back(b_ptr[bi].cost);
            ++bi;
        }
    }
    out_snap->fwd_row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_snap->fwd_to.size());

    const size_t total_e = out_snap->fwd_to.size();
    if (out_snap->fwd_to.capacity() > total_e + 256u) {
        out_snap->fwd_to.shrink_to_fit();
        if (build_weighted) out_snap->fwd_cost.shrink_to_fit();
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

MacAiDistResult query_mac_portal_weighted(
    const MacGalaxyHyperlaneGraph&  graph,
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    MacAiThreadCache*               tls_cache,
    uint64_t                        tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || !snap.has_time || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
    }
    if (src_sys == dst_sys) {
        return {0LL, 0u, 0u, 0u};
    }

    if (!tls_cache) {
        AiBidirScratch local_sc;
        return run_bidir_weighted(snap, src_sys, dst_sys, local_sc);
    }

    MacAiQueryScratch* const sc = ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    for (size_t s = 0u; s < MacAiThreadCache::kResumableSlots; ++s) {
        MacAiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 0u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_weighted_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_weighted_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    if (lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 0u, 0u)) {
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_weighted_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u)) {
        insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_weighted_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
    insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u);
    ++tls_cache->queries_bidir_cold;
    return run_bidir_weighted(snap, src_sys, dst_sys, sc->bidir);
}

MacAiDistResult query_mac_portal_hops(
    const MacGalaxyHyperlaneGraph&  graph,
    const MacCountryBypassSnapshot& snap,
    int32_t                         src_sys,
    int32_t                         dst_sys,
    MacAiThreadCache*               tls_cache,
    uint64_t                        tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops, 0u, 0u};
    }
    if (src_sys == dst_sys) {
        return {0LL, 0u, 0u, 0u};
    }

    if (!tls_cache) {
        AiBidirScratch local_sc;
        return run_bidir_hops(snap, src_sys, dst_sys, local_sc);
    }

    MacAiQueryScratch* const sc = ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    for (size_t s = 0u; s < MacAiThreadCache::kResumableSlots; ++s) {
        MacAiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 1u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_hops_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_hops_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    if (lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 1u, 0u)) {
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_hops_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u)) {
        insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_hops_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
    insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u);
    ++tls_cache->queries_bidir_cold;
    return run_bidir_hops(snap, src_sys, dst_sys, sc->bidir);
}

void compute_mac_lpt_order(const uint64_t* weights, int32_t count, int32_t* out_order) {
    if (!out_order || count <= 0) return;
    for (int32_t i = 0; i < count; ++i) {
        out_order[i] = i;
    }
    if (!weights || count < 2) return;
    std::sort(out_order, out_order + count, [weights](int32_t a, int32_t b) {
        if (weights[a] != weights[b]) {
            return weights[a] > weights[b];
        }
        return a < b;
    });
}

void compute_mac_tpt1_interactive_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t         lead_light,
    int32_t*        out_order)
{
    compute_mac_lpt_order(weights, count, out_order);
    if (!weights || !out_order || count <= 2 || lead_light <= 0) return;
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

uint64_t parse_mac_ai_verify_limit(const char* value) {
    if (!value || value[0] == '\0') return 0u;
    if (ascii_strcasecmp(value, "0") == 0 ||
        ascii_strcasecmp(value, "false") == 0 ||
        ascii_strcasecmp(value, "off") == 0) {
        return 0u;
    }
    if (ascii_strcasecmp(value, "all") == 0) {
        return UINT64_MAX;
    }
    if (ascii_strcasecmp(value, "1") == 0 ||
        ascii_strcasecmp(value, "true") == 0 ||
        ascii_strcasecmp(value, "on") == 0) {
        return 256u;
    }
    char* endp = nullptr;
    const unsigned long long parsed = std::strtoull(value, &endp, 10);
    if (endp == value || *endp != '\0') {
        return 0u;
    }
    return static_cast<uint64_t>(parsed);
}

const MacAiHookSpec* get_mac_ai_hook_specs(size_t* out_count) {
    if (out_count) *out_count = sizeof(kMacAiHookSpecs) / sizeof(kMacAiHookSpecs[0]);
    return kMacAiHookSpecs;
}

// ============================================================================
// Production ARM64 Runtime State & AAPCS64 Detours
// ============================================================================
namespace {

using GetBypassDistAbiFn          = MacAiAbiDistReturn (*)(void* country, void* src, void* dst, int32_t cache_slot);
using ComputeNearestBypassFn      = void (*)(void*, void*, void*);
using AiParallelTptNFn            = void (*)(void** arr_ptr, int32_t begin, int32_t end, int32_t mode, void* prof_desc);
using AiParallelTpt1Fn            = void (*)(void* pfor_ctx, void** arr_ptr, void* render_desc);
using DiploParallelChunkFn        = void (*)(void* job_self);
using BypassCanCountryUseFn       = uint8_t (*)(const void* bp, const void* country, int32_t mode, void* out_tooltip);
using GetTaskPoolNormalWorkersFn  = int32_t (*)();
using CanRenderMidTickOnThreadFn  = uint8_t (*)();

// Verified 32-byte stack descriptor initialized at 0x02795748 & read at 0x0106d780..0x0106d858
struct MacAiParallelForCtx32 {
    void*   task_pool;
    int32_t prio;
    int32_t begin;
    int32_t end;
    int32_t max_tasks;
    int32_t grain_size;
    int32_t mode;
};
static_assert(sizeof(MacAiParallelForCtx32) == 32, "MacAiParallelForCtx32 must be 32 bytes");

struct SharedSnapshotPoolEntry {
    uint64_t                                        graph_epoch  = 0;
    uint64_t                                        bypass_hash  = 0;
    bool                                            allow_always = false;
    std::vector<uint32_t>                           sorted_ub;
    std::shared_ptr<const MacCountryBypassSnapshot> snap;
};

struct alignas(kAppleCacheLine) MacCountryPortalSlot {
    std::mutex                                      mtx;
    std::atomic<const MacCountryBypassSnapshot*>    snap_standard{nullptr};
    std::atomic<const MacCountryBypassSnapshot*>    snap_always_bp{nullptr};
    std::atomic<uint64_t>                           tick_gen_std{0u};
    std::atomic<uint64_t>                           tick_gen_always{0u};
    std::shared_ptr<const MacCountryBypassSnapshot> owned_standard;
    std::shared_ptr<const MacCountryBypassSnapshot> owned_always_bp;
};

struct alignas(kAppleCacheLine) MacAiRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      bypass_dist_on   = false;
    bool      lpt_on           = false;
    bool      opinion_tls_on   = false;
    bool      bypass_cache_on  = false;
    uintptr_t exe_base         = 0;
    uint32_t  p_cores          = 0;
    uint64_t  cntfrq_hz        = 24000000ULL;
    MacLogFn  log_fn           = nullptr;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

#if defined(__APPLE__)
    pthread_key_t tls_key      = 0;
    bool          tls_key_ok   = false;
#endif
    std::atomic<uint32_t> thread_count{0u};
    MacAiThreadCache*     threads = nullptr;

    std::atomic<uint64_t>                 topology_epoch{1u};
    std::atomic<uint64_t>                 ai_tick_gen{1u};
    std::atomic<uint32_t>                 update_ai_entry_depth{0u};
    std::atomic<uint32_t>                 in_update_ai{0u};
    std::atomic<uint64_t>                 tls_cache_gen{1u};
    std::atomic<MacGalaxyHyperlaneGraph*> active_graph{nullptr};
    std::mutex                            graph_build_mtx;

    std::mutex                           shared_snap_mtx;
    uint64_t                             shared_pool_epoch = 0;
    std::vector<SharedSnapshotPoolEntry> shared_snap_pool;

    std::mutex                                                   retire_mtx;
    std::vector<MacGalaxyHyperlaneGraph*>                        retired_graphs;
    std::vector<std::shared_ptr<const MacCountryBypassSnapshot>> retired_country_snaps;

    MacCountryPortalSlot country_slots[kMaxCountrySlots];

    std::atomic<uint64_t> graph_builds{0u};
    std::atomic<uint64_t> graph_build_ticks_total{0u};
    std::atomic<uint32_t> last_num_nodes{0u};
    std::atomic<uint32_t> last_num_global_portals{0u};
    std::atomic<uint64_t> country_matrix_builds{0u};
    std::atomic<uint64_t> country_snap_dedup_hits{0u};
    std::atomic<uint64_t> country_snap_unsupported{0u};
    std::atomic<uint64_t> lpt_dispatches{0u};
    std::atomic<uint64_t> lpt_countries_sorted{0u};
    std::atomic<uint64_t> tpt1_worker_only_dispatches{0u};

    uint64_t              verify_limit = 0u;
    std::atomic<uint64_t> verify_checked{0u};
    std::atomic<uint64_t> verify_mismatches{0u};
    std::atomic<uint32_t> verify_logged{0u};

    GetBypassDistAbiFn    orig_dist_weighted  = nullptr;
    GetBypassDistAbiFn    orig_dist_hops      = nullptr;
    GetBypassDistAbiFn    orig_dist_alwaysbp  = nullptr;
    ComputeNearestBypassFn orig_nearest_bypass = nullptr;
    AiParallelTptNFn      orig_ai_tptn        = nullptr;
    AiParallelTpt1Fn      orig_ai_tpt1        = nullptr;
    DiploParallelChunkFn  orig_diplo_chunk    = nullptr;
    BypassCanCountryUseFn orig_bypass_can_use = nullptr;
};

MacAiRuntimeState g_ai{};

MacAiThreadCache* get_or_alloc_ai_tls() noexcept {
#if defined(__APPLE__)
    if (!g_ai.tls_key_ok || !g_ai.threads) return nullptr;
    auto* tc = static_cast<MacAiThreadCache*>(pthread_getspecific(g_ai.tls_key));
    if (tc) {
        const uintptr_t p    = reinterpret_cast<uintptr_t>(tc);
        const uintptr_t base = reinterpret_cast<uintptr_t>(g_ai.threads);
        const uintptr_t end  = base + sizeof(MacAiThreadCache) * kMaxAiThreads;
        if (p >= base && p < end && ((p - base) % sizeof(MacAiThreadCache)) == 0u) {
            return tc;
        }
    }
    const uint32_t idx = g_ai.thread_count.fetch_add(1u, std::memory_order_acq_rel);
    if (idx >= kMaxAiThreads) {
        g_ai.thread_count.fetch_sub(1u, std::memory_order_acq_rel);
        return nullptr;
    }
    tc = &g_ai.threads[idx];
    (void)pthread_setspecific(g_ai.tls_key, tc);
    return tc;
#else
    return nullptr;
#endif
}

inline const uint8_t* lookup_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    size_t         entity_handle_offset,
    const uint8_t* null_sentinel) noexcept
{
    if (!pool) return nullptr;
    const uint32_t idx = handle & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + mac_ai_rva::kPoolCapacityOffset);
    if (idx >= cap) return nullptr;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + mac_ai_rva::kPoolSlotsOffset);
    if (!slots) return nullptr;
    const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
    if (!ent || ent == null_sentinel) return nullptr;
    if (*reinterpret_cast<const uint32_t*>(ent + entity_handle_offset) != handle) return nullptr;
    return ent;
}

inline bool is_valid_gal_obj_ptr(
    const uint8_t* gal_pool,
    const uint8_t* null_gal,
    const uint8_t* sys_ptr,
    int32_t        num_nodes,
    int32_t*       out_idx) noexcept
{
    if (!gal_pool || !sys_ptr || sys_ptr == null_gal) return false;
    const uint32_t handle = *reinterpret_cast<const uint32_t*>(sys_ptr + mac_ai_rva::kGalObjHandleOffset);
    const uint32_t idx    = handle & 0x00FFFFFFu;
    if (idx >= static_cast<uint32_t>(num_nodes)) return false;
    const uint8_t* resolved = lookup_pool_entity(gal_pool, handle, mac_ai_rva::kGalObjHandleOffset, null_gal);
    if (resolved != sys_ptr) return false;
    *out_idx = static_cast<int32_t>(idx);
    return true;
}

bool extract_stellaris_hyperlane_input(
    uintptr_t                 exe_base,
    int64_t*                  out_base_cost,
    int64_t*                  out_base_speed,
    MacAiHyperlaneGraphInput* out_input)
{
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullBypassPtr);
    if (!gal_pool) return false;

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + mac_ai_rva::kPoolCapacityOffset);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + mac_ai_rva::kPoolMaxIdOffset);
    const int32_t  n      = max_id + 1;
    if (n <= 0 || n > kMacAiMaxApspNodes || static_cast<uint32_t>(n) > cap) return false;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + mac_ai_rva::kPoolSlotsOffset);
    if (!slots) return false;

    const int64_t base_cost  = *reinterpret_cast<const int64_t*>(exe_base + mac_ai_rva::kGlobalHyperlaneBaseCostPtr);
    const int64_t base_speed = *reinterpret_cast<const int64_t*>(exe_base + mac_ai_rva::kGlobalHyperlaneBaseSpeedPtr);
    *out_base_cost  = base_cost;
    *out_base_speed = base_speed;

    out_input->num_nodes = n;
    out_input->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_input->edges.clear();
    out_input->edges.reserve(static_cast<size_t>(n) * 4u);
    out_input->global_portal_sys.clear();
    out_input->is_symmetric = true;

    std::vector<uint8_t>      has_portal(static_cast<size_t>(n), 0u);
    std::vector<MacAiCsrEdge> tmp_edges;
    tmp_edges.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        out_input->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_input->edges.size());
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!sys || sys == null_gal) continue;
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sys + mac_ai_rva::kGalObjHandleOffset);
        if ((sys_handle & 0x00FFFFFFu) != static_cast<uint32_t>(u)) continue;

        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + mac_ai_rva::kGalObjHyperCntOffset);
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + mac_ai_rva::kGalObjHyperDataOffset);
            if (!hdata) return false;
            tmp_edges.clear();
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr = hdata + static_cast<size_t>(i) * mac_ai_rva::kHyperlaneStride;
                const uint32_t th   = *reinterpret_cast<const uint32_t*>(eptr + mac_ai_rva::kHyperlaneTargetOffset);
                // Match 0x00313764..0x003137e4 signed 16-bit handle-index check verbatim
                const int16_t tid16 = static_cast<int16_t>(th & 0xFFFFu);
                if (tid16 < 0 || static_cast<int32_t>(tid16) >= n || static_cast<int32_t>(tid16) == u) {
                    continue;
                }
                const uint32_t tidx = static_cast<uint32_t>(tid16);
                if ((th & 0x00FFFFFFu) != tidx) {
                    continue;
                }
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, mac_ai_rva::kGalObjHandleOffset, null_gal);
                if (!tsys) continue;

                const int64_t raw_w = *reinterpret_cast<const int64_t*>(eptr + mac_ai_rva::kHyperlaneWeightOffset);
                const int64_t cost  = mac_ai_calc_hyperlane_travel_cost(raw_w, base_cost, base_speed);
                if (cost <= 0LL) return false;
                tmp_edges.push_back({cost, tidx, 0u});
            }
            if (!tmp_edges.empty()) {
                std::sort(tmp_edges.begin(), tmp_edges.end(), [](const MacAiCsrEdge& a, const MacAiCsrEdge& b) {
                    if (a.to != b.to) return a.to < b.to;
                    return a.cost < b.cost;
                });
                size_t wpos = 0u;
                for (size_t r = 0u; r < tmp_edges.size(); ++r) {
                    if (wpos == 0u || tmp_edges[r].to != tmp_edges[wpos - 1u].to) {
                        tmp_edges[wpos++] = tmp_edges[r];
                    }
                }
                out_input->edges.insert(
                    out_input->edges.end(),
                    tmp_edges.begin(),
                    tmp_edges.begin() + static_cast<ptrdiff_t>(wpos));
            }
        }

        const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + mac_ai_rva::kGalObjBpCntOffset);
        if (bcnt > 0) {
            has_portal[static_cast<size_t>(u)] = 1u;
            const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + mac_ai_rva::kGalObjBpDataOffset);
            if (bdata && bp_pool) {
                for (int32_t bi = 0; bi < bcnt; ++bi) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, bdata[bi], mac_ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(bp + mac_ai_rva::kBypassConnCntOffset);
                    const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + mac_ai_rva::kBypassConnDataOffset);
                    if (ccnt > 0 && cdata) {
                        for (int32_t ci = 0; ci < ccnt; ++ci) {
                            const uint8_t* dbp = lookup_pool_entity(bp_pool, cdata[ci], mac_ai_rva::kBypassHandleOffset, null_bp);
                            if (!dbp) continue;
                            const uint32_t dsh = *reinterpret_cast<const uint32_t*>(dbp + mac_ai_rva::kBypassSystemOffset);
                            const uint32_t dsi = dsh & 0x00FFFFFFu;
                            if (dsi < static_cast<uint32_t>(n)) {
                                has_portal[dsi] = 1u;
                            }
                        }
                    }
                }
            }
        }
    }
    out_input->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_input->edges.size());

    for (int32_t u = 0; u < n; ++u) {
        if (has_portal[static_cast<size_t>(u)]) {
            out_input->global_portal_sys.push_back(u);
        }
    }
    return true;
}

MacGalaxyHyperlaneGraph* get_or_build_active_graph() {
    const uint64_t cur_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const auto*    dm_base     = reinterpret_cast<const uint8_t*>(g_ai.exe_base + mac_ai_rva::kGlobalDistMatrix);
    const void*    cur_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  cur_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  cur_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + mac_ai_rva::kGlobalHyperlaneBaseCostPtr);
    const int64_t  cur_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + mac_ai_rva::kGlobalHyperlaneBaseSpeedPtr);

    MacGalaxyHyperlaneGraph* g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == cur_epoch &&
        g->dist_mat_data == cur_dm_data &&
        g->dist_mat_size == cur_dm_size &&
        g->base_cost_global == cur_bcost &&
        g->base_speed_global == cur_bspeed) {
        return g;
    }

    std::lock_guard<std::mutex> lk(g_ai.graph_build_mtx);
    const uint64_t locked_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const void*    locked_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  locked_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  locked_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + mac_ai_rva::kGlobalHyperlaneBaseCostPtr);
    const int64_t  locked_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + mac_ai_rva::kGlobalHyperlaneBaseSpeedPtr);

    g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == locked_epoch &&
        g->dist_mat_data == locked_dm_data &&
        g->dist_mat_size == locked_dm_size &&
        g->base_cost_global == locked_bcost &&
        g->base_speed_global == locked_bspeed) {
        return g;
    }

    const uint64_t t0 = read_ticks_now();
    MacAiHyperlaneGraphInput input{};
    int64_t extracted_cost  = 0;
    int64_t extracted_speed = 0;
    if (!extract_stellaris_hyperlane_input(g_ai.exe_base, &extracted_cost, &extracted_speed, &input)) {
        return nullptr;
    }

    auto* fresh = new MacGalaxyHyperlaneGraph();
    fresh->epoch             = locked_epoch;
    fresh->dist_mat_data     = locked_dm_data;
    fresh->dist_mat_size     = locked_dm_size;
    fresh->base_cost_global  = extracted_cost;
    fresh->base_speed_global = extracted_speed;

    if (!build_mac_galaxy_hyperlane_graph(input, 1u, fresh)) {
        delete fresh;
        return nullptr;
    }

    const uint64_t dt_ticks = read_ticks_now() - t0;
    MacGalaxyHyperlaneGraph* prev = g_ai.active_graph.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        std::lock_guard<std::mutex> rlk(g_ai.retire_mtx);
        g_ai.retired_graphs.push_back(prev);
    }

    g_ai.graph_builds.fetch_add(1u, std::memory_order_relaxed);
    g_ai.graph_build_ticks_total.fetch_add(dt_ticks, std::memory_order_relaxed);
    g_ai.last_num_nodes.store(static_cast<uint32_t>(fresh->num_nodes), std::memory_order_relaxed);
    g_ai.last_num_global_portals.store(fresh->num_global_portals, std::memory_order_relaxed);

    if (g_ai.log_fn) {
        g_ai.log_fn("MAC_AI: built L2-resident GalaxyHyperlaneGraph epoch=%llu N=%d E=%zu G=%u (%.1f KB) in %.3f ms",
                    static_cast<unsigned long long>(locked_epoch),
                    fresh->num_nodes,
                    fresh->edge_to.size(),
                    fresh->num_global_portals,
                    static_cast<double>(fresh->memory_bytes()) / 1024.0,
                    ticks_elapsed_ms(dt_ticks, g_ai.cntfrq_hz));
    }

    return fresh;
}

inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) noexcept {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + mac_ai_rva::kGalObjBpCntOffset);
    if (bcnt <= 0) return false;
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + mac_ai_rva::kGalObjBpDataOffset);
    if (!bdata) return false;
    for (int32_t i = 0; i < bcnt; ++i) {
        if (bdata[i] == bp_handle) return true;
    }
    return false;
}

inline bool sorted_array_contains(const uint32_t* data, int32_t count, uint32_t val) noexcept {
    if (!data || count <= 0) return false;
    return std::binary_search(data, data + count, val);
}

uint64_t compute_country_bypass_hash(
    uintptr_t      exe_base,
    uint64_t       graph_epoch,
    const uint8_t* country,
    bool           allow_always_flag)
{
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + mac_ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + mac_ai_rva::kCountryUsableBpCnt);
    const uint8_t*  bp_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalBypassPoolPtr);
    const uint8_t*  null_bp = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullBypassPtr);

    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_mix_u64(h, graph_epoch);
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(ub_cnt));
    h = fnv1a_mix_u64(h, allow_always_flag ? 1ULL : 0ULL);

    auto hash_bp = [&](uint32_t bph) {
        h = fnv1a_mix_u64(h, bph);
        const uint8_t* bp = lookup_pool_entity(bp_pool, bph, mac_ai_rva::kBypassHandleOffset, null_bp);
        if (!bp) return;
        const uint32_t sh   = *reinterpret_cast<const uint32_t*>(bp + mac_ai_rva::kBypassSystemOffset);
        const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + mac_ai_rva::kBypassTypePtrOffset);
        const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + mac_ai_rva::kBypassConnCntOffset);
        h = fnv1a_mix_u64(h, sh);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));
        if (type) {
            const uint64_t tinfo =
                static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + mac_ai_rva::kBpTypeWindupOffset)) |
                (static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + mac_ai_rva::kBpTypeWinddownOffset)) << 32u);
            h = fnv1a_mix_u64(h, tinfo);
            if (allow_always_flag) {
                h = fnv1a_mix_u64(h, *reinterpret_cast<const uint8_t*>(type + mac_ai_rva::kBpTypeAlwaysFlagOff));
            }
        }
        if (ccnt > 0) {
            const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + mac_ai_rva::kBypassConnDataOffset);
            if (cdata) {
                uint64_t cxor = 0u;
                uint64_t csum = 0u;
                for (int32_t ci = 0; ci < ccnt; ++ci) {
                    cxor ^= cdata[ci];
                    csum += cdata[ci];
                }
                h = fnv1a_mix_u64(h, cxor ^ (csum << 17u));
            }
        }
    };

    if (ub_data && ub_cnt > 0) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            hash_bp(ub_data[i]);
        }
    }

    if (allow_always_flag) {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalGameStatePtr);
        if (gs) {
            const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + mac_ai_rva::kGameStateAllBpDataOff);
            const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + mac_ai_rva::kGameStateAllBpCntOff);
            h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
            if (all_bp && all_cnt > 0) {
                for (int32_t i = 0; i < all_cnt; ++i) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, all_bp[i], mac_ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + mac_ai_rva::kBypassTypePtrOffset);
                    if (type && *reinterpret_cast<const uint8_t*>(type + mac_ai_rva::kBpTypeAlwaysFlagOff) != 0u) {
                        hash_bp(all_bp[i]);
                    }
                }
            }
        }
    }

    return h;
}

void read_country_sorted_usable_bypasses(
    const uint8_t*         country,
    std::vector<uint32_t>* out_sorted_ub)
{
    out_sorted_ub->clear();
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + mac_ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + mac_ai_rva::kCountryUsableBpCnt);
    if (!ub_data || ub_cnt <= 0) return;
    out_sorted_ub->assign(ub_data, ub_data + ub_cnt);
    if (!std::is_sorted(out_sorted_ub->begin(), out_sorted_ub->end())) {
        std::sort(out_sorted_ub->begin(), out_sorted_ub->end());
    }
}

bool extract_country_bypass_edges(
    uintptr_t                             exe_base,
    const MacGalaxyHyperlaneGraph&        graph,
    const std::vector<uint32_t>&          sorted_ub_vec,
    bool                                  allow_always_flag,
    std::vector<MacAiDirectedBypassEdge>* out_edges)
{
    out_edges->clear();

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullBypassPtr);
    if (!gal_pool || !bp_pool) return false;

    const int32_t   ub_cnt    = static_cast<int32_t>(sorted_ub_vec.size());
    const uint32_t* sorted_ub = (ub_cnt > 0) ? sorted_ub_vec.data() : nullptr;
    if (ub_cnt <= 0 && !allow_always_flag) return true;

    const int32_t n = graph.num_nodes;
    out_edges->reserve(static_cast<size_t>((std::max)(ub_cnt, 16)) * 4u);

    auto emit_from_src_bp = [&](uint32_t src_bph, bool force_always) {
        const uint8_t* src_bp = lookup_pool_entity(bp_pool, src_bph, mac_ai_rva::kBypassHandleOffset, null_bp);
        if (!src_bp) return;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + mac_ai_rva::kBypassSystemOffset);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(n)) return;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, mac_ai_rva::kGalObjHandleOffset, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) return;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + mac_ai_rva::kBypassConnCntOffset);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + mac_ai_rva::kBypassConnDataOffset);
        if (ccnt <= 0 || !cdata) return;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!force_always && !sorted_array_contains(sorted_ub, ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, mac_ai_rva::kBypassHandleOffset, null_bp);
            if (!dst_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + mac_ai_rva::kBypassSystemOffset);
            const int16_t  dst_id16  = static_cast<int16_t>(dst_sys_h & 0xFFFFu);
            if (dst_id16 < 0 || static_cast<int32_t>(dst_id16) >= n) continue;
            const uint32_t dst_idx   = static_cast<uint32_t>(dst_id16);
            if ((dst_sys_h & 0x00FFFFFFu) != dst_idx || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, mac_ai_rva::kGalObjHandleOffset, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = mac_ai_rva::kFixedOne;
            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + mac_ai_rva::kBypassTypePtrOffset);
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + mac_ai_rva::kBpTypeWindupOffset);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + mac_ai_rva::kBpTypeWinddownOffset);
                w_cost = mac_ai_calc_bypass_travel_cost(windup, winddown);
            }
            out_edges->push_back({static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), w_cost});
        }
    };

    if (!allow_always_flag) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            emit_from_src_bp(sorted_ub[i], false);
        }
    } else {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalGameStatePtr);
        if (!gs) return false;
        const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + mac_ai_rva::kGameStateAllBpDataOff);
        const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + mac_ai_rva::kGameStateAllBpCntOff);
        if (!all_bp || all_cnt <= 0) return true;
        for (int32_t i = 0; i < all_cnt; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = lookup_pool_entity(bp_pool, bph, mac_ai_rva::kBypassHandleOffset, null_bp);
            if (!bp) continue;
            const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + mac_ai_rva::kBypassTypePtrOffset);
            const bool is_always = (type != nullptr) &&
                                   (*reinterpret_cast<const uint8_t*>(type + mac_ai_rva::kBpTypeAlwaysFlagOff) != 0u);
            if (is_always) {
                emit_from_src_bp(bph, true);
            } else if (sorted_array_contains(sorted_ub, ub_cnt, bph)) {
                emit_from_src_bp(bph, false);
            }
        }
    }

    return true;
}

const MacCountryBypassSnapshot* get_or_build_country_snapshot(
    const MacGalaxyHyperlaneGraph& graph,
    const uint8_t*                 country,
    bool                           allow_always_flag)
{
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + mac_ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
    if (cid >= kMaxCountrySlots) return nullptr;

    MacCountryPortalSlot& slot = g_ai.country_slots[cid];
    auto& atomic_ptr = allow_always_flag ? slot.snap_always_bp : slot.snap_standard;
    auto& slot_tgen  = allow_always_flag ? slot.tick_gen_always : slot.tick_gen_std;

    const bool     in_ai    = (g_ai.in_update_ai.load(std::memory_order_acquire) != 0u);
    const uint64_t cur_tgen = in_ai ? g_ai.ai_tick_gen.load(std::memory_order_acquire) : 0u;

    const MacCountryBypassSnapshot* cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && in_ai &&
        slot_tgen.load(std::memory_order_acquire) == cur_tgen) {
        return cur;
    }

    const uint64_t bhash = compute_country_bypass_hash(g_ai.exe_base, graph.epoch, country, allow_always_flag);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_release);
        }
        return cur;
    }

    std::lock_guard<std::mutex> slot_lk(slot.mtx);
    cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_release);
        }
        return cur;
    }

    std::vector<uint32_t> sorted_ub;
    read_country_sorted_usable_bypasses(country, &sorted_ub);

    std::shared_ptr<const MacCountryBypassSnapshot> chosen;
    bool dedup_hit = false;

    {
        std::lock_guard<std::mutex> pool_lk(g_ai.shared_snap_mtx);
        if (g_ai.shared_pool_epoch != graph.epoch) {
            if (!g_ai.shared_snap_pool.empty()) {
                std::lock_guard<std::mutex> rlk(g_ai.retire_mtx);
                for (auto& old_e : g_ai.shared_snap_pool) {
                    if (old_e.snap) {
                        g_ai.retired_country_snaps.push_back(std::move(old_e.snap));
                    }
                }
                g_ai.shared_snap_pool.clear();
            }
            g_ai.shared_pool_epoch = graph.epoch;
        } else {
            for (const auto& entry : g_ai.shared_snap_pool) {
                if (entry.bypass_hash == bhash &&
                    entry.allow_always == allow_always_flag &&
                    entry.graph_epoch == graph.epoch &&
                    entry.sorted_ub == sorted_ub) {
                    chosen    = entry.snap;
                    dedup_hit = true;
                    break;
                }
            }
        }
    }

    if (dedup_hit && chosen) {
        g_ai.country_snap_dedup_hits.fetch_add(1u, std::memory_order_relaxed);
    } else {
        auto fresh_mut = std::make_shared<MacCountryBypassSnapshot>();
        std::vector<MacAiDirectedBypassEdge> edges;
        const bool build_weighted = !allow_always_flag;

        if (!extract_country_bypass_edges(g_ai.exe_base, graph, sorted_ub, allow_always_flag, &edges) ||
            !build_mac_country_bypass_snapshot(graph, edges, build_weighted, fresh_mut.get()))
        {
            fresh_mut->snap_uid    = g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
            fresh_mut->graph_epoch = graph.epoch;
            fresh_mut->bypass_hash = bhash;
            fresh_mut->num_nodes   = graph.num_nodes;
            fresh_mut->unsupported = true;
            fresh_mut->has_time    = false;
            g_ai.country_snap_unsupported.fetch_add(1u, std::memory_order_relaxed);
            chosen = std::move(fresh_mut);
        } else {
            fresh_mut->bypass_hash = bhash;
            g_ai.country_matrix_builds.fetch_add(1u, std::memory_order_relaxed);

            std::lock_guard<std::mutex> pool_lk(g_ai.shared_snap_mtx);
            if (g_ai.shared_pool_epoch == graph.epoch) {
                bool raced_existing = false;
                for (const auto& entry : g_ai.shared_snap_pool) {
                    if (entry.bypass_hash == bhash &&
                        entry.allow_always == allow_always_flag &&
                        entry.graph_epoch == graph.epoch &&
                        entry.sorted_ub == sorted_ub) {
                        chosen         = entry.snap;
                        raced_existing = true;
                        break;
                    }
                }
                if (!raced_existing) {
                    chosen = std::move(fresh_mut);
                    g_ai.shared_snap_pool.push_back({
                        graph.epoch,
                        bhash,
                        allow_always_flag,
                        std::move(sorted_ub),
                        chosen
                    });
                }
            } else {
                chosen = std::move(fresh_mut);
            }
        }
    }

    auto& owned_ref = allow_always_flag ? slot.owned_always_bp : slot.owned_standard;
    std::shared_ptr<const MacCountryBypassSnapshot> prev_owned = std::move(owned_ref);
    owned_ref = chosen;

    const MacCountryBypassSnapshot* raw_chosen = chosen.get();
    atomic_ptr.store(raw_chosen, std::memory_order_release);
    if (in_ai) {
        slot_tgen.store(cur_tgen, std::memory_order_release);
    }

    if (prev_owned) {
        std::lock_guard<std::mutex> rlk(g_ai.retire_mtx);
        g_ai.retired_country_snaps.push_back(std::move(prev_owned));
    }

    return raw_chosen;
}

void gc_retired_snapshots_single_threaded() {
    std::lock_guard<std::mutex> rlk(g_ai.retire_mtx);
    const bool had_any = !g_ai.retired_graphs.empty() || !g_ai.retired_country_snaps.empty();
    if (had_any) {
        g_ai.tls_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
        for (MacGalaxyHyperlaneGraph* p : g_ai.retired_graphs) {
            delete p;
        }
        g_ai.retired_graphs.clear();
        g_ai.retired_country_snaps.clear();
    }
}

enum class BypassQueryMode : uint8_t {
    Weighted = 0, // 0x002c5120 (w3=0)
    Hops     = 1, // 0x002c53e8 (w3=1)
    AlwaysBp = 2  // 0x002c5978 (w3=2)
};

MacAiAbiDistReturn handle_bypass_dist_query(
    BypassQueryMode    mode,
    GetBypassDistAbiFn orig_fn,
    void*              country_x0,
    void*              src_x1,
    void*              dst_x2,
    int32_t            cache_slot_w3)
{
    if (!country_x0 || !src_x1 || !dst_x2) {
        if (orig_fn) return orig_fn(country_x0, src_x1, dst_x2, cache_slot_w3);
        return {mac_ai_rva::kUnreachableDist, mac_ai_rva::kUnreachableHops};
    }

    const auto*       country = static_cast<const uint8_t*>(country_x0);
    MacAiThreadCache* tc      = get_or_alloc_ai_tls();

    // Exact vanilla guard (0x002c513c / 0x002c5404 / 0x002c5994):
    // If country->usable_bypasses.size == 0 ([country + 0x3884] == 0), return {-100000, 0xFFFF}!
    if (*reinterpret_cast<const int32_t*>(country + mac_ai_rva::kCountryUsableBpCnt) == 0) {
        if (tc) ++tc->queries_zero_bypasses;
        return {mac_ai_rva::kUnreachableDist, static_cast<uint64_t>(mac_ai_rva::kUnreachableHops)};
    }

    const MacGalaxyHyperlaneGraph* graph = get_or_build_active_graph();
    if (!graph) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_x0, src_x1, dst_x2, cache_slot_w3);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + mac_ai_rva::kGlobalGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + mac_ai_rva::kGlobalNullGalacticObjectPtr);

    int32_t src_idx = -1;
    int32_t dst_idx = -1;
    if (!is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(src_x1), graph->num_nodes, &src_idx) ||
        !is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(dst_x2), graph->num_nodes, &dst_idx)) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_x0, src_x1, dst_x2, cache_slot_w3);
    }

    if (src_idx == dst_idx) {
        if (tc) {
            if (mode == BypassQueryMode::Weighted) ++tc->queries_weighted_fast;
            else if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
        return {0LL, 0ULL};
    }

    const bool allow_always = (mode == BypassQueryMode::AlwaysBp);
    const MacCountryBypassSnapshot* snap = get_or_build_country_snapshot(*graph, country, allow_always);
    if (!snap || snap->unsupported) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_x0, src_x1, dst_x2, cache_slot_w3);
    }

    const uint64_t tgen = g_ai.tls_cache_gen.load(std::memory_order_acquire);
    MacAiDistResult fast_res{};
    if (mode == BypassQueryMode::Weighted) {
        fast_res = query_mac_portal_weighted(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) ++tc->queries_weighted_fast;
    } else {
        fast_res = query_mac_portal_hops(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) {
            if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
    }

    // Optional live shadow verification against vanilla orig_fn (MTS_AI_VERIFY=1|all|N)
    if (g_ai.verify_limit > 0u && orig_fn) {
        const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_acquire);
        if (slot_n < g_ai.verify_limit) {
            const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_acq_rel);
            if (claimed < g_ai.verify_limit) {
                const MacAiAbiDistReturn van_ret = orig_fn(country_x0, src_x1, dst_x2, cache_slot_w3);
                const uint16_t van_hops = static_cast<uint16_t>(van_ret.hops & 0xFFFFu);
                if (fast_res.dist != van_ret.dist || fast_res.hops != van_hops) {
                    g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                    if (log_id < 16u && g_ai.log_fn) {
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + mac_ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
                        g_ai.log_fn("MAC_AI VERIFY MISMATCH #%u mode=%u cid=%u src=%d dst=%d k=%u fast=(%lld,%u) van=(%lld,%u)",
                                    log_id + 1u,
                                    static_cast<unsigned>(mode),
                                    cid,
                                    src_idx,
                                    dst_idx,
                                    snap->k,
                                    static_cast<long long>(fast_res.dist),
                                    static_cast<unsigned>(fast_res.hops),
                                    static_cast<long long>(van_ret.dist),
                                    static_cast<unsigned>(van_hops));
                    }
                }
            } else {
                g_ai.verify_checked.fetch_sub(1u, std::memory_order_acq_rel);
            }
        }
    }

    return {fast_res.dist, static_cast<uint64_t>(fast_res.hops)};
}

MacAiAbiDistReturn detour_get_bypass_dist_weighted(void* country, void* src, void* dst, int32_t cache_slot) {
    return handle_bypass_dist_query(BypassQueryMode::Weighted, g_ai.orig_dist_weighted, country, src, dst, cache_slot);
}

MacAiAbiDistReturn detour_get_bypass_dist_hops(void* country, void* src, void* dst, int32_t cache_slot) {
    return handle_bypass_dist_query(BypassQueryMode::Hops, g_ai.orig_dist_hops, country, src, dst, cache_slot);
}

MacAiAbiDistReturn detour_get_bypass_dist_alwaysbp(void* country, void* src, void* dst, int32_t cache_slot) {
    return handle_bypass_dist_query(BypassQueryMode::AlwaysBp, g_ai.orig_dist_alwaysbp, country, src, dst, cache_slot);
}

void detour_compute_nearest_bypass(void* a1, void* a2, void* a3) {
    g_ai.topology_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ai.orig_nearest_bypass(a1, a2, a3);
}

uint64_t compute_ai_country_weight(uintptr_t exe_base, const void* ai_country_v) noexcept {
    if (!ai_country_v) return 0u;
    const auto*    ai_c     = static_cast<const uint8_t*>(ai_country_v);
    const uint32_t c_handle = *reinterpret_cast<const uint32_t*>(ai_c + mac_ai_rva::kAiCountryHandleOffset);
    const uint8_t* c_pool   = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalCountryPoolPtr);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalNullCountryPtr);
    const uint8_t* c        = lookup_pool_entity(c_pool, c_handle, mac_ai_rva::kCountryHandleOffset, null_c);
    if (!c) return 0u;

    int32_t colonies = *reinterpret_cast<const int32_t*>(c + mac_ai_rva::kCountryColoniesCntOff);
    int32_t wars     = *reinterpret_cast<const int32_t*>(c + mac_ai_rva::kCountryWarsCntOffset);
    int32_t fleets   = *reinterpret_cast<const int32_t*>(c + mac_ai_rva::kCountryFleetsCntOff);
    int32_t bypasses = *reinterpret_cast<const int32_t*>(c + mac_ai_rva::kCountryUsableBpCnt);

    if (colonies < 0 || colonies > 100000) colonies = 0;
    if (wars < 0 || wars > 10000)          wars     = 0;
    if (fleets < 0 || fleets > 200000)     fleets   = 0;
    if (bypasses < 0 || bypasses > 100000) bypasses = 0;

    uint64_t w = static_cast<uint64_t>(colonies) * 8ULL + static_cast<uint64_t>(fleets) * 4ULL;
    if (wars > 0) {
        w += 128ULL + static_cast<uint64_t>(fleets) * 4ULL;
    }
    if (bypasses > 0) {
        w += 32ULL;
    }
    return w;
}

// Machine-code verified match to 0x007b3ddc..0x007b3e94 + 0x0279c210:
// Returns true iff we are on the Main Thread during interactive non-minimized tpt == 1 mid-tick rendering.
bool is_interactive_midtick_main_thread(uintptr_t exe_base) noexcept {
    if (*reinterpret_cast<const uint8_t*>(exe_base + mac_ai_rva::kGlobalRenderDuringPforFlag) == 0u) {
        return false;
    }
    if (*reinterpret_cast<const int32_t*>(exe_base + mac_ai_rva::kGlobalTicksPerTurn) != 1) {
        return false;
    }
    const uint8_t* app = *reinterpret_cast<const uint8_t* const*>(exe_base + mac_ai_rva::kGlobalAppPtr);
    if (!app || app[mac_ai_rva::kAppMinimizedOffset] != 0u || app[mac_ai_rva::kAppInMidTickOffset] == 0u) {
        return false;
    }
    const auto fn_can_render = reinterpret_cast<CanRenderMidTickOnThreadFn>(
        exe_base + mac_ai_rva::kFnCanRenderMidTickOnThread);
    return fn_can_render() != 0u;
}

void detour_ai_parallel_tptn(void** arr_ptr, int32_t begin, int32_t end, int32_t mode, void* prof_desc) {
    const uint32_t prev_depth = g_ai.update_ai_entry_depth.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }
    g_ai.in_update_ai.fetch_add(1u, std::memory_order_release);

    if (g_ai.lpt_on && arr_ptr && *arr_ptr && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }
        compute_mac_lpt_order(weights.data(), end, order.data());
        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tptn(&sorted_data, 0, end, mode, prof_desc);
    } else {
        g_ai.orig_ai_tptn(arr_ptr, begin, end, mode, prof_desc);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_release);
    g_ai.update_ai_entry_depth.fetch_sub(1u, std::memory_order_acq_rel);
}

void detour_ai_parallel_tpt1(void* pfor_ctx_v, void** arr_ptr, void* render_desc) {
    const uint32_t prev_depth = g_ai.update_ai_entry_depth.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }
    g_ai.in_update_ai.fetch_add(1u, std::memory_order_release);

    if (!pfor_ctx_v || !arr_ptr || !*arr_ptr) {
        g_ai.orig_ai_tpt1(pfor_ctx_v, arr_ptr, render_desc);
        g_ai.in_update_ai.fetch_sub(1u, std::memory_order_release);
        g_ai.update_ai_entry_depth.fetch_sub(1u, std::memory_order_acq_rel);
        return;
    }

    MacAiParallelForCtx32 local_ctx = *static_cast<const MacAiParallelForCtx32*>(pfor_ctx_v);
    const int32_t begin = local_ctx.begin;
    const int32_t end   = local_ctx.end;

    int32_t normal_workers = 0;
    if (local_ctx.task_pool) {
        const auto fn_workers = reinterpret_cast<GetTaskPoolNormalWorkersFn>(
            g_ai.exe_base + mac_ai_rva::kFnGetTaskPoolNormalWorkers);
        normal_workers = fn_workers();
    }

    const bool shield_main_render =
        (prev_depth == 0u) &&
        (normal_workers >= 2) &&
        (begin == 0 && end >= 2 && end <= 4096) &&
        is_interactive_midtick_main_thread(g_ai.exe_base);

    void* ctx_to_pass = pfor_ctx_v;
    if (shield_main_render) {
        const int32_t target_tasks = (std::max)(2, (std::min)(normal_workers, end));
        if (target_tasks < local_ctx.max_tasks) {
            local_ctx.max_tasks = target_tasks;
            ctx_to_pass         = &local_ctx;
            g_ai.tpt1_worker_only_dispatches.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    if (g_ai.lpt_on && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }

        const int32_t lead_light = (shield_main_render && end > normal_workers)
            ? (std::min)(2, end - normal_workers)
            : 0;
        compute_mac_tpt1_interactive_order(weights.data(), end, lead_light, order.data());

        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tpt1(ctx_to_pass, &sorted_data, render_desc);
    } else {
        g_ai.orig_ai_tpt1(ctx_to_pass, arr_ptr, render_desc);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_release);
    g_ai.update_ai_entry_depth.fetch_sub(1u, std::memory_order_acq_rel);
}

// Verified against 0x00acd558..0x00acd5e8 + 0x01069558:
// Propagates s_bUseGlobalAiOpinionCache via Mach-O __DATA,__thread_vars descriptor 0x035d3140.
void detour_diplo_parallel_chunk(void* job_self) {
    MacAiThreadCache* tc = get_or_alloc_ai_tls();
    if (tc) {
        ++tc->diplo_chunks_total;
    }

    void* global_cache = *reinterpret_cast<void* const volatile*>(g_ai.exe_base + mac_ai_rva::kGlobalAiOpinionCache);
    if (!global_cache) {
        g_ai.orig_diplo_chunk(job_self);
        return;
    }

    auto* tlv_desc = reinterpret_cast<MacTlvDescriptor*>(g_ai.exe_base + mac_ai_rva::kTlvOpinionUseGlobalDesc);
    if (!tlv_desc || !tlv_desc->thunk) {
        g_ai.orig_diplo_chunk(job_self);
        return;
    }

    auto* use_global = static_cast<uint8_t*>(tlv_desc->thunk(tlv_desc));
    if (!use_global) {
        g_ai.orig_diplo_chunk(job_self);
        return;
    }

    const uint8_t prev = *use_global;
    if (prev == 0u) {
        *use_global = 1u;
        if (tc) {
            ++tc->diplo_tls_propagated;
        }
        g_ai.orig_diplo_chunk(job_self);
        *use_global = prev;
    } else {
        g_ai.orig_diplo_chunk(job_self);
    }
}

// Frozen-epoch CBypass::CanCountryUseInternal (0x000ff2a4) memoization inside UpdateAIParallel.
// Accelerates both AiFindSafePath (0x0104d120) and FleetFindPath (0x01214b14 / 0x01215424)
// during UpdateAI with zero struct-offset assumptions and 100% live shadow-verify support.
uint8_t detour_bypass_can_country_use(const void* bp, const void* country, int32_t mode, void* out_tooltip) {
    if (out_tooltip != nullptr || !bp || !country ||
        g_ai.in_update_ai.load(std::memory_order_acquire) == 0u) {
        return g_ai.orig_bypass_can_use(bp, country, mode, out_tooltip);
    }

    MacAiThreadCache* tc = get_or_alloc_ai_tls();
    if (!tc) {
        return g_ai.orig_bypass_can_use(bp, country, mode, nullptr);
    }
    ++tc->bypass_canuse_calls;

    MacAiQueryScratch* sc = ensure_query_scratch(tc);
    const uint64_t epoch = g_ai.ai_tick_gen.load(std::memory_order_acquire);
    uint8_t cached = 0u;
    if (epoch > 0u && sc->bp_cache.lookup(epoch, bp, country, mode, &cached)) {
        ++tc->bypass_canuse_hits;
        if (g_ai.verify_limit > 0u) {
            const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_acquire);
            if (slot_n < g_ai.verify_limit) {
                const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_acq_rel);
                if (claimed < g_ai.verify_limit) {
                    const uint8_t live = g_ai.orig_bypass_can_use(bp, country, mode, nullptr) ? 1u : 0u;
                    if (cached != live) {
                        g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                        const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                        if (log_id < 16u && g_ai.log_fn) {
                            g_ai.log_fn("MAC_AI BYPASS_CACHE VERIFY MISMATCH #%u mode=%d cached=%u live=%u",
                                        log_id + 1u, mode, static_cast<unsigned>(cached), static_cast<unsigned>(live));
                        }
                        return live;
                    }
                } else {
                    g_ai.verify_checked.fetch_sub(1u, std::memory_order_acq_rel);
                }
            }
        }
        return cached;
    }

    const uint8_t live = g_ai.orig_bypass_can_use(bp, country, mode, nullptr) ? 1u : 0u;
    if (epoch > 0u) {
        sc->bp_cache.store(epoch, bp, country, mode, live);
    }
    return live;
}

} // namespace

// ============================================================================
// Module Lifecycle & Telemetry
// ============================================================================

MacAiStatsSnapshot get_opt_mac_ai_stats() {
    MacAiStatsSnapshot s{};
    s.enabled                     = g_ai.enabled;
    s.installed                   = g_ai.installed;
    s.bypass_dist_on              = g_ai.bypass_dist_on;
    s.lpt_on                      = g_ai.lpt_on;
    s.opinion_tls_on              = g_ai.opinion_tls_on;
    s.bypass_cache_on             = g_ai.bypass_cache_on;
    s.hooks_ok                    = g_ai.hooks_ok;
    s.hooks_failed                = g_ai.hooks_failed;

    s.graph_builds                = g_ai.graph_builds.load(std::memory_order_relaxed);
    s.graph_build_total_ms        = ticks_elapsed_ms(g_ai.graph_build_ticks_total.load(std::memory_order_relaxed), g_ai.cntfrq_hz);
    s.last_num_nodes              = g_ai.last_num_nodes.load(std::memory_order_relaxed);
    s.last_num_global_portals     = g_ai.last_num_global_portals.load(std::memory_order_relaxed);
    s.country_matrix_builds       = g_ai.country_matrix_builds.load(std::memory_order_relaxed);
    s.country_snap_dedup_hits     = g_ai.country_snap_dedup_hits.load(std::memory_order_relaxed);
    s.country_snap_unsupported    = g_ai.country_snap_unsupported.load(std::memory_order_relaxed);

    s.lpt_dispatches              = g_ai.lpt_dispatches.load(std::memory_order_relaxed);
    s.lpt_countries_sorted        = g_ai.lpt_countries_sorted.load(std::memory_order_relaxed);
    s.tpt1_worker_only_dispatches = g_ai.tpt1_worker_only_dispatches.load(std::memory_order_relaxed);

    s.verify_limit                = g_ai.verify_limit;
    s.verify_checked              = g_ai.verify_checked.load(std::memory_order_relaxed);
    s.verify_mismatches           = g_ai.verify_mismatches.load(std::memory_order_relaxed);

    if (g_ai.threads) {
        const uint32_t nt = (std::min)(g_ai.thread_count.load(std::memory_order_acquire), kMaxAiThreads);
        for (uint32_t i = 0u; i < nt; ++i) {
            const MacAiThreadCache& tc = g_ai.threads[i];
            s.queries_weighted_fast      += tc.queries_weighted_fast;
            s.queries_hops_fast          += tc.queries_hops_fast;
            s.queries_alwaysbp_fast      += tc.queries_alwaysbp_fast;
            s.queries_zero_bypasses      += tc.queries_zero_bypasses;
            s.queries_fallback           += tc.queries_fallback;
            s.dst_cache_hits             += tc.dst_cache_hits;
            s.dst_cache_misses           += tc.dst_cache_misses;
            s.queries_bidir_cold         += tc.queries_bidir_cold;
            s.queries_resumable_promoted += tc.queries_resumable_promoted;
            s.diplo_chunks_total         += tc.diplo_chunks_total;
            s.diplo_tls_propagated       += tc.diplo_tls_propagated;
            s.bypass_canuse_calls        += tc.bypass_canuse_calls;
            s.bypass_canuse_hits         += tc.bypass_canuse_hits;
        }
    }
    return s;
}

MacModuleStatus init_opt_mac_ai(const MacContext& ctx) {
    MacModuleStatus res{};
    res.name = "opt_mac_ai";

    const bool master          = mac_env_bool("MTS_OPT_AI", true);
    const bool bypass_on       = mac_env_bool("MTS_OPT_AI_BYPASSDIST", master);
    const bool lpt_on          = mac_env_bool("MTS_OPT_AI_LPT", master);
    const bool opinion_on      = mac_env_bool("MTS_OPT_AI_OPINIONTLS", master);
    const bool bypass_cache_on = mac_env_bool("MTS_OPT_AI_BYPASSCACHE", master);

    if (!master && !bypass_on && !lpt_on && !opinion_on && !bypass_cache_on) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.detail, sizeof(res.detail), "disabled (MTS_OPT_AI=0)");
        return res;
    }

    res.enabled          = true;
    g_ai.enabled         = true;
    g_ai.bypass_dist_on  = bypass_on;
    g_ai.lpt_on          = lpt_on;
    g_ai.opinion_tls_on  = opinion_on;
    g_ai.bypass_cache_on = bypass_cache_on;
    g_ai.exe_base        = ctx.exe_base;
    g_ai.p_cores         = ctx.topo.p_cores;
    g_ai.cntfrq_hz       = (ctx.topo.cntfrq_hz > 0) ? ctx.topo.cntfrq_hz : 24000000ULL;
    g_ai.log_fn          = ctx.log_fn;
    g_ai.hooks_ok        = 0u;
    g_ai.hooks_failed    = 0u;
    g_ai.verify_limit    = parse_mac_ai_verify_limit(std::getenv("MTS_AI_VERIFY"));

#if defined(__APPLE__)
    void* raw_mem = nullptr;
    if (posix_memalign(&raw_mem, kAppleCacheLine, sizeof(MacAiThreadCache) * kMaxAiThreads) == 0 && raw_mem) {
        g_ai.threads = static_cast<MacAiThreadCache*>(raw_mem);
        for (uint32_t i = 0u; i < kMaxAiThreads; ++i) {
            new (&g_ai.threads[i]) MacAiThreadCache();
        }
        g_ai.thread_count.store(0u, std::memory_order_release);
        if (pthread_key_create(&g_ai.tls_key, nullptr) == 0) {
            g_ai.tls_key_ok = true;
        }
    }
#endif

    uintptr_t installed_addrs[16] = {};
    size_t    installed_cnt       = 0;

    auto install = [&](const MacAiHookSpec& spec, void* detour, void** orig) {
        const uintptr_t target = ctx.exe_base + spec.rva;
        if (ctx.install_detour &&
            ctx.install_detour(spec.name, target, spec.expected_sig, detour, orig)) {
            ++g_ai.hooks_ok;
            if (installed_cnt < 16u) {
                installed_addrs[installed_cnt++] = target;
            }
        } else {
            ++g_ai.hooks_failed;
        }
    };

    if (bypass_on) {
        install(kMacAiHookSpecs[0],
                reinterpret_cast<void*>(&detour_get_bypass_dist_weighted),
                reinterpret_cast<void**>(&g_ai.orig_dist_weighted));
        install(kMacAiHookSpecs[1],
                reinterpret_cast<void*>(&detour_get_bypass_dist_hops),
                reinterpret_cast<void**>(&g_ai.orig_dist_hops));
        install(kMacAiHookSpecs[2],
                reinterpret_cast<void*>(&detour_get_bypass_dist_alwaysbp),
                reinterpret_cast<void**>(&g_ai.orig_dist_alwaysbp));
        install(kMacAiHookSpecs[3],
                reinterpret_cast<void*>(&detour_compute_nearest_bypass),
                reinterpret_cast<void**>(&g_ai.orig_nearest_bypass));
    }

    // Install dispatch hooks whenever bypass_on, bypass_cache_on, or lpt_on (drives ai_tick_gen + single-thread GC!)
    if (bypass_on || bypass_cache_on || lpt_on) {
        install(kMacAiHookSpecs[4],
                reinterpret_cast<void*>(&detour_ai_parallel_tptn),
                reinterpret_cast<void**>(&g_ai.orig_ai_tptn));
        install(kMacAiHookSpecs[5],
                reinterpret_cast<void*>(&detour_ai_parallel_tpt1),
                reinterpret_cast<void**>(&g_ai.orig_ai_tpt1));
    }

    if (opinion_on) {
        install(kMacAiHookSpecs[6],
                reinterpret_cast<void*>(&detour_diplo_parallel_chunk),
                reinterpret_cast<void**>(&g_ai.orig_diplo_chunk));
    }

    if (bypass_cache_on) {
        install(kMacAiHookSpecs[7],
                reinterpret_cast<void*>(&detour_bypass_can_country_use),
                reinterpret_cast<void**>(&g_ai.orig_bypass_can_use));
    }

    if (g_ai.hooks_failed > 0u) {
        for (size_t i = installed_cnt; i > 0u; --i) {
            if (ctx.uninstall_hook) {
                ctx.uninstall_hook(installed_addrs[i - 1u]);
            }
        }
        g_ai.orig_dist_weighted  = nullptr;
        g_ai.orig_dist_hops      = nullptr;
        g_ai.orig_dist_alwaysbp  = nullptr;
        g_ai.orig_nearest_bypass = nullptr;
        g_ai.orig_ai_tptn        = nullptr;
        g_ai.orig_ai_tpt1        = nullptr;
        g_ai.orig_diplo_chunk    = nullptr;
        g_ai.orig_bypass_can_use = nullptr;
        g_ai.bypass_dist_on      = false;
        g_ai.lpt_on              = false;
        g_ai.opinion_tls_on      = false;
        g_ai.bypass_cache_on     = false;
        g_ai.hooks_ok            = 0u;
    }

    g_ai.installed   = (g_ai.hooks_ok > 0u && g_ai.hooks_failed == 0u);
    res.installed    = g_ai.installed;
    res.hooks_ok     = g_ai.hooks_ok;
    res.hooks_failed = g_ai.hooks_failed;

    std::snprintf(
        res.detail,
        sizeof(res.detail),
        "bypassdist=%d(bidir_csr) lpt=%d opinion_tlv=%d bpcache=%d hooks=%u/%u verify=%llu",
        bypass_on ? 1 : 0,
        lpt_on ? 1 : 0,
        opinion_on ? 1 : 0,
        bypass_cache_on ? 1 : 0,
        g_ai.hooks_ok,
        g_ai.hooks_ok + g_ai.hooks_failed,
        static_cast<unsigned long long>(g_ai.verify_limit));

    return res;
}

void shutdown_opt_mac_ai() {
    if (!g_ai.enabled) return;

    MacGalaxyHyperlaneGraph* g = g_ai.active_graph.exchange(nullptr, std::memory_order_acq_rel);
    delete g;

    for (uint32_t i = 0u; i < kMaxCountrySlots; ++i) {
        g_ai.country_slots[i].snap_standard.store(nullptr, std::memory_order_release);
        g_ai.country_slots[i].snap_always_bp.store(nullptr, std::memory_order_release);
        g_ai.country_slots[i].owned_standard.reset();
        g_ai.country_slots[i].owned_always_bp.reset();
    }

    {
        std::lock_guard<std::mutex> lk(g_ai.shared_snap_mtx);
        g_ai.shared_snap_pool.clear();
        g_ai.shared_pool_epoch = 0u;
    }

    gc_retired_snapshots_single_threaded();

#if defined(__APPLE__)
    if (g_ai.tls_key_ok) {
        (void)pthread_setspecific(g_ai.tls_key, nullptr);
        (void)pthread_key_delete(g_ai.tls_key);
        g_ai.tls_key_ok = false;
    }
    if (g_ai.threads) {
        g_ai.thread_count.store(0u, std::memory_order_release);
        for (uint32_t i = 0u; i < kMaxAiThreads; ++i) {
            g_ai.threads[i].~MacAiThreadCache();
        }
        std::free(g_ai.threads);
        g_ai.threads = nullptr;
    }
#endif

    g_ai.installed = false;
    g_ai.enabled   = false;
}

} // namespace mts::mac
