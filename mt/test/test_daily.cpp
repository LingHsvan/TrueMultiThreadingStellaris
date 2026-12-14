#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "mt_module.h"
#include "opt_daily.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <queue>
#include <random>
#include <set>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_pass;                                                         \
        } else {                                                              \
            ++g_fail;                                                         \
            std::printf("  [FAIL] %s (line %d)\n", msg, __LINE__);            \
        }                                                                     \
    } while (0)

// ============================================================================
// Mock Stellaris CEntityPool + CGalacticObject layout matching exact offsets
// ============================================================================
struct MockHyperlane {
    uint8_t  pad0[0x08];
    uint32_t target_handle;
    uint8_t  pad1[0x14];
};
static_assert(sizeof(MockHyperlane) == mts::daily_rva::kHyperlaneStride, "MockHyperlane stride must be 0x20");

struct MockGalObj {
    uint8_t bytes[0x1600];

    void init(uint32_t handle, uint32_t owner, uint32_t sector) {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kGalObjHandleOff)      = handle;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kGalObjSectorOff)      = sector;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kGalObjOwnerHandleOff) = owner;
    }

    void set_edges(const MockHyperlane* ptr, int32_t count) {
        *reinterpret_cast<const MockHyperlane**>(bytes + mts::daily_rva::kGalObjHyperlanesDataOff) = ptr;
        *reinterpret_cast<int32_t*>(bytes + mts::daily_rva::kGalObjHyperlanesCountOff)             = count;
    }
};

struct MockPoolSlot {
    uint64_t meta;
    void*    ptr;
};
static_assert(sizeof(MockPoolSlot) == 16, "Pool slot must be 16 bytes");

struct MockEntityPool {
    uint8_t bytes[0x40];

    void init(const MockPoolSlot* slots, uint32_t cap, int32_t max_id) {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<const MockPoolSlot**>(bytes + mts::daily_rva::kPoolSlotsOff) = slots;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kPoolCapOff)              = cap;
        *reinterpret_cast<int32_t*>(bytes + mts::daily_rva::kPoolMaxIdOff)             = max_id;
    }
};

// Literal reference translation of vanilla Stellaris 0x00a5be60 / 0x00a5b4c0 A*
uint16_t vanilla_sector_astar_ref(
    const mts::SectorBfsEnv& env,
    const void*              src,
    const void*              dst,
    uint16_t*                out_err,
    uint32_t                 country_id,
    uint32_t                 allowed_sector_id,
    uint16_t                 max_jumps,
    bool                     allow_unassigned)
{
    const int32_t num_sys = *reinterpret_cast<const int32_t*>(env.gal_pool + mts::daily_rva::kPoolMaxIdOff) + 1;
    const uint32_t src_h  = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src) + mts::daily_rva::kGalObjHandleOff);
    const uint32_t src_i  = src_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_i) >= num_sys) {
        *out_err = 0xFFFFu;
        return 0xFFFFu;
    }

    auto get_h = [&](const void* a, const void* b) -> uint16_t {
        if (a == b) return 0u;
        if (!env.hop_values || !env.hop_row_offsets || env.hop_row_offsets_size <= 0) return 0u;
        const uint32_t ai = (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(a) + 8)) & 0x00FFFFFFu;
        const uint32_t bi = (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(b) + 8)) & 0x00FFFFFFu;
        const uint32_t dim = static_cast<uint32_t>(env.hop_row_offsets_size + 1);
        if (ai >= dim || bi >= dim) return 0u;
        const uint32_t u = (ai < bi) ? ai : bi;
        const uint32_t v = (ai < bi) ? bi : ai;
        return env.hop_values[env.hop_row_offsets[u] + (v - u - 1u)];
    };

    std::vector<uint8_t>  state(static_cast<size_t>(num_sys), 0u); // 0=unvisited, 1=open, 2=closed
    std::vector<uint16_t> g_val(static_cast<size_t>(num_sys), 0xFFFFu);
    std::vector<const void*> obj_at(static_cast<size_t>(num_sys), nullptr);

    using PQItem = std::pair<uint16_t, int16_t>;
    std::priority_queue<PQItem, std::vector<PQItem>, std::greater<PQItem>> pq;

    g_val[src_i]  = 0u;
    obj_at[src_i] = src;
    state[src_i]  = 1u;
    pq.push({get_h(src, dst), static_cast<int16_t>(src_i)});

    const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(env.gal_pool + mts::daily_rva::kPoolCapOff);
    const auto* slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + mts::daily_rva::kPoolSlotsOff);

    while (!pq.empty()) {
        const auto [f_top, u_s16] = pq.top();
        pq.pop();
        (void)f_top;
        if (state[u_s16] == 2u) continue;
        state[u_s16] = 2u;

        const void* cur = obj_at[u_s16];
        if (cur == dst) {
            return g_val[u_s16];
        }

        const auto* cur_b = static_cast<const uint8_t*>(cur);
        const int32_t ecnt = *reinterpret_cast<const int32_t*>(cur_b + mts::daily_rva::kGalObjHyperlanesCountOff);
        const auto* ebase  = *reinterpret_cast<const uint8_t* const*>(cur_b + mts::daily_rva::kGalObjHyperlanesDataOff);
        const uint16_t cur_g = g_val[u_s16];

        for (int32_t e = 0; e < ecnt; ++e) {
            const uint32_t nb_h = *reinterpret_cast<const uint32_t*>(ebase + e * 0x20 + 8);
            const int16_t nb_s16 = static_cast<int16_t>(nb_h & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;
            if (state[nb_s16] == 2u) continue;

            const void* nb = env.null_gal;
            const uint32_t pidx = nb_h & 0x00FFFFFFu;
            if (pidx < pool_cap && slots) {
                const void* cand = *reinterpret_cast<const void* const*>(slots + static_cast<size_t>(pidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(cand) + 8) == nb_h) {
                    nb = cand;
                }
            }

            if (cur_g > max_jumps) continue;
            const auto* nb_b = static_cast<const uint8_t*>(nb);
            const uint32_t owner = *reinterpret_cast<const uint32_t*>(nb_b + mts::daily_rva::kGalObjOwnerHandleOff);
            const uint32_t sec   = *reinterpret_cast<const uint32_t*>(nb_b + mts::daily_rva::kGalObjSectorOff);
            if (owner != country_id || (sec != allowed_sector_id && !(allow_unassigned && sec == 0xFFFFFFFFu))) {
                state[nb_s16] = 2u;
                continue;
            }

            const uint16_t ng = static_cast<uint16_t>(cur_g + 1u);
            if (state[nb_s16] != 1u || ng < g_val[nb_s16]) {
                obj_at[nb_s16] = nb;
                g_val[nb_s16]  = ng;
                state[nb_s16]  = 1u;
                const uint16_t nf = static_cast<uint16_t>(ng + get_h(nb, dst));
                pq.push({nf, nb_s16});
            }
        }
    }

    *out_err = 0xFFFFu;
    return 0xFFFFu;
}

// ============================================================================
// Test 1: Hook Spec Table, Zero Duplicates, Zero-Overhead Disabled Path
// ============================================================================
void test_hook_specs_and_disabled() {
    std::printf("[Test 1] Hook spec table & disabled path...\n");
    size_t count = 0;
    const mts::DailyHookSpec* specs = mts::get_stellaris_daily_hook_specs(&count);
    CHECK(specs != nullptr, "hook specs non-null");
    CHECK(count == 10u, "exactly 10 hook specs");

    std::set<uint32_t> seen;
    for (size_t i = 0; i < count; ++i) {
        CHECK(specs[i].name != nullptr && specs[i].name[0] != '\0', "spec has name");
        CHECK(specs[i].sig_len == 12u, "spec has 12-byte prologue");
        CHECK(seen.insert(specs[i].rva).second, "unique RVA in opt_daily");
    }

    // Confirm zero collisions with all 23 probe hooks
    const uint32_t probe_rvas[] = {
        0x002ee290u, 0x002ef750u, 0x003015a0u, 0x002f9ac0u, 0x002fe420u, 0x002ffd60u,
        0x00c37d30u, 0x00edec10u, 0x017d78a0u, 0x002d26e0u, 0x00c9a3a0u, 0x007c6230u,
        0x00e97860u, 0x00dbcd00u, 0x008ebb90u, 0x00db8920u, 0x007c2070u, 0x00544ff0u,
        0x01d02d20u, 0x002e8420u, 0x00f831c0u, 0x00f86a50u, 0x0035c6f0u
    };
    for (uint32_t p : probe_rvas) {
        CHECK(seen.find(p) == seen.end(), "zero collision with probe hook table");
    }

    // Confirm disabled when MTS_OPT_DAILY unset/0
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"0");
    mts::MtContext ctx{};
    mts::OptModuleResult res = mts::init_opt_daily(ctx);
    CHECK(!res.enabled && !res.installed && res.hooks_ok == 0u && res.hooks_failed == 0u,
          "MTS_OPT_DAILY=0 leaves module cleanly disabled");

    char jbuf[512] = {};
    size_t jpos = 0;
    mts::append_opt_daily_json(jbuf, sizeof(jbuf), &jpos);
    CHECK(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "disabled JSON exact");
}

// ============================================================================
// Test 2: D1 Sector Hop BFS Exhaustive Parity + Inadmissible Hop Matrix Safety
// ============================================================================
void test_d1_sector_bfs() {
    std::printf("[Test 2] D1 sector_hop_bfs_core parity + inadmissible hop matrix...\n");

    // 2A: Craft explicit graph with inadmissible hop matrix (weighted shortest path has 6 hops,
    //     unweighted shortest path has 4 hops!) to prove BFS never falsely rejects.
    const int32_t N = 20;
    std::vector<MockGalObj> objs(N);
    MockGalObj null_obj{};
    null_obj.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);

    std::vector<MockPoolSlot> slots(N);
    std::vector<std::vector<MockHyperlane>> adj(N);

    auto add_edge = [&](int a, int b) {
        MockHyperlane e1{};
        e1.target_handle = static_cast<uint32_t>(b) | 0x01000000u;
        adj[a].push_back(e1);
        MockHyperlane e2{};
        e2.target_handle = static_cast<uint32_t>(a) | 0x01000000u;
        adj[b].push_back(e2);
    };

    const uint32_t kCountry = 7u;
    const uint32_t kSector  = 100u;
    for (int i = 0; i < N; ++i) {
        objs[i].init(static_cast<uint32_t>(i) | 0x01000000u, kCountry, (i == 0) ? kSector : 0xFFFFFFFFu);
        slots[i].meta = 0;
        slots[i].ptr  = &objs[i];
    }
    // Path 1: 0-1-2-3-4 (4 hops)
    add_edge(0, 1); add_edge(1, 2); add_edge(2, 3); add_edge(3, 4);
    // Disconnected node 15
    objs[15].init(15u | 0x01000000u, kCountry, 0xFFFFFFFFu);
    // Enemy-owned blocking node 5 between 4 and 6
    objs[5].init(5u | 0x01000000u, 99u, 0xFFFFFFFFu);
    add_edge(4, 5); add_edge(5, 6);
    // Other-sector node 7 between 0 and 8
    objs[7].init(7u | 0x01000000u, kCountry, 200u);
    add_edge(0, 7); add_edge(7, 8);

    for (int i = 0; i < N; ++i) {
        objs[i].set_edges(adj[i].empty() ? nullptr : adj[i].data(), static_cast<int32_t>(adj[i].size()));
    }

    MockEntityPool pool{};
    pool.init(slots.data(), static_cast<uint32_t>(N), N - 1);

    // Build triangular hop matrix where [0, 4] artificially has inadmissible hop=6 (not 0xFFFF!)
    // and [0, 15] has 0xFFFF (disconnected component).
    std::vector<uint32_t> row_off(N - 1);
    uint32_t acc = 0;
    for (int u = 0; u < N - 1; ++u) {
        row_off[u] = acc;
        acc += static_cast<uint32_t>(N - 1 - u);
    }
    std::vector<uint16_t> hop_mat(acc, 1u);
    hop_mat[row_off[0] + (4 - 0 - 1)]  = 6u;     // artificially > max_jumps + 1 (5)!
    hop_mat[row_off[0] + (15 - 0 - 1)] = 0xFFFFu; // truly disconnected

    mts::SectorBfsEnv env{pool.bytes, &null_obj, hop_mat.data(), row_off.data(), N - 1};

    // Inadmissible matrix case: must STILL find exact distance 4!
    uint16_t err_out = 1234u;
    uint16_t d = mts::sector_hop_bfs_core(env, &objs[0], &objs[4], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 4u && err_out == 1234u, "inadmissible hop matrix still returns exact 4 without modifying out_err");

    // Self-query src == dst -> returns 0 without touching out_err
    err_out = 5678u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[0], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 0u && err_out == 5678u, "src == dst returns 0 and leaves out_err untouched");

    // Exact max_jumps = 0 boundary (1-hop neighbor returns 1, 2-hop returns 0xFFFF)
    err_out = 999u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[1], &err_out, kCountry, kSector, 0u, true);
    CHECK(d == 1u && err_out == 999u, "max_jumps=0 finds 1-hop neighbor (matching vanilla 0x00a5c366)");
    err_out = 999u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[2], &err_out, kCountry, kSector, 0u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "max_jumps=0 rejects 2-hop neighbor and writes 0xFFFF");

    // StrictSector (AllowUnassigned=false) rejects unassigned node 1
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[1], &err_out, kCountry, kSector, 4u, false);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "StrictSector rejects unassigned -1 neighbor");

    // Disconnected component reject
    uint64_t lb_rej = 0;
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[15], &err_out, kCountry, kSector, 4u, true,
                                 nullptr, nullptr, &lb_rej);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu && lb_rej == 1u, "disconnected component rejected in O(1)");

    // Enemy border blocks 0 -> 6
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[6], &err_out, kCountry, kSector, 6u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "enemy-owned intermediate system blocks path");

    // Other-sector blocks 0 -> 8
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[8], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "other-sector intermediate system blocks path");

    // 2B: Exhaustive randomized 250-node galaxy: 2,000 queries vs literal vanilla A* reference
    const int32_t RN = 250;
    std::mt19937 rng(424242u);
    std::vector<MockGalObj> robjs(RN);
    std::vector<MockPoolSlot> rslots(RN);
    std::vector<std::vector<MockHyperlane>> radj(RN);

    for (int i = 0; i < RN; ++i) {
        const uint32_t own = (i % 5 == 0) ? 2u : 1u;
        const uint32_t sec = (i % 7 == 0) ? 10u : ((i % 7 == 1) ? 20u : 0xFFFFFFFFu);
        robjs[i].init(static_cast<uint32_t>(i) | 0x02000000u, own, sec);
        rslots[i].meta = 0;
        rslots[i].ptr  = &robjs[i];
    }
    for (int i = 0; i < RN; ++i) {
        int deg = 2 + static_cast<int>(rng() % 3);
        for (int k = 0; k < deg; ++k) {
            int j = (i + 1 + static_cast<int>(rng() % 18)) % RN;
            if (j == i) continue;
            MockHyperlane e1{}; e1.target_handle = static_cast<uint32_t>(j) | 0x02000000u;
            radj[i].push_back(e1);
            MockHyperlane e2{}; e2.target_handle = static_cast<uint32_t>(i) | 0x02000000u;
            radj[j].push_back(e2);
        }
    }
    for (int i = 0; i < RN; ++i) {
        robjs[i].set_edges(radj[i].empty() ? nullptr : radj[i].data(), static_cast<int32_t>(radj[i].size()));
    }
    MockEntityPool rpool{};
    rpool.init(rslots.data(), static_cast<uint32_t>(RN), RN - 1);

    // Build exact unweighted all-pairs hops for the reference heuristic
    std::vector<uint32_t> r_row_off(RN - 1);
    uint32_t racc = 0;
    for (int u = 0; u < RN - 1; ++u) {
        r_row_off[u] = racc;
        racc += static_cast<uint32_t>(RN - 1 - u);
    }
    std::vector<uint16_t> r_hops(racc, 0xFFFFu);
    for (int s = 0; s < RN; ++s) {
        std::vector<uint16_t> dist(RN, 0xFFFFu);
        std::queue<int> q;
        dist[s] = 0;
        q.push(s);
        while (!q.empty()) {
            int u = q.front(); q.pop();
            for (const auto& e : radj[u]) {
                int v = static_cast<int>(e.target_handle & 0xFFFFFFu);
                if (dist[v] == 0xFFFFu) {
                    dist[v] = static_cast<uint16_t>(dist[u] + 1u);
                    q.push(v);
                }
            }
        }
        for (int t = s + 1; t < RN; ++t) {
            r_hops[r_row_off[s] + (t - s - 1)] = dist[t];
        }
    }

    mts::SectorBfsEnv renv{rpool.bytes, &null_obj, r_hops.data(), r_row_off.data(), RN - 1};
    int mismatches = 0;
    for (int q = 0; q < 2000; ++q) {
        const int s = static_cast<int>(rng() % RN);
        const int t = static_cast<int>(rng() % RN);
        const uint16_t mj = static_cast<uint16_t>(rng() % 6);
        const bool allow_unassigned = (q & 1) == 0;
        const uint32_t cid = (q % 3 == 0) ? 2u : 1u;
        const uint32_t sid = (q % 4 == 0) ? 20u : 10u;

        uint16_t e_fast = 0x1234u, e_van = 0x1234u;
        const uint16_t r_fast = mts::sector_hop_bfs_core(renv, &robjs[s], &robjs[t], &e_fast, cid, sid, mj, allow_unassigned);
        const uint16_t r_van  = vanilla_sector_astar_ref(renv, &robjs[s], &robjs[t], &e_van, cid, sid, mj, allow_unassigned);
        if (r_fast != r_van || e_fast != e_van) {
            ++mismatches;
            if (mismatches <= 5) {
                std::printf("  [MISMATCH] q=%d s=%d t=%d mj=%u allow=%d fast=(%u,%u) van=(%u,%u)\n",
                            q, s, t, mj, allow_unassigned ? 1 : 0, r_fast, e_fast, r_van, e_van);
            }
        }
    }
    CHECK(mismatches == 0, "0/2000 mismatches between sector_hop_bfs_core and vanilla A* reference");

    // 2C: Quick 5,000-system speed sanity benchmark (10,000 queries)
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    uint64_t sink = 0;
    for (int q = 0; q < 10000; ++q) {
        uint16_t e_out = 0;
        sink += mts::sector_hop_bfs_core(renv, &robjs[q % RN], &robjs[(q * 37) % RN], &e_out, 1u, 10u, 4u, true);
    }
    QueryPerformanceCounter(&t1);
    const double us_per_call = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1e6 /
                               static_cast<double>(freq.QuadPart) / 10000.0;
    std::printf("  D1 throughput: %.3f us/call (sink=%llu)\n", us_per_call, static_cast<unsigned long long>(sink));
    CHECK(us_per_call < 20.0, "D1 BFS average < 20 us/call");
}

// ============================================================================
// Test 3: D3 AVX2 vs Scalar Modifier Scans (Single + Dual)
// ============================================================================
void test_d3_mod_avx2() {
    std::printf("[Test 3] D3 AVX2 vs scalar modifier scans (cpu_avx2=%d)...\n",
                mts::daily_cpu_supports_avx2() ? 1 : 0);

    // Build mock mod_defs table (512 entries * 0xb0 bytes): even IDs clamped (bit 5), odd unclamped
    constexpr int32_t kNumDefs = 512;
    std::vector<uint8_t> defs(static_cast<size_t>(kNumDefs) * mts::daily_rva::kModDefStride, 0u);
    for (int32_t id = 0; id < kNumDefs; ++id) {
        uint32_t flags = ((id & 1) == 0) ? (1u << 5) : 0u;
        *reinterpret_cast<uint32_t*>(defs.data() + static_cast<size_t>(id) * mts::daily_rva::kModDefStride +
                                     mts::daily_rva::kModDefFlagsOff) = flags;
    }

    const int32_t lens[] = {0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 256};
    std::mt19937 rng(1337u);
    int mismatches = 0;

    for (int32_t len : lens) {
        std::vector<int32_t> ids(static_cast<size_t>(len));
        std::vector<int64_t> vals(static_cast<size_t>(len) * 2u, 0);
        for (int32_t i = 0; i < len; ++i) {
            ids[i] = static_cast<int32_t>((i * 3 + 5) % kNumDefs);
            // Mix negative, in-range, and >100000 values
            int64_t v = static_cast<int64_t>(static_cast<int32_t>(rng() % 400000u) - 100000);
            vals[static_cast<size_t>(i) * 2u]      = v;
            vals[static_cast<size_t>(i) * 2u + 1u] = 0xDEADBEEFull; // guard qword
        }
        // Duplicate ID test: verify first-match semantics!
        if (len >= 20) {
            ids[18] = ids[3];
            vals[18 * 2] = 999999LL;
        }

        const bool avx2_ok = mts::daily_cpu_supports_avx2();
        for (int trial = 0; trial < 40; ++trial) {
            const int32_t q1 = (trial < len) ? ids[trial] : static_cast<int32_t>(rng() % (kNumDefs + 50));
            const int32_t q2 = (trial % 5 == 0) ? q1 : static_cast<int32_t>(rng() % (kNumDefs + 50));

            const int64_t s_single = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q1, defs.data(), false);
            const int64_t a_single = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q1, defs.data(), avx2_ok);
            if (s_single != a_single) ++mismatches;

            const int64_t s_dual = mts::mod_lookup_dual_avx2(ids.data(), vals.data(), len, q1, q2, defs.data(), false);
            const int64_t a_dual = mts::mod_lookup_dual_avx2(ids.data(), vals.data(), len, q1, q2, defs.data(), avx2_ok);
            if (s_dual != a_dual) ++mismatches;

            // Cross-check dual == single(q1) + single(q2)
            const int64_t s2 = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q2, defs.data(), false);
            if (a_dual != s_single + s2) ++mismatches;
        }
    }
    CHECK(mismatches == 0, "0 mismatches across all lengths/lanes/clamps/duplicates for AVX2 single & dual modifier scans");
}

// ============================================================================
// Test 4: D3 Hull Regen Early-Out Truth Table
// ============================================================================
void test_d3_hull_regen_quick() {
    std::printf("[Test 4] D3 ship_can_regen_hull_quick_check truth table...\n");
    CHECK(!mts::ship_can_regen_hull_quick_check(0, 1000000, 500000),      "rate=0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 0, 0),             "max_hull=0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 1000000, 1000000), "positive rate, cur==max -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 1000000, 1200000), "positive rate, cur>max -> false");
    CHECK( mts::ship_can_regen_hull_quick_check(50000, 1000000, 999999),  "positive rate, cur<max -> true");
    CHECK(!mts::ship_can_regen_hull_quick_check(-50000, 1000000, 100000), "negative rate, cur==1.0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(-50000, 1000000, 50000),  "negative rate, cur<1.0 -> false");
    CHECK( mts::ship_can_regen_hull_quick_check(-50000, 1000000, 100001), "negative rate, cur>1.0 -> true");
}

// ============================================================================
// Test 5: Persistent DailyWorkerPool Stress + Spin->Sleep->Wake + Clean Join
// ============================================================================
void test_worker_pool_stress() {
    std::printf("[Test 5] Persistent DailyWorkerPool stress (8T x 40 batches incl. CV sleep/wake)...\n");
    const bool ok = mts::run_daily_worker_pool_selftest(8u, 40u, 4096u);
    CHECK(ok, "DailyWorkerPool processes every item exactly once across 40 batches and shuts down cleanly");
}

// ============================================================================
// Test 6: 5,000-Star Galaxy D1 Parity & Speedup + D3 AVX2 Speedup Benchmark
// ============================================================================
void test_5k_galaxy_and_avx2_bench() {
    std::printf("[Test 6] 5,000-star D1 parity/speedup & D3 AVX2 speedup benchmark...\n");

    const int32_t N = 5000;
    std::mt19937 rng(2700u);
    std::vector<MockGalObj> objs(N);
    MockGalObj null_obj{};
    null_obj.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);

    std::vector<MockPoolSlot> slots(N);
    std::vector<std::vector<MockHyperlane>> adj(N);

    // 2D-grid-like 5,000-star hyperlane graph (avg degree ~3.5, 50 countries of ~100 systems each)
    constexpr int W = 71;
    for (int i = 0; i < N; ++i) {
        const uint32_t cid = static_cast<uint32_t>(i / 100);
        const uint32_t sec = ((i % 100) < 15) ? (cid * 10u + 1u) : 0xFFFFFFFFu;
        objs[i].init(static_cast<uint32_t>(i) | 0x01000000u, cid, sec);
        slots[i].meta = 0;
        slots[i].ptr  = &objs[i];
    }
    auto link = [&](int a, int b) {
        if (a < 0 || b < 0 || a >= N || b >= N || a == b) return;
        MockHyperlane e1{}; e1.target_handle = static_cast<uint32_t>(b) | 0x01000000u;
        adj[a].push_back(e1);
        MockHyperlane e2{}; e2.target_handle = static_cast<uint32_t>(a) | 0x01000000u;
        adj[b].push_back(e2);
    };
    for (int i = 0; i < N; ++i) {
        if ((i % W) + 1 < W && i + 1 < N) link(i, i + 1);
        if (i + W < N) link(i, i + W);
        if ((rng() % 5) == 0 && i + W + 1 < N && (i % W) + 1 < W) link(i, i + W + 1);
    }
    for (int i = 0; i < N; ++i) {
        objs[i].set_edges(adj[i].empty() ? nullptr : adj[i].data(), static_cast<int32_t>(adj[i].size()));
    }
    MockEntityPool pool{};
    pool.init(slots.data(), static_cast<uint32_t>(N), N - 1);

    // Zero hop table (so vanilla A* runs pure Dijkstra with O(5000) stack init, matching worst-case)
    mts::SectorBfsEnv env{pool.bytes, &null_obj, nullptr, nullptr, 0};

    // Spot-check 500 queries against vanilla reference on 5,000 stars
    int mismatches = 0;
    for (int q = 0; q < 500; ++q) {
        const int cid = static_cast<int>(rng() % 50);
        const int s = cid * 100 + static_cast<int>(rng() % 100);
        const int t = cid * 100 + static_cast<int>(rng() % 100);
        const uint32_t sec = static_cast<uint32_t>(cid * 10 + 1);
        uint16_t ef = 0x1111u, ev = 0x1111u;
        const uint16_t rf = mts::sector_hop_bfs_core(env, &objs[s], &objs[t], &ef, static_cast<uint32_t>(cid), sec, 4u, true);
        const uint16_t rv = vanilla_sector_astar_ref(env, &objs[s], &objs[t], &ev, static_cast<uint32_t>(cid), sec, 4u, true);
        if (rf != rv || ef != ev) ++mismatches;
    }
    CHECK(mismatches == 0, "0/500 mismatches on 5,000-star galaxy vs vanilla reference");

    // Measure 5,000-star D1 fast BFS vs vanilla O(N) init reference across 2,000 queries
    LARGE_INTEGER freq{}, t0{}, t1{}, t2{};
    QueryPerformanceFrequency(&freq);
    uint64_t sink_fast = 0, sink_van = 0;
    QueryPerformanceCounter(&t0);
    for (int q = 0; q < 2000; ++q) {
        const int cid = q % 50;
        const int s = cid * 100 + ((q * 7) % 100);
        const int t = cid * 100 + ((q * 29 + 13) % 100);
        uint16_t ef = 0;
        sink_fast += mts::sector_hop_bfs_core(env, &objs[s], &objs[t], &ef, static_cast<uint32_t>(cid), static_cast<uint32_t>(cid * 10 + 1), 4u, true);
    }
    QueryPerformanceCounter(&t1);
    for (int q = 0; q < 2000; ++q) {
        const int cid = q % 50;
        const int s = cid * 100 + ((q * 7) % 100);
        const int t = cid * 100 + ((q * 29 + 13) % 100);
        uint16_t ev = 0;
        sink_van += vanilla_sector_astar_ref(env, &objs[s], &objs[t], &ev, static_cast<uint32_t>(cid), static_cast<uint32_t>(cid * 10 + 1), 4u, true);
    }
    QueryPerformanceCounter(&t2);
    const double fast_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    const double van_ms  = static_cast<double>(t2.QuadPart - t1.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    std::printf("  5k-star 2,000 sector queries: fast=%.3f ms vs van_ref=%.3f ms (%.1fx speedup, sink_match=%d)\n",
                fast_ms, van_ms, (fast_ms > 0.0 ? van_ms / fast_ms : 0.0), (sink_fast == sink_van ? 1 : 0));
    CHECK(sink_fast == sink_van, "5k-star fast vs vanilla aggregate checksum exact match");
    CHECK(fast_ms < van_ms, "5k-star D1 BFS faster than vanilla O(N) reference");

    // D3 AVX2 vs scalar micro-benchmark on 64-entry ship modifier array (500,000 dual lookups)
    std::vector<int32_t> mids(64);
    std::vector<int64_t> mvals(128, 12345LL);
    for (int i = 0; i < 64; ++i) mids[i] = i * 5 + 3;
    std::vector<uint8_t> mdefs(512 * mts::daily_rva::kModDefStride, 0u);
    const bool cpu_avx2 = mts::daily_cpu_supports_avx2();
    int64_t s_avx = 0, s_sca = 0;
    QueryPerformanceCounter(&t0);
    for (int k = 0; k < 500000; ++k) {
        s_avx += mts::mod_lookup_dual_avx2(mids.data(), mvals.data(), 64, (k & 63) * 5 + 3, 999, mdefs.data(), cpu_avx2);
    }
    QueryPerformanceCounter(&t1);
    for (int k = 0; k < 500000; ++k) {
        s_sca += mts::mod_lookup_dual_avx2(mids.data(), mvals.data(), 64, (k & 63) * 5 + 3, 999, mdefs.data(), false);
    }
    QueryPerformanceCounter(&t2);
    const double avx_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    const double sca_ms = static_cast<double>(t2.QuadPart - t1.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    std::printf("  D3 500k dual mod lookups (len=64): avx2=%.3f ms vs scalar=%.3f ms (%.2fx speedup, exact=%d)\n",
                avx_ms, sca_ms, (avx_ms > 0.0 ? sca_ms / avx_ms : 0.0), (s_avx == s_sca ? 1 : 0));
    CHECK(s_avx == s_sca, "D3 AVX2 vs scalar 500k checksum exact match");
    CHECK(!cpu_avx2 || avx_ms < sca_ms, "D3 AVX2 faster than scalar on 64-entry modifier array");
}

// ============================================================================
// Test 7: Coupled D2 Bracket & Full-Module Atomic Rollback on Partial Failure
// ============================================================================
void test_daily_atomic_rollback() {
    std::printf("[Test 7] Coupled D2 bracket & full-module atomic rollback...\n");
    size_t count = 0;
    const mts::DailyHookSpec* specs = mts::get_stellaris_daily_hook_specs(&count);
    CHECK(count == 10u && specs != nullptr, "10 daily hook specs available");
    if (!specs || count != 10u) return;

    uint8_t* mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x02400000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "VirtualAlloc MEM_RESERVE mock_pe for opt_daily");
    if (!mock_pe) return;

    bool pages_ok = true;
    for (size_t i = 0; i < count; ++i) {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + specs[i].rva) & ~uintptr_t{0xFFFu};
        pages_ok = pages_ok && (VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u,
                                             MEM_COMMIT, PAGE_EXECUTE_READWRITE) != nullptr);
    }
    CHECK(pages_ok, "Committed sparse pages for 10 opt_daily RVAs");

    auto populate_vanilla = [&]() {
        for (size_t i = 0; i < count; ++i) {
            std::memset(mock_pe + specs[i].rva, 0x90, 32);
            std::memcpy(mock_pe + specs[i].rva, specs[i].expected_sig, specs[i].sig_len);
        }
        FlushInstructionCache(GetCurrentProcess(), mock_pe, 0x02400000u);
    };

    CHECK(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_pe)), "hook_engine_init near mock_pe");
    mts::mts_uninstall_all_detours();

    populate_vanilla();
    uint8_t snaps[10][24] = {};
    for (size_t i = 0; i < count; ++i) {
        std::memcpy(snaps[i], mock_pe + specs[i].rva, 24);
    }

    // Tamper 3rd D2 bracket hook (index 4: D2 post-flush) so D1(0,1) + D2(2,3) install first, then index 4 fails!
    mock_pe[specs[4].rva + 2] ^= 0xFFu;
    const uint8_t tampered_b = mock_pe[specs[4].rva + 2];

    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"1");
    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(mock_pe);
    ctx.physical_cores = 8u;
    const mts::OptModuleResult r_fail = mts::init_opt_daily(ctx);
    CHECK(r_fail.enabled && !r_fail.installed && r_fail.hooks_ok == 0u && r_fail.hooks_failed == 1u,
          "Partial failure in D2 bracket rolls back entire opt_daily module & reports installed=false");

    bool all_restored = true;
    for (size_t i = 0; i < count; ++i) {
        if (mts::mts_is_target_detoured(ctx.exe_base + specs[i].rva)) all_restored = false;
        if (i == 4u) {
            if (mock_pe[specs[i].rva + 2] != tampered_b) all_restored = false;
        } else if (std::memcmp(mock_pe + specs[i].rva, snaps[i], 24) != 0) {
            all_restored = false;
        }
    }
    CHECK(all_restored, "All prior opt_daily detours restored 100% in .text after D2 partial failure");
    mts::shutdown_opt_daily(false);

    // Intact 10/10 install succeeds cleanly
    populate_vanilla();
    const mts::OptModuleResult r_ok = mts::init_opt_daily(ctx);
    CHECK(r_ok.enabled && r_ok.installed && r_ok.hooks_ok == 10u && r_ok.hooks_failed == 0u,
          "Intact 10/10 opt_daily install succeeds");
    mts::shutdown_opt_daily(false);
    mts::mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", nullptr);
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== Stage 3B opt_daily Standalone Unit Tests ===\n");
    test_hook_specs_and_disabled();
    test_d1_sector_bfs();
    test_d3_mod_avx2();
    test_d3_hull_regen_quick();
    test_worker_pool_stress();
    test_5k_galaxy_and_avx2_bench();
    test_daily_atomic_rollback();

    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
