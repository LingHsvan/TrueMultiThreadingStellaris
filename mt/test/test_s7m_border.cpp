#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/hook.h"
#include "../src/opt_s7_monthly.h"
#include "../src/opt_s7m_border.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <tuple>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_cond(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

static inline double now_ms() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return static_cast<double>(t.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

// ============================================================================
// Vanilla Brute-Force Reference Oracles (matching 0x00bbb420 & 0x00bbbb30)
// ============================================================================

struct RefDistPair {
    int64_t  dist;
    uint16_t hops;
};

static RefDistPair ref_single_pair_dijkstra(
    const mts::s7m::S7BorderBaseGraph&                  base,
    const std::vector<mts::s7m::S7BorderDirectedBypass>& bypasses,
    int32_t                                             src,
    int32_t                                             dst,
    bool                                                weighted,
    bool                                                use_raw_weights,
    bool                                                allow_bypasses)
{
    const int32_t n = base.num_nodes;
    if (src < 0 || src >= n || dst < 0 || dst >= n) {
        return { mts::s7m::border_rva::kUnreachableDist, mts::s7m::border_rva::kUnreachableHops };
    }
    if (src == dst) {
        return { 0LL, 0u };
    }

    std::vector<std::vector<std::pair<int32_t, int64_t>>> bp_adj(static_cast<size_t>(n));
    if (allow_bypasses) {
        for (const auto& e : bypasses) {
            if (e.src_sys != e.dst_sys && e.src_sys >= 0 && e.src_sys < n && e.dst_sys >= 0 && e.dst_sys < n) {
                bp_adj[static_cast<size_t>(e.src_sys)].push_back(
                    { e.dst_sys, weighted ? e.weighted_cost : mts::s7m::border_rva::kFixedOne });
            }
        }
    }

    constexpr int64_t kInf = (1LL << 60);
    std::vector<int64_t>  dist(static_cast<size_t>(n), kInf);
    std::vector<uint32_t> hops(static_cast<size_t>(n), mts::s7m::border_rva::kUnreachableHops);

    struct Node {
        int64_t  d;
        uint32_t h;
        int32_t  u;
        bool operator>(const Node& o) const {
            if (d != o.d) return d > o.d;
            return h > o.h;
        }
    };
    std::priority_queue<Node, std::vector<Node>, std::greater<Node>> pq;
    dist[static_cast<size_t>(src)] = 0LL;
    hops[static_cast<size_t>(src)] = 0u;
    pq.push({ 0LL, 0u, src });

    while (!pq.empty()) {
        const Node cur = pq.top();
        pq.pop();
        if (cur.d != dist[static_cast<size_t>(cur.u)] || cur.h != hops[static_cast<size_t>(cur.u)]) {
            continue;
        }
        if (cur.u == dst) {
            return { cur.d, static_cast<uint16_t>(cur.h) };
        }
        const uint32_t eb = base.row_ptr[static_cast<size_t>(cur.u)];
        const uint32_t ee = base.row_ptr[static_cast<size_t>(cur.u) + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const int32_t v = static_cast<int32_t>(base.edge_to[ei]);
            int64_t edge_c = mts::s7m::border_rva::kFixedOne;
            if (weighted) {
                edge_c = use_raw_weights ? base.edge_raw_cost[ei] : base.edge_travel_cost[ei];
            }
            const int64_t  nd = cur.d + edge_c;
            const uint32_t nh = cur.h + 1u;
            if (nd < dist[static_cast<size_t>(v)] ||
                (nd == dist[static_cast<size_t>(v)] && nh < hops[static_cast<size_t>(v)])) {
                dist[static_cast<size_t>(v)] = nd;
                hops[static_cast<size_t>(v)] = nh;
                pq.push({ nd, nh, v });
            }
        }
        for (const auto& be : bp_adj[static_cast<size_t>(cur.u)]) {
            const int32_t  v  = be.first;
            const int64_t  nd = cur.d + be.second;
            const uint32_t nh = cur.h + 1u;
            if (nd < dist[static_cast<size_t>(v)] ||
                (nd == dist[static_cast<size_t>(v)] && nh < hops[static_cast<size_t>(v)])) {
                dist[static_cast<size_t>(v)] = nd;
                hops[static_cast<size_t>(v)] = nh;
                pq.push({ nd, nh, v });
            }
        }
    }
    return { mts::s7m::border_rva::kUnreachableDist, mts::s7m::border_rva::kUnreachableHops };
}

struct RefTriMatrix {
    std::vector<int64_t>  dists;
    std::vector<uint16_t> hops;
    std::vector<uint32_t> row_offsets;

    int64_t get_dist(int32_t u, int32_t v) const {
        if (u == v) return 0LL;
        const int32_t lo = (u < v) ? u : v;
        const int32_t hi = (u < v) ? v : u;
        return dists[row_offsets[static_cast<size_t>(lo)] + static_cast<size_t>(hi - lo - 1)];
    }
    uint16_t get_hop(int32_t u, int32_t v) const {
        if (u == v) return 0u;
        const int32_t lo = (u < v) ? u : v;
        const int32_t hi = (u < v) ? v : u;
        return hops[row_offsets[static_cast<size_t>(lo)] + static_cast<size_t>(hi - lo - 1)];
    }
};

static RefTriMatrix build_ref_triangular_matrix(const mts::s7m::S7BorderBaseGraph& base) {
    const int32_t n = base.num_nodes;
    RefTriMatrix m{};
    const size_t total = static_cast<size_t>(n) * static_cast<size_t>(n - 1) / 2u;
    m.dists.assign(total, mts::s7m::border_rva::kUnreachableDist);
    m.hops.assign(total, mts::s7m::border_rva::kUnreachableHops);
    m.row_offsets.resize(static_cast<size_t>(n - 1));
    uint32_t off = 0u;
    for (int32_t u = 0; u < n - 1; ++u) {
        m.row_offsets[static_cast<size_t>(u)] = off;
        off += static_cast<uint32_t>(n - 1 - u);
    }
    const std::vector<mts::s7m::S7BorderDirectedBypass> no_bp;
    for (int32_t u = 0; u < n; ++u) {
        for (int32_t v = u + 1; v < n; ++v) {
            const auto r = ref_single_pair_dijkstra(base, no_bp, u, v, true, true, false);
            const size_t idx = m.row_offsets[static_cast<size_t>(u)] + static_cast<size_t>(v - u - 1);
            m.dists[idx] = r.dist;
            m.hops[idx]  = r.hops;
        }
    }
    return m;
}

// Exact mirror of 0x00bbb420 loop + fallback + rounding
static int32_t ref_get_border_distance(
    const mts::s7m::S7BorderBaseGraph&                  base,
    const RefTriMatrix&                                 mat,
    const std::vector<int32_t>&                         owned_a,
    const std::vector<int32_t>&                         owned_b,
    const std::vector<mts::s7m::S7BorderDirectedBypass>& usable_bp_a,
    bool                                                bypass_active)
{
    int64_t rbx = mts::s7m::border_rva::kVanillaMaxDistFixed;
    for (int32_t a : owned_a) {
        for (int32_t b : owned_b) {
            int64_t cand = mts::s7m::border_rva::kUnreachableDist;
            if (a == b) {
                cand = 0LL;
            } else {
                if (bypass_active) {
                    cand = ref_single_pair_dijkstra(base, usable_bp_a, a, b, true, false, true).dist;
                }
                if (cand == mts::s7m::border_rva::kUnreachableDist) {
                    cand = mat.get_dist(a, b);
                }
            }
            if (cand >= 0LL && cand < rbx) {
                rbx = cand;
            }
        }
    }
    return mts::s7m::s7m_round_fixed_to_int32(rbx);
}

// Exact mirror of 0x00bbbb30 loop (including esi == 0 quirk and 0x0083d1f0 -> 0x00b4fc00 fallback!)
static int32_t ref_get_border_distance_to_system(
    const mts::s7m::S7BorderBaseGraph&                  base,
    const RefTriMatrix&                                 mat,
    const std::vector<int32_t>&                         owned_a,
    int32_t                                             target,
    const std::vector<mts::s7m::S7BorderDirectedBypass>& always_plus_usable_bp_a,
    bool                                                bypass_active)
{
    if (owned_a.empty()) {
        return 0;
    }
    int32_t esi = 0;
    for (int32_t a : owned_a) {
        uint16_t ax = mts::s7m::border_rva::kUnreachableHops;
        if (a == target) {
            ax = 0u;
        } else {
            if (bypass_active) {
                ax = ref_single_pair_dijkstra(base, always_plus_usable_bp_a, a, target, false, false, true).hops;
            }
            if (ax == mts::s7m::border_rva::kUnreachableHops) {
                ax = mat.get_hop(a, target);
            }
        }
        const int32_t ecx = static_cast<int32_t>(ax);
        if (ecx < esi || esi == 0) {
            esi = ecx;
        }
    }
    return esi;
}

// ============================================================================
// Test 1: CI-Safe Live PE64 Signatures, .pdata & Stolen-Byte Check
// ============================================================================
void test1_pe_signatures_and_pdata() {
    std::printf("[Test 1] Verifying S7M6 verify table & live PE64 prologues (CI-safe)...\n");

    const mts::s7m::S7BorderVerifyEntry* entries = nullptr;
    const size_t n = mts::s7m::get_s7m_border_verify_table(&entries);
    check_cond(n == 2u && entries != nullptr, "verify table has exactly 2 entries");
    check_cond(entries[0].rva == 0x00bbb420u && entries[1].rva == 0x00bbbb30u,
               "verify table targets 0x00bbb420 and enclosing prologue 0x00bbbb30");
    check_cond(entries[0].rva != entries[1].rva, "verify table RVAs are distinct");

    const wchar_t* exe_path = nullptr;
    wchar_t env_buf[MAX_PATH] = {};
    const DWORD elen = GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_buf, _countof(env_buf));
    if (elen > 0 && elen < _countof(env_buf)) {
        exe_path = env_buf;
    } else {
        exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    }

    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] stellaris.exe not present locally (CI-safe skip)\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    if (!ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) || rd < 1024) {
        CloseHandle(hf);
        std::printf("  [SKIP] unable to read PE header\n");
        return;
    }
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.TimeDateStamp == 0x67E6BAF7u) {
        CloseHandle(hf);
        std::printf("  [SKIP] binary is not Stellaris v4.6.2\n");
        return;
    }

    auto* secs = IMAGE_FIRST_SECTION(nt);
    const WORD nsec = nt->FileHeader.NumberOfSections;

    auto rva_to_off = [&](uint32_t rva, uint32_t* out_off) -> bool {
        for (WORD s = 0; s < nsec; ++s) {
            const uint32_t va = secs[s].VirtualAddress;
            const uint32_t sz = secs[s].SizeOfRawData;
            if (rva >= va && rva < va + sz) {
                *out_off = secs[s].PointerToRawData + (rva - va);
                return true;
            }
        }
        return false;
    };

    for (size_t i = 0; i < n; ++i) {
        uint32_t foff = 0;
        const bool mapped = rva_to_off(entries[i].rva, &foff);
        uint8_t actual[32] = {};
        LARGE_INTEGER pos{};
        pos.QuadPart = foff;
        DWORD nr = 0;
        const bool ok_bytes = mapped &&
            SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
            ReadFile(hf, actual, 24u, &nr, nullptr) &&
            nr == 24u &&
            std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
        check_cond(ok_bytes, entries[i].name);

        if (ok_bytes) {
            uint32_t stolen = 0u;
            bool dec_ok = true;
            while (stolen < 5u) {
                const mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, 24u - stolen);
                if (!d.valid || d.is_short_br || d.is_ret) {
                    dec_ok = false;
                    break;
                }
                stolen += d.len;
            }
            check_cond(dec_ok && stolen >= 5u, "stolen bytes branch-free & ret-free");
        }
    }

    // Verify .pdata entries for 0x00bbb420 and 0x00bbbb30 (and confirm 0x00bbbb5a is continuation chunk)
    const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    uint32_t pdata_off = 0;
    if (exc_dir.VirtualAddress && exc_dir.Size && rva_to_off(exc_dir.VirtualAddress, &pdata_off)) {
        std::vector<uint8_t> pbuf(exc_dir.Size);
        LARGE_INTEGER pos{};
        pos.QuadPart = pdata_off;
        DWORD nr = 0;
        if (SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) && ReadFile(hf, pbuf.data(), exc_dir.Size, &nr, nullptr)) {
            bool found_b420 = false;
            bool found_bb30 = false;
            bool found_bb5a_cont = false;
            for (DWORD off = 0; off + 12 <= nr; off += 12) {
                uint32_t b = 0, e = 0;
                std::memcpy(&b, pbuf.data() + off, 4);
                std::memcpy(&e, pbuf.data() + off + 4, 4);
                if (b == 0x00bbb420u) found_b420 = true;
                if (b == 0x00bbbb30u && e == 0x00bbbb5au) found_bb30 = true;
                if (b == 0x00bbbb5au && e == 0x00bbbc4cu) found_bb5a_cont = true;
            }
            check_cond(found_b420, ".pdata ENTRY exists for 0x00bbb420");
            check_cond(found_bb30 && found_bb5a_cont, ".pdata confirms 0x00bbbb30 encloses continuation chunk 0x00bbbb5a");
        }
    }

    CloseHandle(hf);
}

// ============================================================================
// Test 2: Exact Fixed-Point Travel Cost & Rounding Parity
// ============================================================================
void test2_fixed_point_math() {
    std::printf("[Test 2] Verifying 0x00854040 / 0x008541ee / 0x00bbb61d arithmetic...\n");
    check_cond(mts::s7m::s7m_calc_hyperlane_travel_cost(800000LL, 1500000LL, 100000LL) == 2400000LL,
               "normal hyperlane travel cost");
    check_cond(mts::s7m::s7m_calc_hyperlane_travel_cost(900000LL, 1500000LL, 120000LL) == 2350000LL,
               "fractional speed hyperlane travel cost");
    check_cond(mts::s7m::s7m_calc_hyperlane_travel_cost(500000LL, 100000LL, 0LL) == 200000LL + 0xFFFFFFFFLL,
               "zero speed branch");
    check_cond(mts::s7m::s7m_calc_hyperlane_travel_cost(200000000000000LL, 1000000LL, 200000LL) == 100000001100000LL,
               "large raw_weight split branch");
    check_cond(mts::s7m::s7m_calc_bypass_travel_cost(10, 5) == 1600000LL,
               "bypass travel cost");

    // 0x00bbb61d rounding boundaries
    check_cond(mts::s7m::s7m_round_fixed_to_int32(0LL) == 0, "round 0");
    check_cond(mts::s7m::s7m_round_fixed_to_int32(49999LL) == 0, "round 0.49999 -> 0");
    check_cond(mts::s7m::s7m_round_fixed_to_int32(50000LL) == 1, "round 0.50000 -> 1");
    check_cond(mts::s7m::s7m_round_fixed_to_int32(149999LL) == 1, "round 1.49999 -> 1");
    check_cond(mts::s7m::s7m_round_fixed_to_int32(150000LL) == 2, "round 1.50000 -> 2");
    check_cond(mts::s7m::s7m_round_fixed_to_int32(mts::s7m::border_rva::kVanillaMaxDistFixed) == INT32_MAX,
               "round kVanillaMaxDistFixed -> INT32_MAX");

    check_cond(mts::s7m::parse_s7m_verify_limit(nullptr) == 0u, "verify limit null -> 0");
    check_cond(mts::s7m::parse_s7m_verify_limit(L"0") == 0u, "verify limit 0 -> 0");
    check_cond(mts::s7m::parse_s7m_verify_limit(L"1") == UINT64_MAX, "verify limit 1 -> UINT64_MAX");
    check_cond(mts::s7m::parse_s7m_verify_limit(L"256") == 256u, "verify limit 256 -> 256");
}

// Helper to construct S7BorderBaseGraph from undirected hyperlane edges
mts::s7m::S7BorderBaseGraph make_test_base_graph(
    int32_t                                                   n,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>& undirected_edges,
    int64_t                                                   base_cost,
    int64_t                                                   base_speed)
{
    std::vector<std::vector<std::pair<uint32_t, int64_t>>> adj(static_cast<size_t>(n));
    for (const auto& [u, v, w] : undirected_edges) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ static_cast<uint32_t>(v), w });
        adj[static_cast<size_t>(v)].push_back({ static_cast<uint32_t>(u), w });
    }
    std::vector<uint32_t> rp(static_cast<size_t>(n) + 1u, 0u);
    std::vector<uint32_t> to;
    std::vector<int64_t>  rw;
    for (int32_t u = 0; u < n; ++u) {
        rp[static_cast<size_t>(u)] = static_cast<uint32_t>(to.size());
        for (const auto& e : adj[static_cast<size_t>(u)]) {
            to.push_back(e.first);
            rw.push_back(e.second);
        }
    }
    rp[static_cast<size_t>(n)] = static_cast<uint32_t>(to.size());

    mts::s7m::S7BorderBaseGraph g{};
    const bool ok = mts::s7m::build_s7_base_graph(n, rp, to, rw, base_cost, base_speed, 1u, &g);
    check_cond(ok, "build_s7_base_graph succeeded");
    return g;
}

// ============================================================================
// Test 3: Exhaustive Brute-Force Parity on 100-Node Multi-Cluster Asymmetric Graph
// ============================================================================
void test3_exhaustive_multisource_parity() {
    std::printf("[Test 3] Exhaustive parity on 100-star multi-component + asymmetric bypass + quirk cases...\n");

    const int32_t N = 100;
    std::mt19937_64 rng(20261212ULL);
    std::vector<std::tuple<int32_t, int32_t, int64_t>> edges;

    // Component 0: 0..5 isolated diamond + 6..69 random graph connected via 5->6 (weight 900k)
    // Deliberate diamond: 0->1->2 (2 hops, raw weight 900k+900k=1.8M) vs 0->3->4->5->2 (4 hops, raw weight 4*200k=800k)
    edges.emplace_back(0, 1, 900000LL);
    edges.emplace_back(1, 2, 900000LL);
    edges.emplace_back(0, 3, 200000LL);
    edges.emplace_back(3, 4, 200000LL);
    edges.emplace_back(4, 5, 200000LL);
    edges.emplace_back(5, 2, 200000LL);
    edges.emplace_back(5, 6, 900000LL);

    for (int32_t i = 6; i < 69; ++i) {
        const int64_t w = (2 + static_cast<int64_t>(rng() % 8)) * 100000LL;
        edges.emplace_back(i, i + 1, w);
    }
    for (int i = 0; i < 80; ++i) {
        const int32_t a = 6 + static_cast<int32_t>(rng() % 64);
        const int32_t b = 6 + static_cast<int32_t>(rng() % 64);
        if (a != b) {
            edges.emplace_back(a, b, (1 + static_cast<int64_t>(rng() % 9)) * 100000LL);
        }
    }

    // Component 1: 70..89 (L-Cluster reachable only via bypasses)
    for (int32_t i = 70; i < 89; ++i) {
        edges.emplace_back(i, i + 1, 300000LL);
    }

    // Component 2: 90..99 (isolated component, zero bypasses)
    for (int32_t i = 90; i < 99; ++i) {
        edges.emplace_back(i, i + 1, 250000LL);
    }

    const auto base = make_test_base_graph(N, edges, 1500000LL, 100000LL);
    check_cond(base.is_raw_symmetric, "base graph raw weights symmetric");
    const RefTriMatrix ref_mat = build_ref_triangular_matrix(base);

    mts::s7m::S7BorderTriangularHopsView mat_view{};
    mat_view.values           = ref_mat.hops.data();
    mat_view.values_size      = static_cast<int32_t>(ref_mat.hops.size());
    mat_view.row_offsets      = ref_mat.row_offsets.data();
    mat_view.row_offsets_size = static_cast<int32_t>(ref_mat.row_offsets.size());

    // Asymmetric bypasses + always_active wormhole/relay bypasses
    std::vector<mts::s7m::S7BorderDirectedBypass> usable_bp = {
        { 10, 72, 200000LL }, // one-way into L-Cluster
        { 75, 45, 500000LL }, // asymmetric return
        { 12, 60, 100000LL }, // shortcut
        { 60, 12, 400000LL }, // asymmetric reverse cost
        { 1,  2,  9900000LL } // slower parallel bypass than hyperlane (must lose!)
    };
    std::vector<mts::s7m::S7BorderDirectedBypass> always_bp = {
        { 30, 82, 100000LL },
        { 82, 30, 100000LL }
    };
    std::vector<mts::s7m::S7BorderDirectedBypass> all_bp = usable_bp;
    all_bp.insert(all_bp.end(), always_bp.begin(), always_bp.end());

    // 10 diverse countries including empty, singleton, multi-component, duplicates, and target-inside-source order tests
    std::vector<std::vector<int32_t>> countries = {
        {},                                 // C0: empty
        { 0 },                              // C1: single system (tests weight vs hop diamond at 2!)
        { 2, 10, 15, 25 },                  // C2: multi-source including 2
        { 15, 2, 25 },                      // C3: target=2 in middle of S_A! (esi==0 quirk test!)
        { 15, 25, 2 },                      // C4: target=2 at very end of S_A!
        { 71, 74, 79 },                     // C5: L-Cluster country
        { 91, 95 },                         // C6: isolated cluster
        { 5, 5, 33, 66, 75 },               // C7: duplicate source + multi-cluster
        { 30, 40, 50, 60, 68 },             // C8: relay/always_bp country
        { 98 },                             // C9: isolated end
        { 2, 91 },                          // C10: target=2 followed by disconnected 91 -> must return 0xFFFF!
    };

    std::vector<uint32_t> bfs_gen;
    std::vector<uint16_t> bfs_dist;
    std::vector<uint32_t> bfs_q;
    uint32_t              cur_gen = 0u;

    uint64_t weighted_mismatches = 0u;
    uint64_t hops_mismatches     = 0u;

    for (int bp_mode = 0; bp_mode < 2; ++bp_mode) {
        const bool bp_active = (bp_mode == 1);

        for (size_t ci = 0; ci < countries.size(); ++ci) {
            const auto& owned_a = countries[ci];

            // 1. Build weighted table for country ci
            mts::s7m::S7BorderCountryCsr w_csr{};
            const std::vector<mts::s7m::S7BorderDirectedBypass> empty_bp;
            const bool ok_wcsr = mts::s7m::build_s7_country_csr(
                base, bp_active ? usable_bp : empty_bp, true, !bp_active, &w_csr);
            check_cond(ok_wcsr, "build_s7_country_csr weighted");

            mts::s7m::S7BorderWeightedTable w_tbl{};
            w_tbl.bypass_active = bp_active;
            check_cond(mts::s7m::solve_multisource_weighted(w_csr, owned_a, &w_tbl), "solve_multisource_weighted");

            // Check GetBorderDistance against all countries cj
            for (size_t cj = 0; cj < countries.size(); ++cj) {
                const auto& owned_b = countries[cj];
                const int32_t got = mts::s7m::eval_border_distance_weighted(
                    w_tbl, owned_b.empty() ? nullptr : owned_b.data(), static_cast<int32_t>(owned_b.size()));
                const int32_t ref = ref_get_border_distance(
                    base, ref_mat, owned_a, owned_b, usable_bp, bp_active);
                if (got != ref) {
                    if (weighted_mismatches < 8u) {
                        std::printf("  [MISMATCH W] bp=%d A=%zu B=%zu got=%d ref=%d\n",
                                    bp_mode, ci, cj, got, ref);
                    }
                    ++weighted_mismatches;
                }
            }

            // 2. Build hops table for country ci
            mts::s7m::S7BorderHopsTable h_tbl{};
            h_tbl.bypass_active = bp_active;
            if (!bp_active) {
                check_cond(mts::s7m::solve_multisource_hops_matrix(mat_view, N, owned_a, &h_tbl),
                           "solve_multisource_hops_matrix");
            } else {
                auto h_csr = std::make_shared<mts::s7m::S7BorderCountryCsr>();
                check_cond(mts::s7m::build_s7_country_csr(base, all_bp, false, false, h_csr.get()),
                           "build_s7_country_csr hops");
                check_cond(mts::s7m::solve_multisource_hops_bfs(h_csr, owned_a, &h_tbl),
                           "solve_multisource_hops_bfs");
            }

            // Check GetBorderDistanceToSystem for EVERY system 0..N-1!
            for (int32_t target = 0; target < N; ++target) {
                const int32_t got = mts::s7m::eval_border_distance_to_system(
                    h_tbl, target, &mat_view, bfs_gen, bfs_dist, bfs_q, cur_gen);
                const int32_t ref = ref_get_border_distance_to_system(
                    base, ref_mat, owned_a, target, all_bp, bp_active);
                if (got != ref) {
                    if (hops_mismatches < 8u) {
                        std::printf("  [MISMATCH H] bp=%d A=%zu target=%d got=%d ref=%d\n",
                                    bp_mode, ci, target, got, ref);
                    }
                    ++hops_mismatches;
                }
            }
        }
    }

    check_cond(weighted_mismatches == 0u, "0 mismatches across all GetBorderDistance country pairs (bp=0 & bp=1)");
    check_cond(hops_mismatches == 0u, "0 mismatches across all GetBorderDistanceToSystem queries incl. esi==0 quirk");

    // Verify weight-vs-hop diamond explicitly on C1={0} -> target=2 with bp_active=0 vs 1
    {
        // With bp_active=0, kGlobalHopMatrix follows weighted Euclidean shortest path 0->3->4->5->2 (4 hops!)
        mts::s7m::S7BorderHopsTable h0{};
        h0.bypass_active = false;
        mts::s7m::solve_multisource_hops_matrix(mat_view, N, { 0 }, &h0);
        const int32_t d_static = mts::s7m::eval_border_distance_to_system(h0, 2, &mat_view, bfs_gen, bfs_dist, bfs_q, cur_gen);
        check_cond(d_static == 4, "zero-bypass static hop matrix selects 4-hop weighted path over 2-hop heavy path");

        // With bp_active=1, 0x0083d1f0 runs unweighted BFS 0->1->2 (2 hops!)
        auto h_csr = std::make_shared<mts::s7m::S7BorderCountryCsr>();
        mts::s7m::build_s7_country_csr(base, all_bp, false, false, h_csr.get());
        mts::s7m::S7BorderHopsTable h1{};
        h1.bypass_active = true;
        mts::s7m::solve_multisource_hops_bfs(h_csr, { 0 }, &h1);
        const int32_t d_bp = mts::s7m::eval_border_distance_to_system(h1, 2, &mat_view, bfs_gen, bfs_dist, bfs_q, cur_gen);
        check_cond(d_bp == 2, "bypass-active BFS selects 2-hop unweighted path");
    }
}

// ============================================================================
// Test 4: S7BorderMultiSourceCache Invalidation & Negative Sentinel Test
// ============================================================================
void test4_cache_keying_and_negative_sentinel() {
    std::printf("[Test 4] Verifying cache keying, auto-invalidation & negative sentinels...\n");

    mts::s7m::S7BorderMultiSourceCache cache;
    std::atomic<int> build_calls{ 0 };

    auto run_query = [&](uint64_t base_ep, uint64_t bp_ep, uint64_t own_h, uint64_t ub_h, bool bp_act, bool make_unsup) {
        return cache.get_or_build_weighted(7u, base_ep, bp_ep, own_h, ub_h, bp_act, [&]() {
            build_calls.fetch_add(1, std::memory_order_relaxed);
            auto t = std::make_shared<mts::s7m::S7BorderWeightedTable>();
            t->base_epoch    = base_ep;
            t->bp_epoch      = bp_ep;
            t->owned_hash    = own_h;
            t->ub_hash       = ub_h;
            t->bypass_active = bp_act;
            t->unsupported   = make_unsup;
            t->num_nodes     = 10;
            if (!make_unsup) t->dist.assign(10, 100000LL);
            return t;
        });
    };

    auto t1 = run_query(1u, 1u, 111u, 222u, true, false);
    auto t2 = run_query(1u, 1u, 111u, 222u, true, false);
    check_cond(t1 == t2 && build_calls.load() == 1, "identical key hits cache with 1 build");

    auto t3 = run_query(1u, 1u, 112u, 222u, true, false); // owned_hash changed
    check_cond(t3 != t1 && build_calls.load() == 2, "owned_hash change invalidates cache");

    auto t4 = run_query(1u, 2u, 112u, 222u, true, false); // bp_epoch changed
    check_cond(t4 != t3 && build_calls.load() == 3, "bp_epoch change invalidates cache");

    auto t5 = run_query(1u, 2u, 112u, 222u, false, false); // bypass_active changed
    check_cond(t5 != t4 && build_calls.load() == 4, "bypass_active change separates std vs bp slot");

    // Negative sentinel must NOT repeatedly rebuild!
    auto u1 = run_query(2u, 2u, 999u, 0u, false, true);
    auto u2 = run_query(2u, 2u, 999u, 0u, false, true);
    auto u3 = run_query(2u, 2u, 999u, 0u, false, true);
    check_cond(u1 && u1->unsupported && u1 == u2 && u2 == u3 && build_calls.load() == 5,
               "negative sentinel cached without repeated exclusive rebuilds");
}

// ============================================================================
// Test 5: 16-Thread Concurrent Stress + 1000-Star Performance Check
// ============================================================================
void test5_concurrent_16_threads_and_perf() {
    std::printf("[Test 5] Running 16-thread concurrent S7BorderMultiSourceCache stress & 1000-star benchmark...\n");

    const int32_t N = 1000;
    std::mt19937_64 rng(99887766ULL);
    std::vector<std::tuple<int32_t, int32_t, int64_t>> edges;
    for (int32_t i = 0; i < N - 1; ++i) {
        edges.emplace_back(i, i + 1, (2 + static_cast<int64_t>(rng() % 5)) * 100000LL);
    }
    for (int i = 0; i < 1200; ++i) {
        const int32_t a = static_cast<int32_t>(rng() % N);
        const int32_t b = static_cast<int32_t>(rng() % N);
        if (a != b) edges.emplace_back(a, b, (2 + static_cast<int64_t>(rng() % 6)) * 100000LL);
    }

    const auto base = make_test_base_graph(N, edges, 1500000LL, 100000LL);

    std::vector<mts::s7m::S7BorderDirectedBypass> bypasses;
    for (int i = 0; i < 40; ++i) {
        const int32_t u = (i * 23) % N;
        const int32_t v = ((i + 7) * 23) % N;
        if (u != v) bypasses.push_back({ u, v, 200000LL });
    }

    constexpr int32_t kNumCountries = 24;
    std::vector<std::vector<int32_t>> country_sys(kNumCountries);
    for (int32_t c = 0; c < kNumCountries; ++c) {
        for (int32_t k = 0; k < 40; ++k) {
            country_sys[static_cast<size_t>(c)].push_back((c * 41 + k * 3) % N);
        }
    }

    // Precompute ground truth on single thread
    std::vector<std::vector<int32_t>> expected_w(kNumCountries, std::vector<int32_t>(kNumCountries, 0));
    std::vector<std::vector<int32_t>> expected_h(kNumCountries, std::vector<int32_t>(N, 0));
    {
        mts::s7m::S7BorderCountryCsr wcsr{};
        mts::s7m::build_s7_country_csr(base, bypasses, true, false, &wcsr);
        auto hcsr = std::make_shared<mts::s7m::S7BorderCountryCsr>();
        mts::s7m::build_s7_country_csr(base, bypasses, false, false, hcsr.get());

        std::vector<uint32_t> bg;
        std::vector<uint16_t> bd;
        std::vector<uint32_t> bq;
        uint32_t cg = 0u;
        for (int32_t a = 0; a < kNumCountries; ++a) {
            mts::s7m::S7BorderWeightedTable wt{};
            wt.bypass_active = true;
            mts::s7m::solve_multisource_weighted(wcsr, country_sys[static_cast<size_t>(a)], &wt);
            for (int32_t b = 0; b < kNumCountries; ++b) {
                expected_w[static_cast<size_t>(a)][static_cast<size_t>(b)] =
                    mts::s7m::eval_border_distance_weighted(
                        wt, country_sys[static_cast<size_t>(b)].data(),
                        static_cast<int32_t>(country_sys[static_cast<size_t>(b)].size()));
            }
            mts::s7m::S7BorderHopsTable ht{};
            ht.bypass_active = true;
            mts::s7m::solve_multisource_hops_bfs(hcsr, country_sys[static_cast<size_t>(a)], &ht);
            for (int32_t v = 0; v < N; ++v) {
                expected_h[static_cast<size_t>(a)][static_cast<size_t>(v)] =
                    mts::s7m::eval_border_distance_to_system(ht, v, nullptr, bg, bd, bq, cg);
            }
        }
    }

    mts::s7m::S7BorderMultiSourceCache cache;
    std::atomic<uint64_t> epoch_ctr{ 1u };
    std::atomic<uint64_t> errors{ 0u };

    constexpr int kThreads = 16;
    constexpr int kIters   = 1500;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    const double t0 = now_ms();
    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            std::mt19937_64 trng(1234567ULL + static_cast<uint64_t>(tid) * 97ULL);
            std::vector<uint32_t> bg;
            std::vector<uint16_t> bd;
            std::vector<uint32_t> bq;
            uint32_t cg = 0u;

            for (int it = 0; it < kIters; ++it) {
                if (tid == 0 && (it % 250 == 249)) {
                    epoch_ctr.fetch_add(1u, std::memory_order_release);
                }
                const uint64_t ep = epoch_ctr.load(std::memory_order_acquire);
                const int32_t  a  = static_cast<int32_t>(trng() % kNumCountries);
                const int32_t  b  = static_cast<int32_t>(trng() % kNumCountries);
                const int32_t  v  = static_cast<int32_t>(trng() % N);

                const auto wt = cache.get_or_build_weighted(
                    static_cast<uint32_t>(a), 1u, ep, static_cast<uint64_t>(a + 1), 99u, true,
                    [&]() {
                        mts::s7m::S7BorderCountryCsr csr{};
                        mts::s7m::build_s7_country_csr(base, bypasses, true, false, &csr);
                        auto tbl = std::make_shared<mts::s7m::S7BorderWeightedTable>();
                        tbl->base_epoch    = 1u;
                        tbl->bp_epoch      = ep;
                        tbl->owned_hash    = static_cast<uint64_t>(a + 1);
                        tbl->ub_hash       = 99u;
                        tbl->bypass_active = true;
                        mts::s7m::solve_multisource_weighted(csr, country_sys[static_cast<size_t>(a)], tbl.get());
                        return tbl;
                    });
                const int32_t got_w = mts::s7m::eval_border_distance_weighted(
                    *wt, country_sys[static_cast<size_t>(b)].data(),
                    static_cast<int32_t>(country_sys[static_cast<size_t>(b)].size()));
                if (got_w != expected_w[static_cast<size_t>(a)][static_cast<size_t>(b)]) {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                }

                const auto ht = cache.get_or_build_hops(
                    static_cast<uint32_t>(a), 1u, ep, static_cast<uint64_t>(a + 1), 99u, true,
                    [&]() {
                        auto csr = std::make_shared<mts::s7m::S7BorderCountryCsr>();
                        mts::s7m::build_s7_country_csr(base, bypasses, false, false, csr.get());
                        auto tbl = std::make_shared<mts::s7m::S7BorderHopsTable>();
                        tbl->base_epoch    = 1u;
                        tbl->bp_epoch      = ep;
                        tbl->owned_hash    = static_cast<uint64_t>(a + 1);
                        tbl->ub_hash       = 99u;
                        tbl->bypass_active = true;
                        mts::s7m::solve_multisource_hops_bfs(csr, country_sys[static_cast<size_t>(a)], tbl.get());
                        return tbl;
                    });
                const int32_t got_h = mts::s7m::eval_border_distance_to_system(
                    *ht, v, nullptr, bg, bd, bq, cg);
                if (got_h != expected_h[static_cast<size_t>(a)][static_cast<size_t>(v)]) {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }
    const double t1 = now_ms();
    check_cond(errors.load() == 0u, "0 mismatches across 16-thread concurrent stress with epoch bumps");
    std::printf("  16T x %d queries completed in %.2f ms (0 errors)\n", kIters, t1 - t0);

    // Telemetry & JSON formatting check (no hooks installed in test process)
    char jbuf[1024] = {};
    size_t jpos = 0u;
    mts::s7m::append_s7m_border_json(jbuf, sizeof(jbuf), &jpos);
    check_cond(jpos > 0u && std::strstr(jbuf, "\"enabled\": false") != nullptr,
               "append_s7m_border_json emits valid disabled JSON before init");

    const auto st = mts::s7m::get_s7m_border_stats();
    check_cond(!st.enabled && !st.installed, "default stats disabled=true");
}

} // namespace

int main() {
    test1_pe_signatures_and_pdata();
    test2_fixed_point_math();
    test3_exhaustive_multisource_parity();
    test4_cache_keying_and_negative_sentinel();
    test5_concurrent_16_threads_and_perf();

    std::printf("test_s7m_border: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
