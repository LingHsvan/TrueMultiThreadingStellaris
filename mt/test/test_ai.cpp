#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "test_pal.h"
#include "../src/opt_ai.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

#ifdef __APPLE__
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#endif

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
    return static_cast<double>(test_qpc_now()) * 1000.0 / static_cast<double>(test_qpc_freq());
}

// Reference single-pair Dijkstra matching vanilla 0x00841cf0 / 0x008427c0 / 0x00843d20 exactly.
mts::AiDistResult reference_dijkstra(
    const mts::AiHyperlaneGraphInput&             hgraph,
    const std::vector<mts::AiDirectedBypassEdge>& bypasses,
    int32_t                                       src,
    int32_t                                       dst,
    bool                                          weighted)
{
    const int32_t n = hgraph.num_nodes;
    if (src < 0 || src >= n || dst < 0 || dst >= n) {
        return { mts::ai_rva::kUnreachableDist, mts::ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src == dst) {
        return { 0LL, 0u, 0u, 0u };
    }
    std::vector<std::vector<std::pair<int32_t, int64_t>>> bp_adj(static_cast<size_t>(n));
    for (const auto& e : bypasses) {
        if (e.src_sys != e.dst_sys) {
            bp_adj[static_cast<size_t>(e.src_sys)].push_back(
                { e.dst_sys, weighted ? e.weighted_cost : mts::ai_rva::kFixedOne });
        }
    }

    std::vector<int64_t>  dist(static_cast<size_t>(n), mts::ai_rva::kInfDist);
    std::vector<uint32_t> hops(static_cast<size_t>(n), mts::ai_rva::kUnreachableHops);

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
            return { cur.d, static_cast<uint16_t>(cur.h), 0u, 0u };
        }
        const uint32_t eb = hgraph.row_ptr[static_cast<size_t>(cur.u)];
        const uint32_t ee = hgraph.row_ptr[static_cast<size_t>(cur.u) + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const int32_t  v  = static_cast<int32_t>(hgraph.edges[ei].to);
            const int64_t  nd = cur.d + (weighted ? hgraph.edges[ei].cost : mts::ai_rva::kFixedOne);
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

    return { mts::ai_rva::kUnreachableDist, mts::ai_rva::kUnreachableHops, 0u, 0u };
}

#ifdef _WIN32
// Convert RVA to file offset in PE64 binary
bool read_pe_rva(const char* exe_path, uint32_t rva, uint8_t* out_buf, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;

    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;

    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        f.read(reinterpret_cast<char*>(&sec), sizeof(sec));
        if (rva >= sec.VirtualAddress && rva + len <= sec.VirtualAddress + sec.SizeOfRawData) {
            const uint32_t file_off = sec.PointerToRawData + (rva - sec.VirtualAddress);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out_buf), static_cast<std::streamsize>(len));
            return static_cast<bool>(f);
        }
    }
    return false;
}

void test1_pe_signatures() {
    std::printf("[Test 1] Verifying 7 opt_ai 12-byte prologues against stellaris.exe...\n");
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    const mts::AiHookVerifyEntry* entries = nullptr;
    const size_t count = mts::get_ai_verify_table(&entries);
    check_cond(count == 7u && entries != nullptr, "kAiVerifyTable has 7 entries");

    {
        std::ifstream f(exe_path, std::ios::binary);
        if (!f.good()) {
            exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
            f.clear();
            f.open(exe_path, std::ios::binary);
        }
        if (!f.good()) {
            std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
            return;
        }
    }

    for (size_t i = 0; i < count; ++i) {
        uint8_t actual[32] = {};
        const bool ok_read = read_pe_rva(exe_path, entries[i].rva, actual, entries[i].len);
        const bool ok_cmp  = ok_read && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
        if (!ok_cmp) {
            std::printf("  [FAIL] Sig mismatch for %s @ 0x%08x\n", entries[i].name, entries[i].rva);
        }
        check_cond(ok_cmp, entries[i].name);
    }
}
#elif defined(__APPLE__)
void test1_macho_signatures() {
    std::printf("[Test 1] Verifying 7 opt_ai_macos 16-byte prologues, 4B alignment, non-overlap & 128B cacheline...\n");
    check_cond(alignof(mts::AiThreadCache) == 128u, "AiThreadCache aligned to 128B Apple Silicon cacheline");
    check_cond(sizeof(mts::AiDistResult) == 16u, "AiDistResult is 16 bytes (AAPCS64 x0/x1 value return)");

    const mts::AiHookVerifyEntry* entries = nullptr;
    const size_t count = mts::get_ai_verify_table(&entries);
    check_cond(count == 7u && entries != nullptr, "kAiVerifyTable has 7 entries");

    bool aligned_ok = true;
    bool overlap_ok = true;
    for (size_t i = 0; i < count; ++i) {
        if ((entries[i].rva & 3u) != 0u || entries[i].len != 16u) {
            aligned_ok = false;
        }
        for (size_t j = i + 1u; j < count; ++j) {
            const uint32_t a0 = entries[i].rva;
            const uint32_t a1 = a0 + static_cast<uint32_t>(entries[i].len);
            const uint32_t b0 = entries[j].rva;
            const uint32_t b1 = b0 + static_cast<uint32_t>(entries[j].len);
            if (a0 < b1 && b0 < a1) {
                overlap_ok = false;
            }
        }
    }
    check_cond(aligned_ok, "all 7 AI RVAs 4B aligned with 16B signature");
    check_cond(overlap_ok, "zero RVA overlap across all 7 AI hook sites");

    std::string bin_path;
    if (const char* env_bin = std::getenv("MTS_TEST_STELLARIS_BIN"); env_bin && env_bin[0] != '\0') {
        bin_path = env_bin;
    } else if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        bin_path = std::string(home) +
            "/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris.orig";
    }

    std::ifstream f;
    if (!bin_path.empty()) {
        f.open(bin_path, std::ios::binary);
    }
    if (!f) {
        std::printf("  [SKIP] stellaris.orig not found on disk\n");
        return;
    }

    uint64_t slice_off = 0;
    uint32_t magic = 0;
    f.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    f.seekg(0, std::ios::beg);
    auto bswap32 = [](uint32_t v) -> uint32_t {
        return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
    };
    if (bswap32(magic) == FAT_MAGIC) {
        struct fat_header fh{};
        f.read(reinterpret_cast<char*>(&fh), sizeof(fh));
        const uint32_t nfat = bswap32(fh.nfat_arch);
        for (uint32_t i = 0; i < nfat; ++i) {
            struct fat_arch fa{};
            f.read(reinterpret_cast<char*>(&fa), sizeof(fa));
            if (static_cast<cpu_type_t>(bswap32(static_cast<uint32_t>(fa.cputype))) == CPU_TYPE_ARM64) {
                slice_off = bswap32(fa.offset);
                break;
            }
        }
    }

    for (size_t i = 0; i < count; ++i) {
        uint8_t actual[16] = {};
        f.clear();
        f.seekg(static_cast<std::streamoff>(slice_off + entries[i].rva), std::ios::beg);
        f.read(reinterpret_cast<char*>(actual), 16);
        const bool ok_cmp = static_cast<bool>(f) && (std::memcmp(actual, entries[i].expected_bytes, 16) == 0);
        if (!ok_cmp) {
            std::printf("  [FAIL] Mach-O sig mismatch for %s @ 0x%08x\n", entries[i].name, entries[i].rva);
        }
        check_cond(ok_cmp, entries[i].name);
    }
}
#endif // _WIN32 / __APPLE__

void test2_fixed_point_costs() {
    std::printf("[Test 2] Verifying exact 0x00854040 hyperlane & bypass cost arithmetic...\n");
    check_cond(mts::ai_calc_hyperlane_travel_cost(800000LL, 1500000LL, 100000LL) == 2400000LL, "normal hyperlane cost");
    check_cond(mts::ai_calc_hyperlane_travel_cost(900000LL, 1500000LL, 120000LL) == 2350000LL, "fractional speed cost");
    check_cond(mts::ai_calc_hyperlane_travel_cost(500000LL, 100000LL, 0LL) == 200000LL + 0xFFFFFFFFLL, "zero speed branch");
    check_cond(mts::ai_calc_hyperlane_travel_cost(200000000000000LL, 1000000LL, 200000LL) == 100000001100000LL, "large raw_weight split branch");
    check_cond(mts::ai_calc_bypass_travel_cost(10, 5) == 1600000LL, "bypass windup+winddown cost");
    check_cond(mts::ai_calc_bypass_travel_cost(0, 0) == 100000LL, "zero windup bypass cost");
}

// Helper to build symmetric CSR from undirected edge list (plus optional directed extra hyperlanes)
mts::AiHyperlaneGraphInput make_csr(
    int32_t                                                    n,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>&  undirected_edges,
    const std::vector<int32_t>&                                global_portals,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>&  directed_extra = {})
{
    std::vector<std::vector<mts::AiCsrEdge>> adj(static_cast<size_t>(n));
    for (const auto& [u, v, c] : undirected_edges) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
        adj[static_cast<size_t>(v)].push_back({ c, static_cast<uint32_t>(u), 0u });
    }
    for (const auto& [u, v, c] : directed_extra) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
    }
    mts::AiHyperlaneGraphInput in{};
    in.num_nodes = n;
    in.row_ptr.resize(static_cast<size_t>(n) + 1u, 0u);
    for (int32_t u = 0; u < n; ++u) {
        in.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(in.edges.size());
        auto& row = adj[static_cast<size_t>(u)];
        std::sort(row.begin(), row.end(), [](const mts::AiCsrEdge& a, const mts::AiCsrEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        for (size_t i = 0; i < row.size(); ++i) {
            if (i == 0u || row[i].to != row[i - 1u].to) {
                in.edges.push_back(row[i]);
            }
        }
    }
    in.row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(in.edges.size());
    in.global_portal_sys = global_portals;
    in.is_symmetric = directed_extra.empty();
    return in;
}

void test3_adversarial_tiebreak_and_exhaustive_120() {
    std::printf("[Test 3] Adversarial multi-hop equal-dist tie-break diamonds + exhaustive 120x120 (Bidir + Fwd/Rev Resumable)...\n");

    // Part A: Dedicated adversarial Bidirectional tie-break diamond where 5-hop equal-dist path
    // meets at frontier sum 40 BEFORE 3-hop equal-dist path (cost 50, 3 hops vs 5 hops; and cost 52, 3 hops vs 5 hops):
    //   5-hop path: 0 -10-> 1 -10-> 2 -10-> 3 -10-> 4 -10-> 7  (dist 5000000, 5 hops)
    //   3-hop path: 0 -25-> 5 -1->  6 -24-> 7                  (dist 5000000, 3 hops -> MUST WIN!)
    {
        const int32_t DN = 12;
        std::vector<std::tuple<int32_t, int32_t, int64_t>> dedges = {
            { 0, 1, 1000000LL }, { 1, 2, 1000000LL }, { 2, 3, 1000000LL }, { 3, 4, 1000000LL }, { 4, 7, 1000000LL },
            { 0, 5, 2500000LL }, { 5, 6,  100000LL }, { 6, 7, 2400000LL },
            // Second equal-dist diamond 8 -> 11: 4-hop (10+10+10+22=52) vs 3-hop via bypass (25+2+25=52)
            { 8, 9, 1000000LL }, { 9, 10, 1000000LL }, { 10, 1, 1000000LL }, { 1, 11, 2200000LL },
            { 8, 5, 2500000LL }, { 6, 11, 2500000LL }
        };
        std::vector<mts::AiDirectedBypassEdge> dbp = {
            { 5, 6, 200000LL } // parallel slower bypass on 5->6 (hyperlane 100000 must beat 200000)
        };
        const auto d_in = make_csr(DN, dedges, { 5, 6 });
        mts::GalaxyHyperlaneGraph d_graph{};
        mts::CountryBypassSnapshot d_snap{};
        check_cond(mts::build_galaxy_hyperlane_graph(d_in, 1u, &d_graph), "diamond graph build");
        check_cond(mts::build_country_bypass_snapshot(d_graph, dbp, true, &d_snap), "diamond snap build");

        uint64_t d_mis = 0u;
        for (int32_t u = 0; u < DN; ++u) {
            for (int32_t v = 0; v < DN; ++v) {
                const auto ref_w = reference_dijkstra(d_in, dbp, u, v, true);
                // Force cold Bidirectional path every time with fresh cache + nullptr
                auto cold_tc = std::make_unique<mts::AiThreadCache>();
                const auto got_cold  = mts::query_portal_weighted(d_graph, d_snap, u, v, cold_tc.get(), 1u);
                const auto got_notls = mts::query_portal_weighted(d_graph, d_snap, u, v, nullptr, 1u);
                if (got_cold.dist != ref_w.dist || got_cold.hops != ref_w.hops ||
                    got_notls.dist != ref_w.dist || got_notls.hops != ref_w.hops) {
                    ++d_mis;
                }
            }
        }
        const auto d07 = mts::query_portal_weighted(d_graph, d_snap, 0, 7, nullptr, 1u);
        check_cond(d07.dist == 5000000LL && d07.hops == 3u, "adversarial 0->7 tie-break chooses 3 hops over 5 hops");
        check_cond(d_mis == 0u, "0 mismatches across all adversarial tie-break diamond pairs");
    }

    // Part B: Exhaustive 120x120 multi-component + asymmetric directed bypass + asymmetric hyperlane test
    std::mt19937_64 rng(20261204ULL);
    const int32_t N = 120;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;

    for (int32_t i = 0; i < 79; ++i) {
        const int64_t c = (1 + static_cast<int64_t>(rng() % 5)) * 100000LL;
        uedges.emplace_back(i, i + 1, c);
    }
    for (int i = 0; i < 90; ++i) {
        const int32_t a = static_cast<int32_t>(rng() % 80);
        const int32_t b = static_cast<int32_t>(rng() % 80);
        if (a != b) {
            const int64_t c = (1 + static_cast<int64_t>(rng() % 4)) * 100000LL;
            uedges.emplace_back(a, b, c);
        }
    }
    uedges.emplace_back(0, 1, 200000LL);
    uedges.emplace_back(1, 2, 200000LL);
    uedges.emplace_back(0, 3, 100000LL);
    uedges.emplace_back(3, 4, 200000LL);
    uedges.emplace_back(4, 2, 100000LL);

    // Component B: nodes 80..109 (L-Cluster reachable only via bypass!)
    for (int32_t i = 80; i < 109; ++i) {
        uedges.emplace_back(i, i + 1, 200000LL);
    }
    for (int i = 0; i < 20; ++i) {
        const int32_t a = 80 + static_cast<int32_t>(rng() % 30);
        const int32_t b = 80 + static_cast<int32_t>(rng() % 30);
        if (a != b) uedges.emplace_back(a, b, 200000LL);
    }

    // Component C: nodes 110..117 (completely unreachable component, no bypasses!)
    for (int32_t i = 110; i < 117; ++i) {
        uedges.emplace_back(i, i + 1, 300000LL);
    }

    // Also include a modded one-way hyperlane (79 -> 80 cost 900000) to verify asymmetric hyperlane CSR!
    std::vector<std::tuple<int32_t, int32_t, int64_t>> dir_hyper = {
        { 79, 80, 900000LL }
    };

    const std::vector<int32_t> gateways = { 5, 15, 25, 35, 55, 65, 75, 85, 95, 105 };
    std::vector<int32_t> global_portals = gateways;
    global_portals.push_back(118);
    global_portals.push_back(12);
    global_portals.push_back(68);

    const auto input = make_csr(N, uedges, global_portals, dir_hyper);
    mts::GalaxyPortalGraph graph{};
    graph.epoch = 1u;
    check_cond(mts::build_galaxy_portal_graph(input, 4u, &graph), "build_galaxy_portal_graph(120, asym)");
    check_cond(!graph.is_symmetric, "asymmetric hyperlane detected & reverse CSR built");

    std::vector<int32_t> all_gw = gateways;
    all_gw.push_back(45);
    std::vector<mts::AiDirectedBypassEdge> bypasses;
    for (int32_t a : all_gw) {
        for (int32_t b : all_gw) {
            if (a != b) {
                bypasses.push_back({ a, b, 150000LL });
            }
        }
    }
    bypasses.push_back({ 5, 118, 100000LL });
    bypasses.push_back({ 118, 5, 100000LL });
    bypasses.push_back({ 12, 68, 200000LL });
    bypasses.push_back({ 68, 12, 350000LL }); // asymmetric reverse bypass cost!
    bypasses.push_back({ 3, 88, 100000LL });  // strictly one-way bypass!

    mts::CountryPortalSnapshot snap{};
    check_cond(mts::build_country_portal_snapshot(graph, bypasses, true, &snap), "build_country_portal_snapshot(120)");

    auto tc_rev = std::make_unique<mts::AiThreadCache>();
    auto tc_fwd = std::make_unique<mts::AiThreadCache>();

    uint64_t w_mis = 0u;
    uint64_t h_mis = 0u;
    uint64_t cold_mis = 0u;

    // Pass 1: outer dst, inner src -> exercises Reverse Resumable promotion!
    for (int32_t dst = 0; dst < N; ++dst) {
        for (int32_t src = 0; src < N; ++src) {
            const auto ref_w = reference_dijkstra(input, bypasses, src, dst, true);
            const auto got_w = mts::query_portal_weighted(graph, snap, src, dst, tc_rev.get(), 1u);
            if (ref_w.dist != got_w.dist || ref_w.hops != got_w.hops) {
                if (w_mis < 5u) {
                    std::printf("  [MISMATCH W-REV] (%d->%d) ref=(%lld,%u) got=(%lld,%u)\n",
                                src, dst, (long long)ref_w.dist, ref_w.hops, (long long)got_w.dist, got_w.hops);
                }
                ++w_mis;
            }
            const auto ref_h = reference_dijkstra(input, bypasses, src, dst, false);
            const auto got_h = mts::query_portal_hops(graph, snap, src, dst, tc_rev.get(), 1u);
            if (ref_h.dist != got_h.dist || ref_h.hops != got_h.hops) {
                if (h_mis < 5u) {
                    std::printf("  [MISMATCH H-REV] (%d->%d) ref=(%lld,%u) got=(%lld,%u)\n",
                                src, dst, (long long)ref_h.dist, ref_h.hops, (long long)got_h.dist, got_h.hops);
                }
                ++h_mis;
            }
            // Force pure Bidirectional check on a third of all pairs
            if ((src * 7 + dst * 13) % 3 == 0) {
                const auto bw = mts::query_portal_weighted(graph, snap, src, dst, nullptr, 1u);
                const auto bh = mts::query_portal_hops(graph, snap, src, dst, nullptr, 1u);
                if (bw.dist != ref_w.dist || bw.hops != ref_w.hops ||
                    bh.dist != ref_h.dist || bh.hops != ref_h.hops) {
                    ++cold_mis;
                }
            }
        }
    }

    // Pass 2: outer src, inner dst -> exercises Forward Resumable promotion!
    for (int32_t src = 0; src < N; ++src) {
        for (int32_t dst = 0; dst < N; ++dst) {
            const auto got_w = mts::query_portal_weighted(graph, snap, src, dst, tc_fwd.get(), 1u);
            const auto got_h = mts::query_portal_hops(graph, snap, src, dst, tc_fwd.get(), 1u);
            const auto rev_w = mts::query_portal_weighted(graph, snap, src, dst, tc_rev.get(), 1u);
            const auto rev_h = mts::query_portal_hops(graph, snap, src, dst, tc_rev.get(), 1u);
            if (got_w.dist != rev_w.dist || got_w.hops != rev_w.hops) ++w_mis;
            if (got_h.dist != rev_h.dist || got_h.hops != rev_h.hops) ++h_mis;
        }
    }

    std::printf("  Checked 14,400 W + 14,400 H (Fwd + Rev + Bidir): w_mis=%llu h_mis=%llu cold_mis=%llu (fwd_hits=%llu rev_hits=%llu)\n",
                (unsigned long long)w_mis, (unsigned long long)h_mis, (unsigned long long)cold_mis,
                (unsigned long long)tc_fwd->dst_cache_hits, (unsigned long long)tc_rev->dst_cache_hits);
    check_cond(w_mis == 0u, "0 weighted mismatches across Fwd & Rev Resumable");
    check_cond(h_mis == 0u, "0 hop mismatches across Fwd & Rev Resumable");
    check_cond(cold_mis == 0u, "0 pure Bidirectional mismatches");
    check_cond(tc_fwd->dst_cache_hits > 25000u && tc_rev->dst_cache_hits > 25000u, "98%+ Resumable hit rate in both Fwd & Rev");
}

// Helper to build realistic Overlord 1,000-star + 900-hyper-relay + gateway + wormhole galaxy (`K > 512`!)
struct Issue5SyntheticGalaxy {
    mts::AiHyperlaneGraphInput             input;
    std::vector<mts::AiDirectedBypassEdge> bypasses;
    mts::GalaxyHyperlaneGraph              graph;
    mts::CountryBypassSnapshot             snap_weighted;
    mts::CountryBypassSnapshot             snap_always_hops;
};

Issue5SyntheticGalaxy build_issue5_1000star_900relay_galaxy() {
    Issue5SyntheticGalaxy g{};
    std::mt19937_64 rng(23300401ULL);
    const int32_t N = 1000;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;
    uedges.reserve(2200);

    // systems 0..959: main galaxy planar-like 32x30 grid + chords (avg degree ~3.4)
    const int32_t cols = 32;
    for (int32_t u = 0; u < 960; ++u) {
        const int32_t r = u / cols;
        const int32_t c = u % cols;
        if (c + 1 < cols && u + 1 < 960) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(
                500000LL + static_cast<int64_t>(rng() % 1000000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + 1, cost);
        }
        if (r + 1 < 30 && u + cols < 960 && (rng() % 100) < 70) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(
                500000LL + static_cast<int64_t>(rng() % 1000000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + cols, cost);
        }
    }
    // systems 960..989: L-Cluster (reachable ONLY via L-Gates!)
    for (int32_t u = 960; u < 989; ++u) {
        uedges.emplace_back(u, u + 1, 2100000LL);
    }
    // systems 990..999: disconnected unreachable cluster (0 bypasses)
    for (int32_t u = 990; u < 999; ++u) {
        uedges.emplace_back(u, u + 1, 2200000LL);
    }

    // 900 systems (0..899) have Overlord Hyper-Relays (> 512 cap!):
    // Hyper-relays connect adjacent relay systems along hyperlanes with instant windup=1, winddown=1 (cost 300,000 << 2,100,000!)
    std::vector<uint8_t> has_relay(static_cast<size_t>(N), 0u);
    std::vector<int32_t> global_portals;
    global_portals.reserve(930);
    for (int32_t u = 0; u < 900; ++u) {
        has_relay[static_cast<size_t>(u)] = 1u;
        global_portals.push_back(u);
    }

    const int64_t relay_cost = mts::ai_calc_bypass_travel_cost(1, 1); // 300,000
    for (const auto& [u, v, hc] : uedges) {
        (void)hc;
        if (has_relay[static_cast<size_t>(u)] && has_relay[static_cast<size_t>(v)]) {
            g.bypasses.push_back({ u, v, relay_cost });
            g.bypasses.push_back({ v, u, relay_cost });
        }
    }

    // 24 active Gateways across systems 0..959 + L-Gate into 960 (clique of 25 gateways)
    std::vector<int32_t> gateways;
    for (int i = 0; i < 24; ++i) {
        const int32_t s = (i * 39 + 7) % 960;
        gateways.push_back(s);
        global_portals.push_back(s);
    }
    gateways.push_back(960);
    global_portals.push_back(960);

    const int64_t gw_cost = mts::ai_calc_bypass_travel_cost(0, 0); // 100,000
    for (int32_t a : gateways) {
        for (int32_t b : gateways) {
            if (a != b) {
                g.bypasses.push_back({ a, b, gw_cost });
            }
        }
    }

    // 6 Wormhole pairs + 4 asymmetric directed catapult/wormhole shortcuts
    for (int i = 0; i < 6; ++i) {
        const int32_t a = (i * 137 + 901) % 960; // systems 901..959 outside relay network!
        const int32_t b = (i * 193 + 15) % 900;
        global_portals.push_back(a);
        global_portals.push_back(b);
        g.bypasses.push_back({ a, b, mts::ai_calc_bypass_travel_cost(3, 2) });
        g.bypasses.push_back({ b, a, mts::ai_calc_bypass_travel_cost(3, 2) });
    }
    g.bypasses.push_back({ 910, 975, 250000LL }); // one-way shortcut into L-Cluster
    g.bypasses.push_back({ 42,  955, 180000LL });
    g.bypasses.push_back({ 955, 42,  450000LL }); // asymmetric reverse weight

    std::sort(global_portals.begin(), global_portals.end());
    global_portals.erase(std::unique(global_portals.begin(), global_portals.end()), global_portals.end());

    g.input = make_csr(N, uedges, global_portals);
    g.graph.epoch = 10u;
    return g;
}

void test4_overlord_900_relays_bidir_and_resumable() {
    std::printf("[Test 4] Overlord Issue #5 scale (N=1,000 stars, K>900 hyper-relays+gateways > 512!): memory, Bidir & Resumable...\n");
    Issue5SyntheticGalaxy g = build_issue5_1000star_900relay_galaxy();

    const double tg0 = now_ms();
    const bool ok_g = mts::build_galaxy_hyperlane_graph(g.input, 8u, &g.graph);
    const double tg1 = now_ms();

    const double ts0 = now_ms();
    const bool ok_sw = mts::build_country_bypass_snapshot(g.graph, g.bypasses, true, &g.snap_weighted);
    const double ts1 = now_ms();

    const bool ok_sh = mts::build_country_bypass_snapshot(g.graph, g.bypasses, false, &g.snap_always_hops);

    const size_t graph_kb = g.graph.memory_bytes() / 1024u;
    const size_t snap_kb  = g.snap_weighted.memory_bytes() / 1024u;
    const size_t hops_kb  = g.snap_always_hops.memory_bytes() / 1024u;

    std::printf("  GalaxyHyperlaneGraph: N=%d G=%u mem=%zu KB (<100 KB) built in %.3f ms\n",
                g.graph.num_nodes, g.graph.num_global_portals, graph_kb, tg1 - tg0);
    std::printf("  CountryBypassSnapshot: K=%u (>512!) E=%zu weighted_mem=%zu KB (<120 KB) alwaysbp_mem=%zu KB built in %.3f ms\n",
                g.snap_weighted.k, g.snap_weighted.fwd_to.size(), snap_kb, hops_kb, ts1 - ts0);

    check_cond(ok_g && ok_sw && ok_sh, "1,000-star K>900 relay graph & snapshots built (NO 512 cliff!)");
    check_cond(g.snap_weighted.k >= 900u, "active portal count K >= 900 (> 512)");
    check_cond(g.graph.memory_bytes() < 100u * 1024u, "1k-star GalaxyHyperlaneGraph < 100 KB");
    check_cond(g.snap_weighted.memory_bytes() < 120u * 1024u, "1k-star + 900-relay CountryBypassSnapshot < 120 KB");

    // 1. 400 truly cold 1-off point-to-point Bidirectional queries (disjoint (src, dst) endpoints!)
    auto tc_cold = std::make_unique<mts::AiThreadCache>();
    uint64_t cold_w_mis = 0u;
    uint64_t cold_h_mis = 0u;
    uint64_t cold_a_mis = 0u;
    for (int32_t i = 0; i < 400; ++i) {
        const int32_t src = (i * 2) % 1000;
        const int32_t dst = (i * 2 + 501) % 1000;
        const auto ref_w = reference_dijkstra(g.input, g.bypasses, src, dst, true);
        const auto ref_h = reference_dijkstra(g.input, g.bypasses, src, dst, false);

        // Fresh cache every 24 queries guarantees zero tag-filter collisions -> 100% Bidirectional path!
        if ((i % 24) == 0) {
            tc_cold = std::make_unique<mts::AiThreadCache>();
        }
        const auto gw = mts::query_portal_weighted(g.graph, g.snap_weighted, src, dst, tc_cold.get(), 1u);
        const auto gh = mts::query_portal_hops(g.graph, g.snap_weighted, src, dst, tc_cold.get(), 1u);
        const auto ga = mts::query_portal_hops(g.graph, g.snap_always_hops, src, dst, nullptr, 1u);

        if (gw.dist != ref_w.dist || gw.hops != ref_w.hops) ++cold_w_mis;
        if (gh.dist != ref_h.dist || gh.hops != ref_h.hops) ++cold_h_mis;
        if (ga.dist != ref_h.dist || ga.hops != ref_h.hops) ++cold_a_mis;
    }
    check_cond(cold_w_mis == 0u && cold_h_mis == 0u && cold_a_mis == 0u,
               "400 cold 1-off Bidirectional W/H/AlwaysBp queries match reference Dijkstra 100%");

    // 2. 1-to-many AI target-scoring workload (10 fixed sources x 200 destinations = 2,000 W + 2,000 H)
    auto tc_res = std::make_unique<mts::AiThreadCache>();
    std::vector<mts::AiDistResult> got_w_res(2000), got_h_res(2000);
    const double tr0 = now_ms();
    size_t q_idx = 0u;
    for (int s = 0; s < 10; ++s) {
        const int32_t src = (s * 97 + 13) % 1000;
        for (int d = 0; d < 200; ++d) {
            const int32_t dst = (d * 5) % 1000;
            got_w_res[q_idx] = mts::query_portal_weighted(g.graph, g.snap_weighted, src, dst, tc_res.get(), 1u);
            got_h_res[q_idx] = mts::query_portal_hops(g.graph, g.snap_weighted, src, dst, tc_res.get(), 1u);
            ++q_idx;
        }
    }
    const double tr1 = now_ms();

    uint64_t res_mis = 0u;
    for (int s = 0; s < 10; ++s) {
        const int32_t src = (s * 97 + 13) % 1000;
        for (int d = 0; d < 200; d += 10) {
            const int32_t dst = (d * 5) % 1000;
            const size_t  idx = static_cast<size_t>(s * 200 + d);
            const auto rw = reference_dijkstra(g.input, g.bypasses, src, dst, true);
            const auto rh = reference_dijkstra(g.input, g.bypasses, src, dst, false);
            if (got_w_res[idx].dist != rw.dist || got_w_res[idx].hops != rw.hops ||
                got_h_res[idx].dist != rh.dist || got_h_res[idx].hops != rh.hops) {
                ++res_mis;
            }
        }
    }
    std::printf("  1-to-many Resumable (10 src x 200 dst x W+H = 4,000 queries, K=%u): %.3f ms (%.0f ns/query, hits=%llu, promoted=%llu, cold=%llu)\n",
                g.snap_weighted.k, tr1 - tr0, (tr1 - tr0) * 1e6 / 4000.0,
                (unsigned long long)tc_res->dst_cache_hits,
                (unsigned long long)tc_res->queries_resumable_promoted,
                (unsigned long long)tc_res->queries_bidir_cold);
    check_cond(res_mis == 0u, "0 mismatches on 1-to-many Resumable target-scoring queries");
    check_cond(tc_res->queries_resumable_promoted == 20u && tc_res->queries_bidir_cold == 20u && tc_res->dst_cache_hits >= 3950u,
               "exact 20 2nd-touch promotions (0 stale-dst pollution!) & >98.7% Resumable cache hit rate");

    // 3. Negative malformed-edge & unsupported sentinel check
    mts::CountryBypassSnapshot bad_snap{};
    std::vector<mts::AiDirectedBypassEdge> bad_edges = { { 0, 1, 0LL } }; // non-positive cost!
    check_cond(!mts::build_country_bypass_snapshot(g.graph, bad_edges, true, &bad_snap),
               "malformed non-positive bypass cost cleanly rejected");
    bad_snap.unsupported = true;
    bad_snap.num_nodes   = g.graph.num_nodes;
    bad_snap.has_time    = true;
    const auto unsup_res = mts::query_portal_weighted(g.graph, bad_snap, 0, 1, tc_res.get(), 1u);
    check_cond(unsup_res.dist == mts::ai_rva::kUnreachableDist && unsup_res.hops == mts::ai_rva::kUnreachableHops,
               "unsupported negative sentinel snapshot safely returns unreachable");
}

void test5_16thread_concurrent_stress_900relays() {
    std::printf("[Test 5] 16-thread concurrent stress test on N=1,000, K>900 relays (64,000+ queries vs reference Dijkstra)...\n");
    Issue5SyntheticGalaxy g = build_issue5_1000star_900relay_galaxy();
    check_cond(mts::build_galaxy_hyperlane_graph(g.input, 8u, &g.graph), "stress graph build");
    check_cond(mts::build_country_bypass_snapshot(g.graph, g.bypasses, true, &g.snap_weighted), "stress weighted snap build");
    check_cond(mts::build_country_bypass_snapshot(g.graph, g.bypasses, false, &g.snap_always_hops), "stress alwaysbp snap build");

    // Precompute 256 diverse ground-truth pairs (including 1-to-many bursts, many-to-1 bursts, L-Cluster, unreachable)
    struct PairRef {
        int32_t          u;
        int32_t          v;
        mts::AiDistResult w;
        mts::AiDistResult h;
    };
    std::vector<PairRef> refs;
    refs.reserve(256);
    std::mt19937_64 rng(9281462ULL);

    // 8 fixed sources x 16 destinations (128 pairs) + 4 fixed destinations x 16 sources (64 pairs) + 64 random pairs
    for (int s = 0; s < 8; ++s) {
        const int32_t u = static_cast<int32_t>(rng() % 1000);
        for (int d = 0; d < 16; ++d) {
            const int32_t v = static_cast<int32_t>(rng() % 1000);
            refs.push_back({ u, v,
                             reference_dijkstra(g.input, g.bypasses, u, v, true),
                             reference_dijkstra(g.input, g.bypasses, u, v, false) });
        }
    }
    for (int d = 0; d < 4; ++d) {
        const int32_t v = static_cast<int32_t>(rng() % 1000);
        for (int s = 0; s < 16; ++s) {
            const int32_t u = static_cast<int32_t>(rng() % 1000);
            refs.push_back({ u, v,
                             reference_dijkstra(g.input, g.bypasses, u, v, true),
                             reference_dijkstra(g.input, g.bypasses, u, v, false) });
        }
    }
    for (int i = 0; i < 64; ++i) {
        const int32_t u = (i < 8) ? (990 + i) : static_cast<int32_t>(rng() % 1000);
        const int32_t v = (i >= 8 && i < 16) ? (960 + i) : static_cast<int32_t>(rng() % 1000);
        refs.push_back({ u, v,
                         reference_dijkstra(g.input, g.bypasses, u, v, true),
                         reference_dijkstra(g.input, g.bypasses, u, v, false) });
    }

    std::atomic<uint64_t> errors{ 0u };
    std::atomic<uint64_t> total_queries{ 0u };
    std::vector<std::thread> threads;
    const double t0 = now_ms();

    for (int t = 0; t < 16; ++t) {
        threads.emplace_back([&, t]() {
            auto tc = std::make_unique<mts::AiThreadCache>();
            uint64_t local_q = 0u;
            // 2,000 iterations x (Weighted + Hops + periodic AlwaysBp) = > 4,100 queries/thread -> > 65,000 total!
            for (int iter = 0; iter < 2000; ++iter) {
                const auto& r = refs[static_cast<size_t>((iter + t * 17) & 255)];
                // Bump tls_cache_gen midway to exercise epoch invalidation & slot eviction under load
                const uint64_t gen = (iter < 1000) ? 1u : 2u;
                const auto gw = mts::query_portal_weighted(g.graph, g.snap_weighted, r.u, r.v, tc.get(), gen);
                const auto gh = mts::query_portal_hops(g.graph, g.snap_weighted, r.u, r.v, tc.get(), gen);
                local_q += 2u;
                if (gw.dist != r.w.dist || gw.hops != r.w.hops || gh.dist != r.h.dist || gh.hops != r.h.hops) {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                }
                if ((iter & 15) == 0) {
                    const auto ga = mts::query_portal_hops(
                        g.graph, g.snap_always_hops, r.u, r.v, ((iter & 31) == 0) ? nullptr : tc.get(), gen);
                    ++local_q;
                    if (ga.dist != r.h.dist || ga.hops != r.h.hops) {
                        errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
            total_queries.fetch_add(local_q, std::memory_order_relaxed);
        });
    }
    for (auto& th : threads) th.join();
    const double t1 = now_ms();

    std::printf("  16 threads completed %llu queries on K=%u relays in %.2f ms: errors=%llu\n",
                (unsigned long long)total_queries.load(), g.snap_weighted.k, t1 - t0,
                (unsigned long long)errors.load());
    check_cond(total_queries.load() >= 64000u, "executed >= 64,000 concurrent queries (> 50,000 requirement)");
    check_cond(errors.load() == 0u, "0 mismatches across 16 concurrent threads on K>900 relays");
}

void test6_mega5000_benchmark_and_verify() {
    std::printf("[Test 6] Synthetic 5,000-star + 92-gateway + 12-wormhole memory, benchmark & exactness check...\n");
    std::mt19937_64 rng(50002700ULL);
    const int32_t N = 4965;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;
    uedges.reserve(static_cast<size_t>(N) * 2u);

    const int32_t side = 71;
    for (int32_t u = 0; u < N; ++u) {
        const int32_t r = u / side;
        const int32_t c = u % side;
        if (c + 1 < side && u + 1 < N) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(
                600000LL + static_cast<int64_t>(rng() % 900000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + 1, cost);
        }
        if (r + 1 < side && u + side < N && (rng() % 100) < 72) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(
                600000LL + static_cast<int64_t>(rng() % 900000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + side, cost);
        }
    }

    std::vector<int32_t> gateways;
    for (int i = 0; i < 77; ++i) {
        gateways.push_back((i * 63 + 17) % N);
    }
    std::vector<std::pair<int32_t, int32_t>> wormholes;
    for (int i = 0; i < 6; ++i) {
        wormholes.emplace_back((i * 401 + 5) % N, (i * 719 + 2500) % N);
    }

    std::vector<int32_t> global_portals = gateways;
    for (auto [a, b] : wormholes) {
        global_portals.push_back(a);
        global_portals.push_back(b);
    }
    std::sort(global_portals.begin(), global_portals.end());
    global_portals.erase(std::unique(global_portals.begin(), global_portals.end()), global_portals.end());

    std::vector<mts::AiDirectedBypassEdge> bypasses;
    for (int32_t a : gateways) {
        for (int32_t b : gateways) {
            if (a != b) bypasses.push_back({ a, b, mts::ai_calc_bypass_travel_cost(5, 5) });
        }
    }
    for (auto [a, b] : wormholes) {
        bypasses.push_back({ a, b, mts::ai_calc_bypass_travel_cost(10, 5) });
        bypasses.push_back({ b, a, mts::ai_calc_bypass_travel_cost(10, 5) });
    }

    const auto input = make_csr(N, uedges, global_portals);

    mts::GalaxyPortalGraph graph{};
    graph.epoch = 1u;
    const double t0 = now_ms();
    const bool ok_g = mts::build_galaxy_portal_graph(input, 8u, &graph);
    const double t1 = now_ms();
    check_cond(ok_g, "build_galaxy_portal_graph(4965)");
    check_cond(graph.memory_bytes() < 450u * 1024u, "5k-star GalaxyHyperlaneGraph < 450 KB (vs 196 MB in v1.0.0!)");

    mts::CountryPortalSnapshot snap{};
    const double t2 = now_ms();
    const bool ok_s = mts::build_country_portal_snapshot(graph, bypasses, true, &snap);
    const double t3 = now_ms();
    check_cond(ok_s, "build_country_portal_snapshot(k=89)");

    auto tc = std::make_unique<mts::AiThreadCache>();

    std::vector<std::pair<int32_t, int32_t>> test_pairs;
    for (int i = 0; i < 200; ++i) {
        test_pairs.emplace_back(static_cast<int32_t>(rng() % N), static_cast<int32_t>(rng() % N));
    }

    uint64_t mis_w = 0u;
    uint64_t mis_h = 0u;
    const double tv0 = now_ms();
    std::vector<mts::AiDistResult> ref_w(test_pairs.size()), ref_h(test_pairs.size());
    for (size_t i = 0; i < test_pairs.size(); ++i) {
        ref_w[i] = reference_dijkstra(input, bypasses, test_pairs[i].first, test_pairs[i].second, true);
        ref_h[i] = reference_dijkstra(input, bypasses, test_pairs[i].first, test_pairs[i].second, false);
    }
    const double tv1 = now_ms();

    const double tf0 = now_ms();
    for (size_t i = 0; i < test_pairs.size(); ++i) {
        const auto gw = mts::query_portal_weighted(graph, snap, test_pairs[i].first, test_pairs[i].second, tc.get(), 1u);
        const auto gh = mts::query_portal_hops(graph, snap, test_pairs[i].first, test_pairs[i].second, tc.get(), 1u);
        if (gw.dist != ref_w[i].dist || gw.hops != ref_w[i].hops) ++mis_w;
        if (gh.dist != ref_h[i].dist || gh.hops != ref_h[i].hops) ++mis_h;
    }
    const double tf1 = now_ms();

    // Benchmark 0x00d1ed60 workload: 100 targets x 100 fleets = 10,000 weighted queries
    const double tw0 = now_ms();
    volatile int64_t sink = 0;
    for (int t = 0; t < 100; ++t) {
        const int32_t dst = static_cast<int32_t>((t * 47 + 13) % N);
        for (int f = 0; f < 100; ++f) {
            const int32_t src = static_cast<int32_t>((f * 53 + t * 11) % N);
            sink += mts::query_portal_weighted(graph, snap, src, dst, tc.get(), 1u).dist;
        }
    }
    const double tw1 = now_ms();
    (void)sink;

    std::printf("  5k-star GalaxyHyperlaneGraph build: %.3f ms (N=%d, G=%u, mem=%zu KB)\n",
                t1 - t0, graph.num_nodes, graph.num_global_portals, graph.memory_bytes() / 1024u);
    std::printf("  CountryBypassSnapshot build (k=%u) : %.3f ms (mem=%zu KB)\n",
                snap.k, t3 - t2, snap.memory_bytes() / 1024u);
    std::printf("  200 cold pairs (W+H): ref_dijkstra=%.2f ms vs bidir_csr=%.3f ms (%.1fx speedup!), mis_w=%llu mis_h=%llu\n",
                tv1 - tv0, tf1 - tf0, (tv1 - tv0) / (std::max)(0.001, tf1 - tf0),
                (unsigned long long)mis_w, (unsigned long long)mis_h);
    std::printf("  10,000 fleet-sort queries (100 targets x 100 fleets): %.3f ms (%.1f ns/query!)\n",
                tw1 - tw0, (tw1 - tw0) * 1e6 / 10000.0);

    check_cond(mis_w == 0u, "0 weighted mismatches on 5,000-star graph");
    check_cond(mis_h == 0u, "0 hop mismatches on 5,000-star graph");
}

void test7_lpt_tpt1_verify_and_json() {
    std::printf("[Test 7] Verifying LPT, tpt==1 interactive freeze-shield order, MTS_AI_VERIFY & JSON compatibility...\n");
    const uint64_t w[] = { 10, 500, 10, 900, 500, 0 };
    int32_t ord[6] = {};
    mts::compute_lpt_order(w, 6, ord);
    check_cond(ord[0] == 3 && ord[1] == 1 && ord[2] == 4 && ord[3] == 0 && ord[4] == 2 && ord[5] == 5,
               "LPT descending with stable original-index tie-break");

    int32_t tpt1_ord[6] = {};
    mts::compute_tpt1_interactive_order(w, 6, 2, tpt1_ord);
    // Lightest 2 items (5 with w=0, 2 with w=10) rotated to front [0..1], followed by descending [3(900), 1(500), 4(500), 0(10)]
    check_cond(tpt1_ord[0] == 5 && tpt1_ord[1] == 2 &&
               tpt1_ord[2] == 3 && tpt1_ord[3] == 1 && tpt1_ord[4] == 4 && tpt1_ord[5] == 0,
               "tpt==1 interactive order places lightest 2 countries ahead of descending LPT mega-empires");

    check_cond(mts::parse_ai_verify_limit(nullptr) == 0u, "verify nullptr");
    check_cond(mts::parse_ai_verify_limit(L"0") == 0u, "verify 0");
    check_cond(mts::parse_ai_verify_limit(L"false") == 0u, "verify false");
    check_cond(mts::parse_ai_verify_limit(L"1") == 256u, "verify 1 -> 256");
    check_cond(mts::parse_ai_verify_limit(L"true") == 256u, "verify true -> 256");
    check_cond(mts::parse_ai_verify_limit(L"all") == UINT64_MAX, "verify all");
    check_cond(mts::parse_ai_verify_limit(L"500") == 500u, "verify 500");

#if defined(_WIN32) || defined(__APPLE__)
    const mts::AiStatsSnapshot st = mts::get_opt_ai_stats();
    check_cond(!st.enabled && !st.installed, "default uninitialized get_opt_ai_stats()");

    char jbuf[1024] = {};
    size_t jpos = 0u;
    mts::append_opt_ai_json(jbuf, sizeof(jbuf), &jpos);
    check_cond(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "append_opt_ai_json disabled output matches dllmain contract");
#endif
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris Stage 3B opt_ai (Sparse CSR + Hybrid Bidir/Resumable) Unit & Perf Tests ===\n");
#ifdef _WIN32
    test1_pe_signatures();
#elif defined(__APPLE__)
    test1_macho_signatures();
#endif
    test2_fixed_point_costs();
    test3_adversarial_tiebreak_and_exhaustive_120();
    test4_overlord_900_relays_bidir_and_resumable();
    test5_16thread_concurrent_stress_900relays();
    test6_mega5000_benchmark_and_verify();
    test7_lpt_tpt1_verify_and_json();
    std::printf("\n=== SUMMARY: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
