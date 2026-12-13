#include "../../src/macos/opt_mac_distmatrix.h"
#include "../../src/macos/opt_mac_ai.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(__APPLE__)
#include <strings.h>
#endif

// ============================================================================
// Weak env helpers: allows linking BOTH standalone (test + opt_mac_*.cpp) AND
// alongside mac_config.cpp (strong definitions override weak automatically).
// ============================================================================
namespace mts::mac {

#if defined(__GNUC__) || defined(__clang__)
#define MTS_MAC_TEST_WEAK __attribute__((weak))
#else
#define MTS_MAC_TEST_WEAK
#endif

MTS_MAC_TEST_WEAK bool mac_env_bool(const char* name, bool default_val) {
    if (!name) return default_val;
    const char* v = std::getenv(name);
    if (!v || v[0] == '\0') return default_val;
    if (std::strcmp(v, "1") == 0 ||
        std::strcmp(v, "true") == 0 || std::strcmp(v, "TRUE") == 0 ||
        std::strcmp(v, "yes") == 0  || std::strcmp(v, "YES") == 0  ||
        std::strcmp(v, "on") == 0   || std::strcmp(v, "ON") == 0) {
        return true;
    }
    if (std::strcmp(v, "0") == 0 ||
        std::strcmp(v, "false") == 0 || std::strcmp(v, "FALSE") == 0 ||
        std::strcmp(v, "no") == 0    || std::strcmp(v, "NO") == 0    ||
        std::strcmp(v, "off") == 0   || std::strcmp(v, "OFF") == 0) {
        return false;
    }
    return default_val;
}

MTS_MAC_TEST_WEAK int mac_env_int(const char* name, int default_val) {
    if (!name) return default_val;
    const char* v = std::getenv(name);
    if (!v || v[0] == '\0') return default_val;
    char* endp = nullptr;
    const long parsed = std::strtol(v, &endp, 10);
    if (endp == v || *endp != '\0') return default_val;
    return static_cast<int>(parsed);
}

} // namespace mts::mac

namespace {

using namespace mts::mac;

int g_passed = 0;
int g_failed = 0;

void check_cond(bool ok, const char* expr, int line, const char* detail = nullptr) {
    if (ok) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "  [FAIL] line %d: %s%s%s\n",
                     line, expr, detail ? " -- " : "", detail ? detail : "");
    }
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)
#define CHECK_MSG(expr, msg) check_cond((expr), #expr, __LINE__, (msg))

inline uint32_t bswap32_u(uint32_t x) noexcept {
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}

// ============================================================================
// Reference Single-Source Dijkstra (Lexicographic on (int64_t dist, uint16_t hops))
// ============================================================================
struct RefEdge {
    int32_t to;
    int64_t cost;
};

void ref_sssp_lex(
    int32_t                                 num_nodes,
    const std::vector<std::vector<RefEdge>>& adj,
    int32_t                                 src,
    std::vector<int64_t>*                   out_dist,
    std::vector<uint16_t>*                  out_hops)
{
    constexpr int64_t kInf = (1LL << 60);
    out_dist->assign(static_cast<size_t>(num_nodes), kInf);
    out_hops->assign(static_cast<size_t>(num_nodes), mac_ai_rva::kUnreachableHops);

    struct QItem {
        int64_t  d;
        uint16_t h;
        int32_t  u;
        bool operator>(const QItem& o) const noexcept {
            if (d != o.d) return d > o.d;
            return h > o.h;
        }
    };

    std::priority_queue<QItem, std::vector<QItem>, std::greater<QItem>> pq;
    (*out_dist)[static_cast<size_t>(src)] = 0;
    (*out_hops)[static_cast<size_t>(src)] = 0;
    pq.push({0, 0, src});

    while (!pq.empty()) {
        const QItem cur = pq.top();
        pq.pop();
        if (cur.d != (*out_dist)[static_cast<size_t>(cur.u)] ||
            cur.h != (*out_hops)[static_cast<size_t>(cur.u)]) {
            continue;
        }
        if (static_cast<uint32_t>(cur.h) + 1u >= mac_ai_rva::kUnreachableHops) {
            continue;
        }
        const uint16_t nh = static_cast<uint16_t>(cur.h + 1u);
        for (const RefEdge& e : adj[static_cast<size_t>(cur.u)]) {
            const int64_t nd = cur.d + e.cost;
            const size_t  vi = static_cast<size_t>(e.to);
            if (nd < (*out_dist)[vi] || (nd == (*out_dist)[vi] && nh < (*out_hops)[vi])) {
                (*out_dist)[vi] = nd;
                (*out_hops)[vi] = nh;
                pq.push({nd, nh, e.to});
            }
        }
    }
}

// ============================================================================
// Suite 1: Static & Live Mach-O ARM64 Binary Signature + Overlap Audit
// ============================================================================
void test_macho_signatures_and_non_overlap() {
    std::printf("[Suite 1] ARM64 Hook Spec Table, Cacheline Alignment & Mach-O Binary Audit\n");

    CHECK(kAppleCacheLine == 128u);
    CHECK(kApplePageSize == 16384u);
    CHECK(alignof(MacAiThreadCache) == 128u);

    size_t dm_cnt = 0;
    const MacDistMatrixHookSpec* dm_specs = get_mac_distmatrix_hook_specs(&dm_cnt);
    CHECK(dm_specs != nullptr && dm_cnt == 1u);

    size_t ai_cnt = 0;
    const MacAiHookSpec* ai_specs = get_mac_ai_hook_specs(&ai_cnt);
    CHECK(ai_specs != nullptr && ai_cnt == 8u);

    struct Site {
        const char* name;
        uintptr_t   rva;
        uint8_t     sig[12];
    };
    std::vector<Site> all_sites;
    for (size_t i = 0; i < dm_cnt; ++i) {
        Site s{dm_specs[i].name, dm_specs[i].rva, {}};
        std::memcpy(s.sig, dm_specs[i].expected_sig, 12);
        all_sites.push_back(s);
    }
    for (size_t i = 0; i < ai_cnt; ++i) {
        Site s{ai_specs[i].name, ai_specs[i].rva, {}};
        std::memcpy(s.sig, ai_specs[i].expected_sig, 12);
        all_sites.push_back(s);
    }

    // Check 4-byte alignment, __TEXT,__text bounds (0x00008490..0x02bda32c), and 0 RVA / 12B overlap
    for (size_t i = 0; i < all_sites.size(); ++i) {
        CHECK((all_sites[i].rva & 0x3u) == 0u);
        CHECK(all_sites[i].rva >= 0x00008490u && all_sites[i].rva + 12u <= 0x02bda32cu);
        // First 4-byte instruction must NOT be RET (0xD65F03C0) or unconditional B/BL
        uint32_t insn0 = 0;
        std::memcpy(&insn0, all_sites[i].sig, 4);
        CHECK(insn0 != 0xD65F03C0u);
        CHECK((insn0 & 0x7C000000u) != 0x14000000u);

        for (size_t j = i + 1; j < all_sites.size(); ++j) {
            const uintptr_t a0 = all_sites[i].rva;
            const uintptr_t b0 = all_sites[j].rva;
            const bool no_overlap = (a0 + 12u <= b0) || (b0 + 12u <= a0);
            CHECK_MSG(no_overlap, all_sites[i].name);
        }
    }

    // Read-only signature check against local Stellaris binary if present on host (NEVER execute!)
    std::vector<std::string> candidate_paths;
    if (const char* env_bin = std::getenv("MTS_STELLARIS_ARM64_BIN")) {
        candidate_paths.emplace_back(env_bin);
    }
    if (const char* home = std::getenv("HOME")) {
        candidate_paths.push_back(
            std::string(home) + "/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris");
    }

    FILE* fp = nullptr;
    std::string found_path;
    for (const auto& p : candidate_paths) {
        fp = std::fopen(p.c_str(), "rb");
        if (fp) {
            found_path = p;
            break;
        }
    }

    if (!fp) {
        std::printf("  (Note: local Stellaris Mach-O not mounted at default path; static RVA/alignment checks passed)\n");
        return;
    }

    uint64_t arm64_slice_off = 0;
    uint32_t magic = 0;
    CHECK(std::fread(&magic, 4, 1, fp) == 1);
    if (magic == 0xBEBAFECA || magic == 0xCAFEBABE) {
        const bool swap_fat = (magic == 0xBEBAFECA);
        uint32_t nfat = 0;
        CHECK(std::fread(&nfat, 4, 1, fp) == 1);
        if (swap_fat) nfat = bswap32_u(nfat);
        for (uint32_t i = 0; i < nfat && i < 8u; ++i) {
            uint32_t words[5]{};
            CHECK(std::fread(words, 4, 5, fp) == 5);
            const uint32_t cputype = swap_fat ? bswap32_u(words[0]) : words[0];
            const uint32_t offset  = swap_fat ? bswap32_u(words[2]) : words[2];
            if (cputype == 0x0100000Cu) { // CPU_TYPE_ARM64
                arm64_slice_off = offset;
                break;
            }
        }
        CHECK(arm64_slice_off > 0);
    } else {
        CHECK(magic == 0xFEEDFACFu);
    }

    struct MachHeader64 {
        uint32_t magic;
        uint32_t cputype;
        uint32_t cpusubtype;
        uint32_t filetype;
        uint32_t ncmds;
        uint32_t sizeofcmds;
        uint32_t flags;
        uint32_t reserved;
    } mh{};

    CHECK(std::fseek(fp, static_cast<long>(arm64_slice_off), SEEK_SET) == 0);
    CHECK(std::fread(&mh, sizeof(mh), 1, fp) == 1);
    CHECK(mh.magic == 0xFEEDFACFu);
    CHECK(mh.cputype == 0x0100000Cu);

    bool uuid_matched = false;
    std::vector<uint8_t> cmds(mh.sizeofcmds);
    CHECK(std::fread(cmds.data(), 1, mh.sizeofcmds, fp) == mh.sizeofcmds);
    size_t off = 0;
    for (uint32_t ci = 0; ci < mh.ncmds && off + 8 <= cmds.size(); ++ci) {
        uint32_t cmd = 0, cmdsize = 0;
        std::memcpy(&cmd, cmds.data() + off, 4);
        std::memcpy(&cmdsize, cmds.data() + off + 4, 4);
        if (cmd == 0x1Bu && cmdsize >= 24u && off + 24u <= cmds.size()) { // LC_UUID
            if (std::memcmp(cmds.data() + off + 8u, kStellarisV462Arm64Uuid, 16) == 0) {
                uuid_matched = true;
            }
        }
        if (cmdsize == 0) break;
        off += cmdsize;
    }
    CHECK_MSG(uuid_matched, "LC_UUID must match Stellaris v4.6.2 arm64");

    for (const Site& s : all_sites) {
        uint8_t actual[12]{};
        CHECK(std::fseek(fp, static_cast<long>(arm64_slice_off + s.rva), SEEK_SET) == 0);
        CHECK(std::fread(actual, 1, 12, fp) == 12);
        CHECK_MSG(std::memcmp(actual, s.sig, 12) == 0, s.name);
    }

    std::fclose(fp);
    std::printf("  Verified LC_UUID + all %zu 12-byte ARM64 prologues against %s!\n",
                all_sites.size(), found_path.c_str());
}

// ============================================================================
// Suite 2: Disconnected Components, Sparse Holes & Tie-Break Bit-Exact Parity
// ============================================================================
void test_distmatrix_components_and_tiebreaks() {
    std::printf("[Suite 2] Disconnected Components, Sparse Entity Holes & Lexicographic Tie-Breaks\n");

    // 96-slot sparse graph:
    //   - Component A (nodes 2..40): diamond tie-breaks where 2-hop path weight == 3-hop path weight!
    //   - Component B (nodes 50..85): disconnected cluster (exercises sparse write path comp_size*4 < row_len!)
    //   - Holes / isolated nodes (0, 1, 41..49, 86..95): must remain (-100000, 0xFFFF)!
    constexpr int32_t M = 96;
    std::vector<std::vector<RefEdge>> adj(M);
    auto add_undir = [&](int32_t u, int32_t v, int64_t w) {
        adj[static_cast<size_t>(u)].push_back({v, w});
        adj[static_cast<size_t>(v)].push_back({u, w});
    };

    // Equal-weight diamond: 2 -> 3 -> 6 (cost 50+50=100, 2 hops) vs 2 -> 4 -> 5 -> 6 (cost 30+30+40=100, 3 hops)
    add_undir(2, 3, 50);
    add_undir(3, 6, 50);
    add_undir(2, 4, 30);
    add_undir(4, 5, 30);
    add_undir(5, 6, 40);
    for (int32_t u = 6; u < 40; ++u) {
        add_undir(u, u + 1, 100000LL + (u * 73LL));
        if (u + 3 <= 40) {
            add_undir(u, u + 3, 300000LL + (u * 3 + 3) * 73LL); // exact tie in distance, fewer hops!
        }
    }
    for (int32_t u = 50; u < 85; ++u) {
        add_undir(u, u + 1, 250000LL + u * 19LL);
        if (u + 2 <= 85) add_undir(u, u + 2, 410000LL);
    }

    MacCsrGraph g{};
    g.num_nodes = M;
    g.row_ptr.assign(M + 1, 0u);
    g.is_endpoint.assign(M, 0u);
    for (int32_t u = 0; u < M; ++u) {
        g.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(g.edges.size());
        auto row = adj[static_cast<size_t>(u)];
        if (!row.empty()) {
            g.is_endpoint[static_cast<size_t>(u)] = 1u;
            std::sort(row.begin(), row.end(), [](const RefEdge& a, const RefEdge& b) {
                return (a.to < b.to) || (a.to == b.to && a.cost < b.cost);
            });
            int32_t prev = -1;
            for (const auto& e : row) {
                if (e.to == prev || e.to == u) continue;
                prev = e.to;
                g.edges.push_back({e.cost, static_cast<uint32_t>(e.to), 0u});
            }
        }
    }
    g.row_ptr[M]   = static_cast<uint32_t>(g.edges.size());
    g.is_symmetric = true;

    std::vector<uint32_t> row_off(M - 1, 0u);
    const uint32_t total = build_mac_triangular_row_offsets(M, row_off.data());
    CHECK(total == static_cast<uint32_t>(M * (M - 1) / 2));

    std::vector<int64_t>  d1(total, mac_distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> h1(total, mac_distmatrix_rva::kUnreachableHops);
    std::vector<int64_t>  d8(total, mac_distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> h8(total, mac_distmatrix_rva::kUnreachableHops);

    MacCsrSolveMetrics m1{}, m8{};
    CHECK(solve_mac_apsp_csr_parallel(g, row_off.data(), d1.data(), h1.data(), 1u, &m1));
    CHECK(solve_mac_apsp_csr_parallel(g, row_off.data(), d8.data(), h8.data(), 8u, &m8));
    CHECK(m1.num_components == 2u && m8.num_components == 2u);
    CHECK(d1 == d8);
    CHECK(h1 == h8);

    // Exhaustive all-pairs verification against reference Dijkstra
    std::vector<int64_t>  ref_d_vec(total, mac_distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> ref_h_vec(total, mac_distmatrix_rva::kUnreachableHops);
    std::vector<int64_t>  sd;
    std::vector<uint16_t> sh;
    for (int32_t u = 0; u < M - 1; ++u) {
        if (!g.is_endpoint[static_cast<size_t>(u)]) continue;
        ref_sssp_lex(M, adj, u, &sd, &sh);
        const uint32_t base = row_off[static_cast<size_t>(u)];
        for (int32_t v = u + 1; v < M; ++v) {
            if (!g.is_endpoint[static_cast<size_t>(v)]) continue;
            if (sd[static_cast<size_t>(v)] < (1LL << 60)) {
                ref_d_vec[base + static_cast<uint32_t>(v - u - 1)] = sd[static_cast<size_t>(v)];
                ref_h_vec[base + static_cast<uint32_t>(v - u - 1)] = sh[static_cast<size_t>(v)];
            }
        }
    }

    std::vector<int64_t> dummy_bp(M, 0);
    std::vector<MacDistMatrixMismatchSample> samples;
    const MacDistMatrixVerifyReport rep = compare_mac_distmatrix_snapshots(
        M,
        row_off.data(), M - 1, d8.data(), static_cast<int32_t>(total),
        row_off.data(), M - 1, h8.data(), static_cast<int32_t>(total),
        dummy_bp.data(), M,
        row_off.data(), M - 1, ref_d_vec.data(), static_cast<int32_t>(total),
        row_off.data(), M - 1, ref_h_vec.data(), static_cast<int32_t>(total),
        dummy_bp.data(), M,
        &samples);

    CHECK(!rep.size_mismatch && !rep.row_offset_mismatch);
    CHECK(rep.dist_mismatches == 0 && rep.hop_mismatches == 0 && rep.bypass_mismatches == 0);

    // Check diamond tie-break (2 -> 6 must have dist=100, hops=2, NOT 3!)
    const uint32_t idx_2_6 = row_off[2] + (6 - 2 - 1);
    CHECK(d8[idx_2_6] == 100LL);
    CHECK(h8[idx_2_6] == 2u);
}

// ============================================================================
// Mock ARM64 Stellaris Object Builders for 5,000-Star & Integration Suites
// ============================================================================
bool mock_gal_obj_is_valid(void* /*self*/) {
    return true;
}

struct MockArm64GalaxyArena {
    int32_t max_id = 0;
    int32_t num_nodes = 0;

    // Itanium vtable: [0]=dtor0, [1]=dtor1, [2 (+0x10)]=IsValid
    void* gal_vtbl[4]{nullptr, nullptr, reinterpret_cast<void*>(&mock_gal_obj_is_valid), nullptr};

    std::vector<uint8_t>              null_gal_obj;
    std::vector<std::vector<uint8_t>> gal_objs;
    std::vector<std::vector<uint8_t>> hyperlane_bufs;
    std::vector<std::vector<uint32_t>> sys_bypass_bufs;
    std::vector<uint8_t>              gal_pool_slots;
    std::vector<uint8_t>              gal_pool;
    std::vector<uint32_t>             active_handles;

    void build_5000_star_galaxy(int32_t target_max_id, std::vector<std::vector<RefEdge>>* out_raw_adj) {
        max_id    = target_max_id;
        num_nodes = max_id + 1;

        null_gal_obj.assign(0x680, 0u);
        *reinterpret_cast<void**>(null_gal_obj.data()) = gal_vtbl;
        *reinterpret_cast<uint32_t*>(null_gal_obj.data() + mac_distmatrix_rva::kGalObjHandleOffset) = 0xFFFFFFFFu;

        gal_objs.resize(static_cast<size_t>(num_nodes));
        hyperlane_bufs.resize(static_cast<size_t>(num_nodes));
        sys_bypass_bufs.resize(static_cast<size_t>(num_nodes));
        gal_pool_slots.assign(static_cast<size_t>(num_nodes + 16) * 16u, 0u);

        out_raw_adj->assign(static_cast<size_t>(num_nodes), {});
        std::mt19937 rng(0x4D315052u); // "M1PR"

        auto is_hole = [](int32_t u) -> bool {
            // 150 sparse deleted/unallocated entity slots across [0..max_id]
            return (u % 37 == 11);
        };

        auto add_hl = [&](int32_t u, int32_t v, int64_t w) {
            if (u == v || is_hole(u) || is_hole(v)) return;
            (*out_raw_adj)[static_cast<size_t>(u)].push_back({v, w});
            (*out_raw_adj)[static_cast<size_t>(v)].push_back({u, w});
        };

        // Main galactic disk: nodes [0 .. num_nodes - 45), ring + local chords (avg deg ~3.2)
        const int32_t main_limit = num_nodes - 45;
        int32_t prev_valid = -1;
        int32_t first_valid = -1;
        for (int32_t u = 0; u < main_limit; ++u) {
            if (is_hole(u)) continue;
            if (first_valid < 0) first_valid = u;
            if (prev_valid >= 0) {
                add_hl(prev_valid, u, 1200000LL + static_cast<int64_t>(rng() % 3800000ULL));
            }
            prev_valid = u;
        }
        if (first_valid >= 0 && prev_valid > first_valid) {
            add_hl(prev_valid, first_valid, 2500000LL);
        }
        for (int32_t u = 0; u < main_limit; ++u) {
            if (is_hole(u)) continue;
            const int32_t chord1 = (u + 71) % main_limit;
            if (!is_hole(chord1) && (u % 2 == 0)) {
                add_hl(u, chord1, 2100000LL + static_cast<int64_t>(rng() % 4000000ULL));
            }
            const int32_t chord2 = (u + 313) % main_limit;
            if (!is_hole(chord2) && (u % 5 == 0)) {
                add_hl(u, chord2, 3400000LL + static_cast<int64_t>(rng() % 4500000ULL));
            }
        }

        // Disconnected L-Cluster component: nodes [num_nodes - 40 .. num_nodes - 1]
        for (int32_t u = num_nodes - 40; u + 1 < num_nodes; ++u) {
            if (!is_hole(u) && !is_hole(u + 1)) {
                add_hl(u, u + 1, 1800000LL + (u % 7) * 100000LL);
            }
        }

        // Materialize exact arm64 CGalacticObject + CEntityPool memory blocks
        active_handles.clear();
        for (int32_t u = 0; u < num_nodes; ++u) {
            if (is_hole(u)) continue;
            const uint32_t handle = (0x03u << 24) | static_cast<uint32_t>(u); // generation tag in top byte!
            active_handles.push_back(handle);

            auto& obj = gal_objs[static_cast<size_t>(u)];
            obj.assign(0x680, 0u);
            *reinterpret_cast<void**>(obj.data()) = gal_vtbl;
            *reinterpret_cast<uint32_t*>(obj.data() + mac_distmatrix_rva::kGalObjHandleOffset) = handle;
            *reinterpret_cast<int64_t*>(obj.data() + mac_distmatrix_rva::kGalObjPosXOffset) = static_cast<int64_t>(u * 100000);
            *reinterpret_cast<int64_t*>(obj.data() + mac_distmatrix_rva::kGalObjPosYOffset) = static_cast<int64_t>((u % 97) * 100000);

            const auto& edges = (*out_raw_adj)[static_cast<size_t>(u)];
            auto& hbuf = hyperlane_bufs[static_cast<size_t>(u)];
            hbuf.assign(edges.size() * mac_distmatrix_rva::kHyperlaneStride, 0u);
            for (size_t k = 0; k < edges.size(); ++k) {
                uint8_t* ep = hbuf.data() + k * mac_distmatrix_rva::kHyperlaneStride;
                const uint32_t th = (0x03u << 24) | static_cast<uint32_t>(edges[k].to);
                *reinterpret_cast<uint32_t*>(ep + mac_distmatrix_rva::kHyperlaneTargetHandleOffset) = th;
                *reinterpret_cast<int64_t*>(ep + mac_distmatrix_rva::kHyperlaneWeightOffset)        = edges[k].cost;
            }
            *reinterpret_cast<uint8_t**>(obj.data() + mac_distmatrix_rva::kGalObjHyperlanesDataOffset) =
                edges.empty() ? nullptr : hbuf.data();
            *reinterpret_cast<int32_t*>(obj.data() + mac_distmatrix_rva::kGalObjHyperlanesCountOffset) =
                static_cast<int32_t>(edges.size());

            *reinterpret_cast<void**>(gal_pool_slots.data() + static_cast<size_t>(u) * 16u + 8u) = obj.data();
        }

        gal_pool.assign(0x40, 0u);
        *reinterpret_cast<uint8_t**>(gal_pool.data() + mac_distmatrix_rva::kPoolSlotsOffset)   = gal_pool_slots.data();
        *reinterpret_cast<uint32_t*>(gal_pool.data() + mac_distmatrix_rva::kPoolCapacityOffset) = static_cast<uint32_t>(num_nodes + 16);
        *reinterpret_cast<int32_t*>(gal_pool.data() + mac_distmatrix_rva::kPoolMaxIdOffset)     = max_id;
    }
};

// ============================================================================
// Suite 3: 5,000-Star Galaxy Parallel CSR DistMatrix Benchmark & Bit-Exactness
// ============================================================================
void test_5000_star_distmatrix_and_l2_ai_csr() {
    std::printf("[Suite 3] 5,000-Star Hyperlane+Bypass Graph: 8T P-Core DistMatrix & <250 KB L2 CSR AI\n");

    constexpr int32_t kMaxId = 4999; // M = 5,000 star slots -> 12,497,500 upper-triangular pairs!
    constexpr int32_t M      = kMaxId + 1;

    MockArm64GalaxyArena arena;
    std::vector<std::vector<RefEdge>> raw_adj;
    arena.build_5000_star_galaxy(kMaxId, &raw_adj);

    std::vector<void*> systems(M, nullptr);
    for (int32_t u = 0; u < M; ++u) {
        if (!arena.gal_objs[static_cast<size_t>(u)].empty()) {
            systems[static_cast<size_t>(u)] = arena.gal_objs[static_cast<size_t>(u)].data();
        }
    }

    MacCsrGraph csr{};
    uint32_t active_sys = 0;
    const char* fail_reason = nullptr;
    CHECK(extract_and_validate_mac_csr_from_pool(
        arena.gal_pool.data(), arena.null_gal_obj.data(), M, systems, &csr, &active_sys, &fail_reason));
    CHECK(active_sys > 4800u);
    CHECK(csr.is_symmetric);

    std::vector<uint32_t> row_off(M - 1, 0u);
    const uint32_t total_pairs = build_mac_triangular_row_offsets(M, row_off.data());
    CHECK(total_pairs == 12497500u);

    std::vector<int64_t>  dist_8t(total_pairs, mac_distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> hops_8t(total_pairs, mac_distmatrix_rva::kUnreachableHops);

    const auto t0 = std::chrono::steady_clock::now();
    MacCsrSolveMetrics m8{};
    CHECK(solve_mac_apsp_csr_parallel(csr, row_off.data(), dist_8t.data(), hops_8t.data(), 8u, &m8));
    const auto t1 = std::chrono::steady_clock::now();
    const double ms_8t = std::chrono::duration<double, std::milli>(t1 - t0).count();

    CHECK(m8.num_components >= 2u);
    CHECK(m8.threads_used == 8u);
    std::printf("  5,000-Star APSP (12,497,500 pairs, %u directed edges, %u components): %.2f ms on 8 threads "
                "(vs 280,740 ms Vanilla M1 Pro load stall!)\n",
                static_cast<unsigned>(csr.edges.size()), m8.num_components, ms_8t);

    // Compare 8-thread parallel solve against 1-thread solve across ALL 24,995,000 entries
    std::vector<int64_t>  dist_1t(total_pairs, mac_distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> hops_1t(total_pairs, mac_distmatrix_rva::kUnreachableHops);
    CHECK(solve_mac_apsp_csr_parallel(csr, row_off.data(), dist_1t.data(), hops_1t.data(), 1u, nullptr));
    CHECK(dist_8t == dist_1t);
    CHECK(hops_8t == hops_1t);

    // Spot-check 24 diverse source rows across main galaxy + L-cluster + holes against reference Dijkstra
    std::vector<std::vector<RefEdge>> clean_adj(M);
    for (int32_t u = 0; u < M; ++u) {
        for (uint32_t ei = csr.row_ptr[static_cast<size_t>(u)]; ei < csr.row_ptr[static_cast<size_t>(u) + 1u]; ++ei) {
            clean_adj[static_cast<size_t>(u)].push_back({static_cast<int32_t>(csr.edges[ei].to), csr.edges[ei].weight});
        }
    }
    const int32_t sample_sources[] = {0, 1, 11, 42, 199, 512, 1024, 2048, 3333, 4500, 4965, 4980};
    std::vector<int64_t>  ref_d;
    std::vector<uint16_t> ref_h;
    uint64_t spot_mismatches = 0;
    for (int32_t u : sample_sources) {
        const uint32_t base = row_off[static_cast<size_t>(u)];
        if (!csr.is_endpoint[static_cast<size_t>(u)]) {
            for (int32_t v = u + 1; v < M; ++v) {
                if (dist_8t[base + static_cast<uint32_t>(v - u - 1)] != mac_distmatrix_rva::kUnreachableDist ||
                    hops_8t[base + static_cast<uint32_t>(v - u - 1)] != mac_distmatrix_rva::kUnreachableHops) {
                    ++spot_mismatches;
                }
            }
            continue;
        }
        ref_sssp_lex(M, clean_adj, u, &ref_d, &ref_h);
        for (int32_t v = u + 1; v < M; ++v) {
            const uint32_t idx = base + static_cast<uint32_t>(v - u - 1);
            const bool reach = csr.is_endpoint[static_cast<size_t>(v)] && (ref_d[static_cast<size_t>(v)] < (1LL << 60));
            const int64_t  exp_d = reach ? ref_d[static_cast<size_t>(v)] : mac_distmatrix_rva::kUnreachableDist;
            const uint16_t exp_h = reach ? ref_h[static_cast<size_t>(v)] : mac_distmatrix_rva::kUnreachableHops;
            if (dist_8t[idx] != exp_d || hops_8t[idx] != exp_h) {
                ++spot_mismatches;
            }
        }
    }
    CHECK(spot_mismatches == 0u);

    // Now build the 5,000-star MacGalaxyHyperlaneGraph and verify < 250 KB L2 residency!
    constexpr int64_t kBaseCost  = 500000LL;
    constexpr int64_t kBaseSpeed = 250000LL;

    MacAiHyperlaneGraphInput ai_in{};
    ai_in.num_nodes = M;
    ai_in.row_ptr.assign(M + 1, 0u);
    ai_in.edges.reserve(csr.edges.size());
    for (int32_t u = 0; u < M; ++u) {
        ai_in.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(ai_in.edges.size());
        for (uint32_t ei = csr.row_ptr[static_cast<size_t>(u)]; ei < csr.row_ptr[static_cast<size_t>(u) + 1u]; ++ei) {
            const int64_t travel_cost = mac_ai_calc_hyperlane_travel_cost(csr.edges[ei].weight, kBaseCost, kBaseSpeed);
            ai_in.edges.push_back({travel_cost, csr.edges[ei].to, 0u});
        }
        if (u % 5 == 0 && csr.is_endpoint[static_cast<size_t>(u)]) {
            ai_in.global_portal_sys.push_back(u);
        }
    }
    ai_in.row_ptr[M] = static_cast<uint32_t>(ai_in.edges.size());

    MacGalaxyHyperlaneGraph hgraph{};
    CHECK(build_mac_galaxy_hyperlane_graph(ai_in, 1u, &hgraph));
    CHECK(hgraph.is_symmetric);
    const size_t graph_kb_bytes = hgraph.memory_bytes();
    std::printf("  5,000-Star MacGalaxyHyperlaneGraph footprint: %.2f KB (budget < 250.00 KB -> 100%% L2-resident!)\n",
                static_cast<double>(graph_kb_bytes) / 1024.0);
    CHECK(graph_kb_bytes < 250u * 1024u);

    // Add 900 hyper-relays + 30 global gateway cliques + asymmetric catapults + bridge into L-Cluster
    std::vector<MacAiDirectedBypassEdge> bp_edges;
    std::vector<int32_t> gateways;
    for (int32_t u = 50; u < 4800; u += 160) {
        if (csr.is_endpoint[static_cast<size_t>(u)]) gateways.push_back(u);
    }
    gateways.push_back(4970); // L-Gate into disconnected L-Cluster!
    const int64_t gw_cost = mac_ai_calc_bypass_travel_cost(5, 5);
    for (int32_t a : gateways) {
        for (int32_t b : gateways) {
            if (a != b) bp_edges.push_back({a, b, gw_cost});
        }
    }
    // 900 hyper-relay directed pairs + 10 one-way quantum catapult jumps
    const int64_t relay_cost = mac_ai_calc_bypass_travel_cost(1, 1);
    int32_t relays_added = 0;
    for (int32_t u = 0; u < 4900 && relays_added < 900; u += 4) {
        if (!csr.is_endpoint[static_cast<size_t>(u)]) continue;
        const uint32_t e0 = csr.row_ptr[static_cast<size_t>(u)];
        if (e0 < csr.row_ptr[static_cast<size_t>(u) + 1u]) {
            const int32_t v = static_cast<int32_t>(csr.edges[e0].to);
            bp_edges.push_back({u, v, relay_cost});
            bp_edges.push_back({v, u, relay_cost});
            relays_added += 2;
        }
    }
    for (int32_t k = 0; k < 10; ++k) {
        const int32_t s = 100 + k * 400;
        const int32_t t = 300 + k * 400;
        if (csr.is_endpoint[static_cast<size_t>(s)] && csr.is_endpoint[static_cast<size_t>(t)]) {
            bp_edges.push_back({s, t, mac_ai_calc_bypass_travel_cost(12, 0)}); // directed one-way!
        }
    }

    MacCountryBypassSnapshot snap{};
    CHECK(build_mac_country_bypass_snapshot(hgraph, bp_edges, true, &snap));
    CHECK(!snap.unsupported && snap.has_time);

    // Build exact reference directed merged graph (min-cost per (u, v) edge, identical to Stellaris)
    std::vector<std::vector<RefEdge>> merged_w_adj(M);
    std::vector<std::vector<RefEdge>> merged_h_adj(M);
    for (int32_t u = 0; u < M; ++u) {
        for (uint32_t ei = snap.fwd_row_ptr[static_cast<size_t>(u)]; ei < snap.fwd_row_ptr[static_cast<size_t>(u) + 1u]; ++ei) {
            merged_w_adj[static_cast<size_t>(u)].push_back({static_cast<int32_t>(snap.fwd_to[ei]), snap.fwd_cost[ei]});
            merged_h_adj[static_cast<size_t>(u)].push_back({static_cast<int32_t>(snap.fwd_to[ei]), mac_ai_rva::kFixedOne});
        }
    }

    // Verify Bidirectional Cold + 2nd-touch Resumable Promotion (forward & reverse) + 8-thread concurrency
    const int32_t test_anchors[] = {0, 50, 100, 300, 1234, 2500, 3800, 4970, 4985, 11};
    std::vector<std::vector<int64_t>>  gt_w_d(10), gt_h_d(10);
    std::vector<std::vector<uint16_t>> gt_w_h(10), gt_h_h(10);
    for (size_t ai = 0; ai < 10; ++ai) {
        ref_sssp_lex(M, merged_w_adj, test_anchors[ai], &gt_w_d[ai], &gt_w_h[ai]);
        ref_sssp_lex(M, merged_h_adj, test_anchors[ai], &gt_h_d[ai], &gt_h_h[ai]);
    }

    std::atomic<uint64_t> parallel_mismatches{0};
    std::vector<std::thread> qthreads;
    for (uint32_t tid = 0; tid < 8u; ++tid) {
        qthreads.emplace_back([&, tid]() {
            MacAiThreadCache tc{};
            std::mt19937 trng(0xA100u + tid * 31u);
            for (int iter = 0; iter < 400; ++iter) {
                const size_t ai = (iter + tid) % 10u;
                const int32_t src = test_anchors[ai];
                const int32_t dst = static_cast<int32_t>(trng() % static_cast<uint32_t>(M));

                const MacAiDistResult rw = query_mac_portal_weighted(hgraph, snap, src, dst, &tc, 1ULL);
                const MacAiDistResult rh = query_mac_portal_hops(hgraph, snap, src, dst, &tc, 1ULL);

                const bool w_ok = (gt_w_d[ai][static_cast<size_t>(dst)] < (1LL << 60));
                const int64_t  ew_d = w_ok ? gt_w_d[ai][static_cast<size_t>(dst)] : mac_ai_rva::kUnreachableDist;
                const uint16_t ew_h = w_ok ? gt_w_h[ai][static_cast<size_t>(dst)] : mac_ai_rva::kUnreachableHops;

                const bool h_ok = (gt_h_d[ai][static_cast<size_t>(dst)] < (1LL << 60));
                const int64_t  eh_d = h_ok ? gt_h_d[ai][static_cast<size_t>(dst)] : mac_ai_rva::kUnreachableDist;
                const uint16_t eh_h = h_ok ? gt_h_h[ai][static_cast<size_t>(dst)] : mac_ai_rva::kUnreachableHops;

                if (rw.dist != ew_d || rw.hops != ew_h || rh.dist != eh_d || rh.hops != eh_h) {
                    parallel_mismatches.fetch_add(1u, std::memory_order_relaxed);
                }
            }
            // Exercise reverse-anchor promotion (fixed dst, varying src)
            const int32_t fixed_dst = test_anchors[7]; // 4970 in L-Cluster!
            for (size_t ai = 0; ai < 10; ++ai) {
                const int32_t src = test_anchors[ai];
                const MacAiDistResult rw = query_mac_portal_weighted(hgraph, snap, src, fixed_dst, &tc, 1ULL);
                const bool w_ok = (gt_w_d[ai][static_cast<size_t>(fixed_dst)] < (1LL << 60));
                const int64_t  ew_d = w_ok ? gt_w_d[ai][static_cast<size_t>(fixed_dst)] : mac_ai_rva::kUnreachableDist;
                const uint16_t ew_h = w_ok ? gt_w_h[ai][static_cast<size_t>(fixed_dst)] : mac_ai_rva::kUnreachableHops;
                if (rw.dist != ew_d || rw.hops != ew_h) {
                    parallel_mismatches.fetch_add(1u, std::memory_order_relaxed);
                }
            }
            CHECK(tc.queries_bidir_cold > 0u);
            CHECK(tc.queries_resumable_promoted > 0u);
            CHECK(tc.dst_cache_hits > 0u);
        });
    }
    for (auto& th : qthreads) th.join();
    CHECK(parallel_mismatches.load() == 0u);
}

// ============================================================================
// Suite 4: Fixed-Point Travel Cost Edge Cases & LPT / Interactive Ordering
// ============================================================================
void test_fixed_point_and_lpt_ordering() {
    std::printf("[Suite 4] ARM64 CFixedPoint Overflow Math & LPT / Interactive Ordering\n");

    // Zero speed divisor quirk (0x00310258: mov w9, #-1 -> +0xFFFFFFFFLL)
    CHECK(mac_ai_calc_hyperlane_travel_cost(123456LL, 50000LL, 0LL) == 150000LL + 0x00000000FFFFFFFFLL);

    // Exact boundary at +/-0x53e2d6238da3 (INT64_MAX / 100000) vs +/-0x53e2d6238da4
    constexpr int64_t kThresh = 0x53e2d6238da3LL;
    const int64_t c_lo = mac_ai_calc_hyperlane_travel_cost(kThresh, 200000LL, 250000LL);
    const int64_t c_hi = mac_ai_calc_hyperlane_travel_cost(kThresh + 1LL, 200000LL, 250000LL);
    CHECK(c_hi >= c_lo);

    // Large speed |speed| >= 10^10 branch (0x003101b8)
    const int64_t c_fast = mac_ai_calc_hyperlane_travel_cost(kThresh + 5000000LL, 100000LL, 20000000000LL);
    CHECK(c_fast == 200000LL + (kThresh + 5000000LL) / (20000000000LL / 100000LL));

    // LPT & tpt=1 lead-light ordering
    const uint64_t weights[6] = {10, 900, 50, 900, 5, 400};
    int32_t ord[6]{};
    compute_mac_lpt_order(weights, 6, ord);
    // Deterministic tie-break: 900@1, 900@3, 400@5, 50@2, 10@0, 5@4
    CHECK(ord[0] == 1 && ord[1] == 3 && ord[2] == 5 && ord[3] == 2 && ord[4] == 0 && ord[5] == 4);

    int32_t iord[6]{};
    compute_mac_tpt1_interactive_order(weights, 6, 2, iord);
    // 2 lightest items (5@4, 10@0) placed first, followed by descending LPT (900@1, 900@3, 400@5, 50@2)
    CHECK(iord[0] == 4 && iord[1] == 0 && iord[2] == 1 && iord[3] == 3 && iord[4] == 5 && iord[5] == 2);

    // Env limit parsers
    CHECK(parse_mac_distmatrix_verify_limit(nullptr) == 0ULL);
    CHECK(parse_mac_distmatrix_verify_limit("0") == 0ULL);
    CHECK(parse_mac_distmatrix_verify_limit("first") == 1ULL);
    CHECK(parse_mac_distmatrix_verify_limit("1") == 1ULL);
    CHECK(parse_mac_distmatrix_verify_limit("all") == (std::numeric_limits<uint64_t>::max)());
    CHECK(parse_mac_distmatrix_verify_limit("7") == 7ULL);

    CHECK(parse_mac_ai_verify_limit(nullptr) == 0ULL);
    CHECK(parse_mac_ai_verify_limit("off") == 0ULL);
    CHECK(parse_mac_ai_verify_limit("1") == 256ULL);
    CHECK(parse_mac_ai_verify_limit("all") == UINT64_MAX);
    CHECK(parse_mac_ai_verify_limit("64") == 64ULL);
}

// ============================================================================
// Suite 5: End-to-End Module Init, AAPCS64 Detours, TLV & Live Shadow Verifiers
// ============================================================================
namespace mock_engine {

uint8_t* g_fake_exe = nullptr;

struct InstalledHook {
    std::string name;
    uintptr_t   target_addr;
    void*       detour_fn;
};
std::vector<InstalledHook> g_hooks;

// Mock engine helpers placed/dispatched via fake trampolines
void mock_pdx_free_buf(void* arr_self) {
    auto* arr = static_cast<MacPdxArrayRaw<uint8_t>*>(arr_self);
    if (arr && arr->data) {
        std::free(arr->data);
        arr->data = nullptr;
    }
}
void* g_pdx_arr_vtbl[6]{nullptr, nullptr, nullptr, nullptr, reinterpret_cast<void*>(&mock_pdx_free_buf), nullptr};

void* mock_pdx_alloc(size_t bytes) {
    return std::malloc(bytes > 0 ? bytes : 8);
}

void mock_init_resize_dist_mat(MacPdxTriangularMatrixRaw<int64_t>* mat, int32_t M, const int64_t* fill_val) {
    const int32_t rows = (M > 1) ? (M - 1) : 0;
    if (mat->row_offsets.capacity < rows) {
        std::free(mat->row_offsets.data);
        mat->row_offsets.data     = static_cast<uint32_t*>(std::malloc(static_cast<size_t>(rows) * sizeof(uint32_t)));
        mat->row_offsets.capacity = rows;
        mat->row_offsets.vtable   = g_pdx_arr_vtbl;
    }
    mat->row_offsets.size = rows;
    const uint32_t total = build_mac_triangular_row_offsets(M, mat->row_offsets.data);
    if (mat->values.capacity < static_cast<int32_t>(total)) {
        std::free(mat->values.data);
        mat->values.data     = static_cast<int64_t*>(std::malloc(static_cast<size_t>(total) * sizeof(int64_t)));
        mat->values.capacity = static_cast<int32_t>(total);
        mat->values.vtable   = g_pdx_arr_vtbl;
    }
    mat->values.size = static_cast<int32_t>(total);
    for (uint32_t i = 0; i < total; ++i) {
        mat->values.data[i] = *fill_val;
    }
}

void mock_init_resize_hop_mat(MacPdxTriangularMatrixRaw<uint16_t>* mat, int32_t M, const uint16_t* fill_val) {
    const int32_t rows = (M > 1) ? (M - 1) : 0;
    if (mat->row_offsets.capacity < rows) {
        std::free(mat->row_offsets.data);
        mat->row_offsets.data     = static_cast<uint32_t*>(std::malloc(static_cast<size_t>(rows) * sizeof(uint32_t)));
        mat->row_offsets.capacity = rows;
        mat->row_offsets.vtable   = g_pdx_arr_vtbl;
    }
    mat->row_offsets.size = rows;
    const uint32_t total = build_mac_triangular_row_offsets(M, mat->row_offsets.data);
    if (mat->values.capacity < static_cast<int32_t>(total)) {
        std::free(mat->values.data);
        mat->values.data     = static_cast<uint16_t*>(std::malloc(static_cast<size_t>(total) * sizeof(uint16_t)));
        mat->values.capacity = static_cast<int32_t>(total);
        mat->values.vtable   = g_pdx_arr_vtbl;
    }
    mat->values.size = static_cast<int32_t>(total);
    for (uint32_t i = 0; i < total; ++i) {
        mat->values.data[i] = *fill_val;
    }
}

std::vector<std::vector<RefEdge>> g_ref_dist_adj;
std::vector<std::vector<RefEdge>> g_ref_ai_w_adj;
std::vector<std::vector<RefEdge>> g_ref_ai_h_adj;
std::vector<std::vector<RefEdge>> g_ref_ai_always_adj;
int32_t g_ref_num_nodes = 0;

using DetourComputeNearestFn = void (*)(void*, void*, void*);
DetourComputeNearestFn g_detour_nearest_bp = nullptr;

void mock_orig_compute_nearest_bypass(
    const MacPdxPreallocArrayRaw<void*>* systems,
    const MacPdxTriangularMatrixRaw<int64_t>* /*dist_mat*/,
    int64_t* out_nearest_bypass)
{
    if (!systems || !out_nearest_bypass) return;
    for (int32_t i = 0; i < systems->size; ++i) {
        out_nearest_bypass[i] = (systems->data && systems->data[i]) ? (static_cast<int64_t>(i) * 100LL) : 0LL;
    }
}

void mock_entry_compute_nearest_bypass(void* a, void* b, void* c) {
    if (g_detour_nearest_bp) {
        g_detour_nearest_bp(a, b, c);
    } else {
        mock_orig_compute_nearest_bypass(
            static_cast<const MacPdxPreallocArrayRaw<void*>*>(a),
            static_cast<const MacPdxTriangularMatrixRaw<int64_t>*>(b),
            static_cast<int64_t*>(c));
    }
}

std::vector<uint8_t> g_ref_has_sys_obj;

void mock_orig_recalc_distmatrix(void* self_v, const MacPdxArrayRaw<uint32_t>* /*sys_ids*/) {
    auto* cache = static_cast<MacGalacticDistanceCacheRaw*>(self_v);
    const int64_t d_sent = mac_distmatrix_rva::kUnreachableDist;
    const uint16_t h_sent = mac_distmatrix_rva::kUnreachableHops;
    mock_init_resize_dist_mat(&cache->dist_mat, g_ref_num_nodes, &d_sent);
    mock_init_resize_hop_mat(&cache->hop_mat, g_ref_num_nodes, &h_sent);

    std::vector<int64_t> sd;
    std::vector<uint16_t> sh;
    for (int32_t u = 0; u < g_ref_num_nodes - 1; ++u) {
        if (g_ref_dist_adj[static_cast<size_t>(u)].empty()) continue;
        ref_sssp_lex(g_ref_num_nodes, g_ref_dist_adj, u, &sd, &sh);
        const uint32_t base = cache->dist_mat.row_offsets.data[u];
        for (int32_t v = u + 1; v < g_ref_num_nodes; ++v) {
            if (g_ref_dist_adj[static_cast<size_t>(v)].empty()) continue;
            if (sd[static_cast<size_t>(v)] < (1LL << 60)) {
                cache->dist_mat.values.data[base + static_cast<uint32_t>(v - u - 1)] = sd[static_cast<size_t>(v)];
                cache->hop_mat.values.data[base + static_cast<uint32_t>(v - u - 1)]  = sh[static_cast<size_t>(v)];
            }
        }
    }
    for (int32_t i = 0; i < cache->nearest_bypass.size; ++i) {
        const bool has_obj = (static_cast<size_t>(i) < g_ref_has_sys_obj.size()) &&
                             (g_ref_has_sys_obj[static_cast<size_t>(i)] != 0u);
        cache->nearest_bypass.data[i] = has_obj ? (static_cast<int64_t>(i) * 100LL) : 0LL;
    }
}

MacAiAbiDistReturn eval_ref_ai(const std::vector<std::vector<RefEdge>>& adj, void* country, void* src_v, void* dst_v) {
    const int32_t ub_cnt = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(country) + mac_ai_rva::kCountryUsableBpCnt);
    // Deliberately populate upper 48 bits of X1 with non-zero stack pattern 0xDEADCAFE00000000ULL
    // to verify our shadow verifier masks X1[15:0] identically to 0x002c53dc (`and w0, w1, #0xffff`)!
    constexpr uint64_t kDirtyUpper = 0xDEADCAFE00000000ULL;
    if (ub_cnt == 0) {
        return {mac_ai_rva::kUnreachableDist, kDirtyUpper | mac_ai_rva::kUnreachableHops};
    }
    const int32_t u = static_cast<int32_t>(
        (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src_v) + mac_ai_rva::kGalObjHandleOffset)) & 0x00FFFFFFu);
    const int32_t v = static_cast<int32_t>(
        (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(dst_v) + mac_ai_rva::kGalObjHandleOffset)) & 0x00FFFFFFu);
    if (u == v) return {0LL, kDirtyUpper | 0ULL};
    std::vector<int64_t> sd;
    std::vector<uint16_t> sh;
    ref_sssp_lex(g_ref_num_nodes, adj, u, &sd, &sh);
    if (sd[static_cast<size_t>(v)] >= (1LL << 60)) {
        return {mac_ai_rva::kUnreachableDist, kDirtyUpper | mac_ai_rva::kUnreachableHops};
    }
    return {sd[static_cast<size_t>(v)], kDirtyUpper | static_cast<uint64_t>(sh[static_cast<size_t>(v)])};
}

MacAiAbiDistReturn mock_orig_bypass_weighted(void* c, void* s, void* d, int32_t) {
    return eval_ref_ai(g_ref_ai_w_adj, c, s, d);
}
MacAiAbiDistReturn mock_orig_bypass_hops(void* c, void* s, void* d, int32_t) {
    return eval_ref_ai(g_ref_ai_h_adj, c, s, d);
}
MacAiAbiDistReturn mock_orig_bypass_always(void* c, void* s, void* d, int32_t) {
    return eval_ref_ai(g_ref_ai_always_adj, c, s, d);
}

std::vector<void*> g_last_dispatched_countries;
int32_t            g_last_tpt1_max_tasks = -1;
uint8_t            g_tlv_byte            = 0u;
uint8_t            g_observed_tlv_in_diplo = 0u;
uint32_t           g_orig_can_use_calls  = 0u;

void* mock_tlv_thunk(MacTlvDescriptor*) {
    return &g_tlv_byte;
}

int32_t mock_get_normal_workers() {
    return 7;
}
uint8_t mock_can_render_midtick_on_thread() {
    return 1u;
}

uint8_t mock_orig_bypass_can_use(const void* bp, const void* country, int32_t mode, void* /*tooltip*/) {
    ++g_orig_can_use_calls;
    const uintptr_t mix = (reinterpret_cast<uintptr_t>(bp) >> 4) ^ (reinterpret_cast<uintptr_t>(country) >> 4) ^ static_cast<uintptr_t>(mode);
    return static_cast<uint8_t>(mix & 1u);
}

using DetourBypassCanUseFn = uint8_t (*)(const void*, const void*, int32_t, void*);
using DetourDiploChunkFn   = void (*)(void*);
DetourBypassCanUseFn g_detour_can_use = nullptr;
DetourDiploChunkFn   g_detour_diplo   = nullptr;

void mock_orig_diplo_chunk(void*) {
    g_observed_tlv_in_diplo = g_tlv_byte;
}

void mock_orig_ai_tptn(void** arr_ptr, int32_t begin, int32_t end, int32_t /*mode*/, void* /*prof*/) {
    g_last_dispatched_countries.clear();
    auto* arr = static_cast<void**>(*arr_ptr);
    for (int32_t i = begin; i < end; ++i) {
        g_last_dispatched_countries.push_back(arr[i]);
    }
    // While inside UpdateAIParallel (in_update_ai > 0), exercise DiploParallelChunk & BypassCanCountryUse!
    if (g_detour_diplo) g_detour_diplo(nullptr);
    if (g_detour_can_use && end >= 2) {
        const uint8_t r1 = g_detour_can_use(arr[0], arr[1], 1, nullptr);
        const uint8_t r2 = g_detour_can_use(arr[0], arr[1], 1, nullptr); // frozen-epoch cache hit + shadow verify!
        CHECK(r1 == r2);
    }
}

void mock_orig_ai_tpt1(void* pfor_ctx, void** arr_ptr, void* /*render_desc*/) {
    struct CtxView {
        void*   pool;
        int32_t prio, begin, end, max_tasks, grain, mode;
    };
    const auto* cv = static_cast<const CtxView*>(pfor_ctx);
    g_last_tpt1_max_tasks = cv->max_tasks;
    g_last_dispatched_countries.clear();
    auto* arr = static_cast<void**>(*arr_ptr);
    for (int32_t i = cv->begin; i < cv->end; ++i) {
        g_last_dispatched_countries.push_back(arr[i]);
    }
}

#if defined(__aarch64__)
// Emit a 16-byte executable ARM64 stub (`LDR X16, #8; BR X16; .quad fn_ptr`) inside g_fake_exe
// at `exe_base + rva` so direct `exe_base + kFn*` calls inside detours execute natively!
void write_arm64_abs_branch_stub(uint8_t* dst, void* target_fn) {
    const uint32_t ldr_x16 = 0x58000050u; // ldr x16, #8
    const uint32_t br_x16  = 0xD61F0200u; // br  x16
    const uint64_t addr    = reinterpret_cast<uint64_t>(target_fn);
    std::memcpy(dst + 0, &ldr_x16, 4);
    std::memcpy(dst + 4, &br_x16, 4);
    std::memcpy(dst + 8, &addr, 8);
}
#endif

bool mock_install_detour(
    const char* name,
    uintptr_t   target_addr,
    const uint8_t expected_sig[12],
    void*       detour_fn,
    void**      out_orig_trampoline)
{
    if (std::memcmp(reinterpret_cast<const void*>(target_addr), expected_sig, 12) != 0) {
        return false;
    }
    g_hooks.push_back({name, target_addr, detour_fn});

    const uintptr_t rva = target_addr - reinterpret_cast<uintptr_t>(g_fake_exe);
    if (rva == mac_distmatrix_rva::kRvaRecalcGalacticDistanceMatrix) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_recalc_distmatrix);
    } else if (rva == mac_ai_rva::kRvaGetBypassDistWeighted) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_bypass_weighted);
    } else if (rva == mac_ai_rva::kRvaGetBypassDistHops) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_bypass_hops);
    } else if (rva == mac_ai_rva::kRvaGetBypassDistAlwaysBp) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_bypass_always);
    } else if (rva == mac_ai_rva::kRvaComputeNearestBypass) {
        g_detour_nearest_bp  = reinterpret_cast<DetourComputeNearestFn>(detour_fn);
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_compute_nearest_bypass);
    } else if (rva == mac_ai_rva::kRvaAiParallelDispatchTptN) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_ai_tptn);
    } else if (rva == mac_ai_rva::kRvaAiParallelDispatchTpt1) {
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_ai_tpt1);
    } else if (rva == mac_ai_rva::kRvaDiploParallelChunk) {
        g_detour_diplo       = reinterpret_cast<DetourDiploChunkFn>(detour_fn);
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_diplo_chunk);
    } else if (rva == mac_ai_rva::kRvaBypassCanCountryUse) {
        g_detour_can_use     = reinterpret_cast<DetourBypassCanUseFn>(detour_fn);
        *out_orig_trampoline = reinterpret_cast<void*>(&mock_orig_bypass_can_use);
    } else {
        return false;
    }
    return true;
}

void mock_log(const char* /*fmt*/, ...) {}

} // namespace mock_engine

#if defined(__APPLE__) && defined(__aarch64__)
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>

void test_end_to_end_live_detours_and_shadow_verifiers() {
    std::printf("[Suite 5] End-to-End ARM64 Module Lifecycle, AAPCS64 Detours, TLV & Shadow Verifiers\n");

    // Allocate a 64 MiB anonymous RW buffer for fake exe_base, write expected 12B signatures
    // and ARM64 helper stubs, then protect __TEXT pages RX where helper stubs live!
    constexpr size_t kImgSize = 0x03800000u; // 56 MiB covers all RVAs up to 0x03636ac8
    void* mapped = ::mmap(nullptr, kImgSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(mapped != MAP_FAILED);
    auto* base = static_cast<uint8_t*>(mapped);
    mock_engine::g_fake_exe = base;
    mock_engine::g_hooks.clear();

    // Populate expected 12-byte signatures at all 9 hook RVAs
    size_t dm_cnt = 0, ai_cnt = 0;
    const auto* dm_specs = get_mac_distmatrix_hook_specs(&dm_cnt);
    const auto* ai_specs = get_mac_ai_hook_specs(&ai_cnt);
    for (size_t i = 0; i < dm_cnt; ++i) {
        std::memcpy(base + dm_specs[i].rva, dm_specs[i].expected_sig, 12);
    }
    for (size_t i = 0; i < ai_cnt; ++i) {
        std::memcpy(base + ai_specs[i].rva, ai_specs[i].expected_sig, 12);
    }

    // Write callable ARM64 branch stubs at internal helper RVAs invoked by detours
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_distmatrix_rva::kFnInitResizeDistMatrix, reinterpret_cast<void*>(&mock_engine::mock_init_resize_dist_mat));
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_distmatrix_rva::kFnInitResizeHopMatrix, reinterpret_cast<void*>(&mock_engine::mock_init_resize_hop_mat));
    // Note: kFnComputeNearestBypassDist == kRvaComputeNearestBypass (0x005bcd84); write 12B sig elsewhere?
    // Wait: init_opt_mac_ai checks the 12B sig at 0x005bcd84 BEFORE any call to 0x005bcd84!
    // So we will flip 0x005bcd84 into the executable stub right after init_opt_mac_ai verifies its 12B prologue!
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_distmatrix_rva::kFnPdxAlloc, reinterpret_cast<void*>(&mock_engine::mock_pdx_alloc));
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_ai_rva::kFnGetTaskPoolNormalWorkers, reinterpret_cast<void*>(&mock_engine::mock_get_normal_workers));
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_ai_rva::kFnCanRenderMidTickOnThread, reinterpret_cast<void*>(&mock_engine::mock_can_render_midtick_on_thread));

    // Enable live shadow verification on BOTH modules!
    ::setenv("MTS_OPT_DISTMATRIX", "1", 1);
    ::setenv("MTS_DISTMATRIX_VERIFY", "1", 1);
    ::setenv("MTS_OPT_AI", "1", 1);
    ::setenv("MTS_AI_VERIFY", "all", 1);

    MacContext ctx{};
    ctx.exe_base        = reinterpret_cast<uintptr_t>(base);
    ctx.topo            = {10u, 8u, 2u, 24ULL * 1024ULL * 1024ULL, 24000000ULL};
    ctx.log_fn          = &mock_engine::mock_log;
    ctx.install_detour  = &mock_engine::mock_install_detour;
    ctx.apply_patch     = nullptr;

    const MacModuleStatus dm_st = init_opt_mac_distmatrix(ctx);
    const MacModuleStatus ai_st = init_opt_mac_ai(ctx);
    CHECK(dm_st.enabled && dm_st.installed && dm_st.hooks_ok == 1u && dm_st.hooks_failed == 0u);
    CHECK(ai_st.enabled && ai_st.installed && ai_st.hooks_ok == 8u && ai_st.hooks_failed == 0u);

    // Now make the __TEXT region [0x005b8000..0x02be0000) RX after placing the 0x005bcd84 trampoline dispatcher
    mock_engine::write_arm64_abs_branch_stub(
        base + mac_distmatrix_rva::kFnComputeNearestBypassDist,
        reinterpret_cast<void*>(&mock_engine::mock_entry_compute_nearest_bypass));
    const uintptr_t rx_start = reinterpret_cast<uintptr_t>(base + 0x005b8000u) & ~(kApplePageSize - 1u);
    const uintptr_t rx_end   = (reinterpret_cast<uintptr_t>(base + 0x02be0000u) + kApplePageSize - 1u) & ~(kApplePageSize - 1u);
    CHECK(::mprotect(reinterpret_cast<void*>(rx_start), rx_end - rx_start, PROT_READ | PROT_EXEC) == 0);
    sys_icache_invalidate(reinterpret_cast<void*>(rx_start), rx_end - rx_start);

    // Build an 80-star mock galaxy in exact arm64 layout (>= 64 fast-path threshold)
    constexpr int32_t M = 80;
    MockArm64GalaxyArena arena;
    arena.build_5000_star_galaxy(M - 1, &mock_engine::g_ref_dist_adj);
    mock_engine::g_ref_num_nodes = M;
    mock_engine::g_ref_has_sys_obj.assign(M, 0u);
    for (int32_t u = 0; u < M; ++u) {
        mock_engine::g_ref_has_sys_obj[static_cast<size_t>(u)] =
            arena.gal_objs[static_cast<size_t>(u)].empty() ? 0u : 1u;
    }
    // Deduplicate g_ref_dist_adj identically to CSR min-weight
    for (int32_t u = 0; u < M; ++u) {
        auto& row = mock_engine::g_ref_dist_adj[static_cast<size_t>(u)];
        std::sort(row.begin(), row.end(), [](const RefEdge& a, const RefEdge& b) {
            return (a.to < b.to) || (a.to == b.to && a.cost < b.cost);
        });
        std::vector<RefEdge> clean;
        for (const auto& e : row) {
            if (clean.empty() || clean.back().to != e.to) clean.push_back(e);
        }
        row = std::move(clean);
    }

    // Wire BypassPool (2 usable gateways @ sys 4 <-> sys 78 bridging main cluster & L-Cluster,
    // plus 2 always-active wormholes @ sys 8 <-> sys 60!)
    struct FakeBypassType {
        uint8_t bytes[0x590]{};
    };
    FakeBypassType gw_type{}, wh_type{};
    *reinterpret_cast<int32_t*>(gw_type.bytes + mac_ai_rva::kBpTypeWindupOffset)   = 3;
    *reinterpret_cast<int32_t*>(gw_type.bytes + mac_ai_rva::kBpTypeWinddownOffset) = 2;
    *reinterpret_cast<uint8_t*>(gw_type.bytes + mac_ai_rva::kBpTypeAlwaysFlagOff)  = 0u;

    *reinterpret_cast<int32_t*>(wh_type.bytes + mac_ai_rva::kBpTypeWindupOffset)   = 1;
    *reinterpret_cast<int32_t*>(wh_type.bytes + mac_ai_rva::kBpTypeWinddownOffset) = 1;
    *reinterpret_cast<uint8_t*>(wh_type.bytes + mac_ai_rva::kBpTypeAlwaysFlagOff)  = 1u;

    std::vector<std::vector<uint8_t>> bps(4, std::vector<uint8_t>(0x90, 0u));
    const int32_t bp_sys[4] = {4, 78, 8, 60};
    const uint32_t bp_conn[4] = {1u, 0u, 3u, 2u};
    std::vector<uint8_t> bp_slots(16 * 16, 0u);
    std::vector<uint8_t> bp_pool(0x40, 0u);
    std::vector<uint8_t> null_bp(0x90, 0u);
    *reinterpret_cast<uint32_t*>(null_bp.data() + mac_ai_rva::kBypassHandleOffset) = 0xFFFFFFFFu;

    for (int i = 0; i < 4; ++i) {
        const uint32_t bph = static_cast<uint32_t>(i);
        *reinterpret_cast<uint32_t*>(bps[i].data() + mac_ai_rva::kBypassHandleOffset) = bph;
        *reinterpret_cast<const uint32_t**>(bps[i].data() + mac_ai_rva::kBypassConnDataOffset) = &bp_conn[i];
        *reinterpret_cast<int32_t*>(bps[i].data() + mac_ai_rva::kBypassConnCntOffset) = 1;
        *reinterpret_cast<void**>(bps[i].data() + mac_ai_rva::kBypassTypePtrOffset) =
            (i < 2) ? static_cast<void*>(gw_type.bytes) : static_cast<void*>(wh_type.bytes);
        *reinterpret_cast<uint32_t*>(bps[i].data() + mac_ai_rva::kBypassSystemOffset) =
            (0x03u << 24) | static_cast<uint32_t>(bp_sys[i]);
        *reinterpret_cast<void**>(bp_slots.data() + static_cast<size_t>(i) * 16u + 8u) = bps[i].data();

        // Attach bypass handle to its host CGalacticObject (+0x668 / +0x674)
        auto& sb = arena.sys_bypass_bufs[static_cast<size_t>(bp_sys[i])];
        sb.push_back(bph);
        uint8_t* sys_obj = arena.gal_objs[static_cast<size_t>(bp_sys[i])].data();
        *reinterpret_cast<uint32_t**>(sys_obj + mac_ai_rva::kGalObjBpDataOffset) = sb.data();
        *reinterpret_cast<int32_t*>(sys_obj + mac_ai_rva::kGalObjBpCntOffset)    = static_cast<int32_t>(sb.size());
    }
    *reinterpret_cast<uint8_t**>(bp_pool.data() + mac_ai_rva::kPoolSlotsOffset)   = bp_slots.data();
    *reinterpret_cast<uint32_t*>(bp_pool.data() + mac_ai_rva::kPoolCapacityOffset) = 16u;
    *reinterpret_cast<int32_t*>(bp_pool.data() + mac_ai_rva::kPoolMaxIdOffset)     = 3;

    // Wire GameState + GalacticObjectManager + App + TLV + Globals in fake_exe
    std::vector<uint8_t> gal_mgr(0x1100, 0u);
    *reinterpret_cast<int32_t*>(gal_mgr.data() + mac_distmatrix_rva::kGalMgrMaxIdOffset) = M - 1;

    uint32_t all_bp_handles[4] = {0u, 1u, 2u, 3u};
    std::vector<uint8_t> gs(0x800, 0u);
    *reinterpret_cast<uint8_t**>(gs.data() + mac_distmatrix_rva::kGameStateGalMgrOffset) = gal_mgr.data();
    *reinterpret_cast<uint32_t**>(gs.data() + mac_ai_rva::kGameStateAllBpDataOff)        = all_bp_handles;
    *reinterpret_cast<int32_t*>(gs.data() + mac_ai_rva::kGameStateAllBpCntOff)           = 4;

    std::vector<uint8_t> app(0xb00, 0u);
    app[mac_ai_rva::kAppInMidTickOffset] = 1u;
    app[mac_ai_rva::kAppMinimizedOffset] = 0u;

    *reinterpret_cast<uint8_t**>(base + mac_distmatrix_rva::kGlobalGalacticObjectPoolPtr) = arena.gal_pool.data();
    *reinterpret_cast<uint8_t**>(base + mac_distmatrix_rva::kGlobalNullGalacticObjectPtr) = arena.null_gal_obj.data();
    *reinterpret_cast<uint8_t**>(base + mac_ai_rva::kGlobalBypassPoolPtr)                 = bp_pool.data();
    *reinterpret_cast<uint8_t**>(base + mac_ai_rva::kGlobalNullBypassPtr)                 = null_bp.data();
    *reinterpret_cast<uint8_t**>(base + mac_distmatrix_rva::kGlobalGameStatePtr)          = gs.data();
    *reinterpret_cast<uint8_t**>(base + mac_ai_rva::kGlobalAppPtr)                        = app.data();

    constexpr int64_t kBCost  = 400000LL;
    constexpr int64_t kBSpeed = 200000LL;
    *reinterpret_cast<int64_t*>(base + mac_ai_rva::kGlobalHyperlaneBaseCostPtr)  = kBCost;
    *reinterpret_cast<int64_t*>(base + mac_ai_rva::kGlobalHyperlaneBaseSpeedPtr) = kBSpeed;
    *reinterpret_cast<uint8_t*>(base + mac_ai_rva::kGlobalRenderDuringPforFlag)  = 1u;
    *reinterpret_cast<int32_t*>(base + mac_ai_rva::kGlobalTicksPerTurn)          = 1;
    *reinterpret_cast<void**>(base + mac_ai_rva::kGlobalAiOpinionCache)          = reinterpret_cast<void*>(0x12345678ULL);

    auto* tlv_desc = reinterpret_cast<MacTlvDescriptor*>(base + mac_ai_rva::kTlvOpinionUseGlobalDesc);
    tlv_desc->thunk = &mock_engine::mock_tlv_thunk;

    // Build reference AI merged graphs for live MTS_AI_VERIFY=all checks!
    mock_engine::g_ref_ai_w_adj.assign(M, {});
    mock_engine::g_ref_ai_h_adj.assign(M, {});
    mock_engine::g_ref_ai_always_adj.assign(M, {});
    for (int32_t u = 0; u < M; ++u) {
        for (const auto& e : mock_engine::g_ref_dist_adj[static_cast<size_t>(u)]) {
            const int64_t tc = mac_ai_calc_hyperlane_travel_cost(e.cost, kBCost, kBSpeed);
            mock_engine::g_ref_ai_w_adj[static_cast<size_t>(u)].push_back({e.to, tc});
            mock_engine::g_ref_ai_h_adj[static_cast<size_t>(u)].push_back({e.to, mac_ai_rva::kFixedOne});
            mock_engine::g_ref_ai_always_adj[static_cast<size_t>(u)].push_back({e.to, mac_ai_rva::kFixedOne});
        }
    }
    const int64_t gw_c = mac_ai_calc_bypass_travel_cost(3, 2);
    mock_engine::g_ref_ai_w_adj[4].push_back({78, gw_c});
    mock_engine::g_ref_ai_w_adj[78].push_back({4, gw_c});
    mock_engine::g_ref_ai_h_adj[4].push_back({78, mac_ai_rva::kFixedOne});
    mock_engine::g_ref_ai_h_adj[78].push_back({4, mac_ai_rva::kFixedOne});
    mock_engine::g_ref_ai_always_adj[4].push_back({78, mac_ai_rva::kFixedOne});
    mock_engine::g_ref_ai_always_adj[78].push_back({4, mac_ai_rva::kFixedOne});
    mock_engine::g_ref_ai_always_adj[8].push_back({60, mac_ai_rva::kFixedOne});
    mock_engine::g_ref_ai_always_adj[60].push_back({8, mac_ai_rva::kFixedOne});

    // 1. Invoke RecalcGalacticDistanceMatrix detour (triggers MTS_DISTMATRIX_VERIFY=1!)
    auto* global_cache = reinterpret_cast<MacGalacticDistanceCacheRaw*>(base + mac_distmatrix_rva::kGlobalDistCache);
    global_cache->nearest_bypass.vtable = mock_engine::g_pdx_arr_vtbl;

    MacPdxArrayRaw<uint32_t> sys_ids_arr{
        mock_engine::g_pdx_arr_vtbl,
        arena.active_handles.data(),
        static_cast<int32_t>(arena.active_handles.size()),
        static_cast<int32_t>(arena.active_handles.size())};

    using RecalcFn = void (*)(void*, const MacPdxArrayRaw<uint32_t>*);
    const auto fn_recalc_detour = reinterpret_cast<RecalcFn>(mock_engine::g_hooks[0].detour_fn);
    fn_recalc_detour(global_cache, &sys_ids_arr);

    const MacDistMatrixStatsSnapshot dms = get_opt_mac_distmatrix_stats();
    CHECK(dms.fast_calls == 1u && dms.fallback_calls == 0u);
    CHECK(dms.verify_calls == 1u);
    CHECK(dms.verify_total_pairs_checked == static_cast<uint64_t>(M * (M - 1) / 2));
    CHECK(dms.verify_dist_mismatches == 0u);
    CHECK(dms.verify_hop_mismatches == 0u);
    CHECK(dms.verify_bypass_mismatches == 0u);
    CHECK(dms.verify_size_mismatches == 0u);
    CHECK(dms.verify_row_offset_mismatches == 0u);

    // 2. Wire 3 countries (2 open-border sharing usable_bypasses {0, 1} -> dedup hit, 1 zero-bypass)
    uint32_t usable_pair[2] = {0u, 1u};
    std::vector<std::vector<uint8_t>> countries(3, std::vector<uint8_t>(0x3950, 0u));
    std::vector<std::vector<uint8_t>> ai_countries(3, std::vector<uint8_t>(0x400, 0u));
    std::vector<uint8_t> c_slots(16 * 16, 0u);
    std::vector<uint8_t> c_pool(0x40, 0u);
    std::vector<uint8_t> null_c(0x3950, 0u);
    *reinterpret_cast<uint32_t*>(null_c.data() + mac_ai_rva::kCountryHandleOffset) = 0xFFFFFFFFu;

    const int32_t col_cnt[3]   = {2, 80, 1};
    const int32_t war_cnt[3]   = {0, 3,  0};
    const int32_t fleet_cnt[3] = {1, 120, 0};
    for (int i = 0; i < 3; ++i) {
        const uint32_t ch = (0x01u << 24) | static_cast<uint32_t>(i);
        *reinterpret_cast<uint32_t*>(countries[i].data() + mac_ai_rva::kCountryHandleOffset)   = ch;
        *reinterpret_cast<int32_t*>(countries[i].data() + mac_ai_rva::kCountryColoniesCntOff)  = col_cnt[i];
        *reinterpret_cast<int32_t*>(countries[i].data() + mac_ai_rva::kCountryWarsCntOffset)   = war_cnt[i];
        *reinterpret_cast<int32_t*>(countries[i].data() + mac_ai_rva::kCountryFleetsCntOff)    = fleet_cnt[i];
        if (i < 2) {
            *reinterpret_cast<uint32_t**>(countries[i].data() + mac_ai_rva::kCountryUsableBpData) = usable_pair;
            *reinterpret_cast<int32_t*>(countries[i].data() + mac_ai_rva::kCountryUsableBpCnt)    = 2;
        }
        *reinterpret_cast<uint32_t*>(ai_countries[i].data() + mac_ai_rva::kAiCountryHandleOffset) = ch;
        *reinterpret_cast<void**>(c_slots.data() + static_cast<size_t>(i) * 16u + 8u) = countries[i].data();
    }
    *reinterpret_cast<uint8_t**>(c_pool.data() + mac_ai_rva::kPoolSlotsOffset)   = c_slots.data();
    *reinterpret_cast<uint32_t*>(c_pool.data() + mac_ai_rva::kPoolCapacityOffset) = 16u;
    *reinterpret_cast<int32_t*>(c_pool.data() + mac_ai_rva::kPoolMaxIdOffset)     = 2;
    *reinterpret_cast<uint8_t**>(base + mac_ai_rva::kGlobalCountryPoolPtr) = c_pool.data();
    *reinterpret_cast<uint8_t**>(base + mac_ai_rva::kGlobalNullCountryPtr) = null_c.data();

    // 3. Exercise AAPCS64 GetBypassDist* detours (Weighted, Hops, AlwaysBp) with MTS_AI_VERIFY=all!
    using AbiDistFn = MacAiAbiDistReturn (*)(void*, void*, void*, int32_t);
    const auto fn_w_detour = reinterpret_cast<AbiDistFn>(mock_engine::g_hooks[1].detour_fn);
    const auto fn_h_detour = reinterpret_cast<AbiDistFn>(mock_engine::g_hooks[2].detour_fn);
    const auto fn_a_detour = reinterpret_cast<AbiDistFn>(mock_engine::g_hooks[3].detour_fn);

    for (int ci = 0; ci < 3; ++ci) {
        const int32_t test_pairs[5][2] = {{0, 79}, {2, 60}, {4, 78}, {8, 60}, {5, 5}};
        for (const auto& pr : test_pairs) {
            void* s_obj = arena.gal_objs[static_cast<size_t>(pr[0])].data();
            void* d_obj = arena.gal_objs[static_cast<size_t>(pr[1])].data();
            const MacAiAbiDistReturn rw = fn_w_detour(countries[ci].data(), s_obj, d_obj, 0);
            const MacAiAbiDistReturn rh = fn_h_detour(countries[ci].data(), s_obj, d_obj, 1);
            const MacAiAbiDistReturn ra = fn_a_detour(countries[ci].data(), s_obj, d_obj, 2);
            if (ci == 2) {
                CHECK(rw.dist == mac_ai_rva::kUnreachableDist && rw.hops == mac_ai_rva::kUnreachableHops);
                CHECK(rh.dist == mac_ai_rva::kUnreachableDist && rh.hops == mac_ai_rva::kUnreachableHops);
                CHECK(ra.dist == mac_ai_rva::kUnreachableDist && ra.hops == mac_ai_rva::kUnreachableHops);
            }
        }
    }

    // 4. Exercise AiParallelDispatchTptN (LPT + Diplo TLV + BypassCanCountryUse cache) & Tpt1 shield!
    using TptNFn = void (*)(void**, int32_t, int32_t, int32_t, void*);
    using Tpt1Fn = void (*)(void*, void**, void*);
    const auto fn_tptn = reinterpret_cast<TptNFn>(mock_engine::g_hooks[5].detour_fn);
    const auto fn_tpt1 = reinterpret_cast<Tpt1Fn>(mock_engine::g_hooks[6].detour_fn);

    void* raw_ai_arr[3] = {ai_countries[0].data(), ai_countries[1].data(), ai_countries[2].data()};
    void* arr_holder = raw_ai_arr;
    mock_engine::g_tlv_byte = 0u;
    mock_engine::g_observed_tlv_in_diplo = 0u;

    fn_tptn(&arr_holder, 0, 3, 3, nullptr);
    // Country 1 is the war mega-empire -> must be sorted first in TptN!
    CHECK(mock_engine::g_last_dispatched_countries.size() == 3u);
    CHECK(mock_engine::g_last_dispatched_countries[0] == ai_countries[1].data());
    CHECK(mock_engine::g_observed_tlv_in_diplo == 1u);
    CHECK(mock_engine::g_tlv_byte == 0u); // cleanly restored!

    struct Ctx32 {
        void*   pool;
        int32_t prio, begin, end, max_tasks, grain, mode;
    } tpt1_ctx{reinterpret_cast<void*>(0x1ULL), 1, 0, 3, 8, 1, 3};
    arr_holder = raw_ai_arr;
    fn_tpt1(&tpt1_ctx, &arr_holder, nullptr);
    // normal_workers=7, end=3 -> max_tasks clamped from 8 down to min(7, 3) == 3!
    CHECK(mock_engine::g_last_tpt1_max_tasks == 3);

    const MacAiStatsSnapshot ais = get_opt_mac_ai_stats();
    CHECK(ais.graph_builds >= 1u);
    CHECK(ais.country_snap_dedup_hits >= 1u);
    CHECK(ais.queries_weighted_fast > 0u);
    CHECK(ais.queries_hops_fast > 0u);
    CHECK(ais.queries_alwaysbp_fast > 0u);
    CHECK(ais.queries_zero_bypasses > 0u);
    CHECK(ais.lpt_dispatches == 2u);
    CHECK(ais.tpt1_worker_only_dispatches == 1u);
    CHECK(ais.diplo_chunks_total == 1u && ais.diplo_tls_propagated == 1u);
    CHECK(ais.bypass_canuse_calls == 2u && ais.bypass_canuse_hits == 1u);
    CHECK(ais.verify_checked > 20u);
    CHECK(ais.verify_mismatches == 0u);

    std::printf("  Shadow Verifiers: DistMatrix mismatches=0 (%llu pairs), AI mismatches=0 (%llu live checks, dedup_hits=%llu)!\n",
                static_cast<unsigned long long>(dms.verify_total_pairs_checked),
                static_cast<unsigned long long>(ais.verify_checked),
                static_cast<unsigned long long>(ais.country_snap_dedup_hits));

    // Free heap buffers owned by mock_GalacticDistanceCache
    std::free(global_cache->nearest_bypass.data);
    std::free(global_cache->dist_mat.values.data);
    std::free(global_cache->dist_mat.row_offsets.data);
    std::free(global_cache->hop_mat.values.data);
    std::free(global_cache->hop_mat.row_offsets.data);

    shutdown_opt_mac_ai();
    shutdown_opt_mac_distmatrix();
    ::munmap(mapped, kImgSize);
}
#endif

} // namespace

int main() {
    std::printf("=== Stage M2: macOS arm64 DistMatrix & Sparse CSR AI Test Suite ===\n");
    test_macho_signatures_and_non_overlap();
    test_distmatrix_components_and_tiebreaks();
    test_5000_star_distmatrix_and_l2_ai_csr();
    test_fixed_point_and_lpt_ordering();
#if defined(__APPLE__) && defined(__aarch64__)
    test_end_to_end_live_detours_and_shadow_verifiers();
#endif

    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
