#include "../../src/macos/opt_mac_daily_micro.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <sys/mman.h>
#endif

// Weak fallback definitions so test_mac_daily_micro.cpp links cleanly both:
//   1. Standalone with only opt_mac_daily_micro.cpp, AND
//   2. Together with mac_config.cpp (strong definitions win automatically).
namespace mts::mac {

__attribute__((weak)) bool mac_env_bool(const char* name, bool default_val) {
    if (!name) return default_val;
    const char* raw = std::getenv(name);
    if (!raw || raw[0] == '\0') return default_val;
    if (std::strcmp(raw, "1") == 0 ||
        std::strcmp(raw, "true") == 0 || std::strcmp(raw, "TRUE") == 0 ||
        std::strcmp(raw, "yes") == 0  || std::strcmp(raw, "YES") == 0 ||
        std::strcmp(raw, "on") == 0   || std::strcmp(raw, "ON") == 0) {
        return true;
    }
    if (std::strcmp(raw, "0") == 0 ||
        std::strcmp(raw, "false") == 0 || std::strcmp(raw, "FALSE") == 0 ||
        std::strcmp(raw, "no") == 0    || std::strcmp(raw, "NO") == 0 ||
        std::strcmp(raw, "off") == 0   || std::strcmp(raw, "OFF") == 0) {
        return false;
    }
    return default_val;
}

__attribute__((weak)) int mac_env_int(const char* name, int default_val) {
    if (!name) return default_val;
    const char* raw = std::getenv(name);
    if (!raw || raw[0] == '\0') return default_val;
    char* endp = nullptr;
    const long v = std::strtol(raw, &endp, 10);
    if (endp == raw) return default_val;
    return static_cast<int>(v);
}

} // namespace mts::mac

namespace {

using namespace mts::mac;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            ++g_passed;                                                            \
        } else {                                                                   \
            ++g_failed;                                                            \
            std::fprintf(stderr, "  [FAIL] line %d: %s\n", __LINE__, (msg));       \
        }                                                                          \
    } while (0)

uint32_t bswap32_u(uint32_t v) noexcept {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

// ============================================================================
// Test 1: Hook Spec Table & Optional Read-Only Mach-O Binary Verification
// ============================================================================
void test_hook_specs_and_binary_signatures() {
    std::printf("[Test 1] Audited arm64 hook specs & read-only Mach-O verification...\n");

    const MacDailyMicroHookSpec* specs = nullptr;
    const size_t n = get_mac_daily_micro_hook_specs(&specs);
    CHECK(n == 12u && specs != nullptr, "12 audited arm64 hook specs exposed");

    // Verify 4-byte alignment, __TEXT,__text bounds, and zero pairwise overlap
    bool bounds_ok  = true;
    bool overlap_ok = true;
    for (size_t i = 0; i < n; ++i) {
        if ((specs[i].rva & 3u) != 0u ||
            specs[i].rva < 0x00008490u ||
            specs[i].rva + 12u > 0x02bda32cu) {
            bounds_ok = false;
        }
        for (size_t j = i + 1u; j < n; ++j) {
            const uintptr_t lo = std::min(specs[i].rva, specs[j].rva);
            const uintptr_t hi = std::max(specs[i].rva, specs[j].rva);
            if (hi - lo < 12u) {
                overlap_ok = false;
            }
        }
    }
    CHECK(bounds_ok,  "All 12 hook RVAs are 4-byte aligned inside __TEXT,__text");
    CHECK(overlap_ok, "Zero RVA or 12-byte signature overlap across all 12 hooks");

    // Read-only signature check against installed Stellaris binary if present on host
    const char* home = std::getenv("HOME");
    std::string bin_path;
    if (const char* env_bin = std::getenv("MTS_STELLARIS_MAC_BIN")) {
        bin_path = env_bin;
    } else if (home && home[0] != '\0') {
        bin_path = std::string(home) +
            "/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris";
    }

    FILE* fp = bin_path.empty() ? nullptr : std::fopen(bin_path.c_str(), "rb");
    if (!fp) {
        std::printf("  (Info: Stellaris Mach-O not present at default path; skipping live file byte check)\n");
        return;
    }

    uint32_t magic = 0;
    CHECK(std::fread(&magic, 4, 1, fp) == 1, "Read Mach-O magic");

    uint64_t slice_off = 0;
    bool found_arm64 = false;
    if (magic == 0xfeedfacfu) {
        uint32_t cputype = 0;
        if (std::fread(&cputype, 4, 1, fp) == 1 && cputype == 0x0100000cu) {
            slice_off = 0;
            found_arm64 = true;
        }
    } else if (magic == 0xbebafecau || magic == 0xcafebabeu) {
        const bool be = (magic == 0xbebafecau);
        uint32_t nfat_raw = 0;
        if (std::fread(&nfat_raw, 4, 1, fp) == 1) {
            const uint32_t nfat = be ? bswap32_u(nfat_raw) : nfat_raw;
            for (uint32_t i = 0; i < nfat && i < 8u; ++i) {
                uint32_t arch[5]{};
                if (std::fread(arch, 4, 5, fp) != 5) break;
                const uint32_t cputype = be ? bswap32_u(arch[0]) : arch[0];
                const uint32_t offset  = be ? bswap32_u(arch[2]) : arch[2];
                if (cputype == 0x0100000cu) {
                    slice_off = offset;
                    found_arm64 = true;
                    break;
                }
            }
        }
    }

    CHECK(found_arm64, "Located CPU_TYPE_ARM64 slice in Mach-O");
    if (found_arm64) {
        std::fseek(fp, static_cast<long>(slice_off), SEEK_SET);
        uint32_t hdr[8]{};
        CHECK(std::fread(hdr, 4, 8, fp) == 8 && hdr[0] == 0xfeedfacfu, "Valid MH_MAGIC_64 header");
        const uint32_t ncmds = hdr[4];
        bool uuid_matched = false;
        for (uint32_t c = 0; c < ncmds; ++c) {
            const long cmd_pos = std::ftell(fp);
            uint32_t cmd_hdr[2]{};
            if (std::fread(cmd_hdr, 4, 2, fp) != 2 || cmd_hdr[1] < 8u) break;
            if (cmd_hdr[0] == 0x1Bu && cmd_hdr[1] >= 24u) { // LC_UUID
                uint8_t uuid[16]{};
                if (std::fread(uuid, 1, 16, fp) == 16) {
                    uuid_matched = (std::memcmp(uuid, kStellarisV462Arm64Uuid, 16) == 0);
                }
                break;
            }
            std::fseek(fp, cmd_pos + static_cast<long>(cmd_hdr[1]), SEEK_SET);
        }
        CHECK(uuid_matched, "Stellaris v4.6.2 arm64 LC_UUID matches 7187791D-5227-3B7C-A4D1-E39760ED1DA2");

        if (uuid_matched) {
            bool all_sigs_ok = true;
            for (size_t i = 0; i < n; ++i) {
                uint8_t actual[12]{};
                std::fseek(fp, static_cast<long>(slice_off + specs[i].rva), SEEK_SET);
                if (std::fread(actual, 1, 12, fp) != 12 ||
                    std::memcmp(actual, specs[i].expected_sig, 12) != 0) {
                    std::fprintf(stderr, "  Signature mismatch at %s (+0x%08lx)\n",
                                 specs[i].name, static_cast<unsigned long>(specs[i].rva));
                    all_sigs_ok = false;
                }
            }
            CHECK(all_sigs_ok, "All 12 arm64 12-byte hook signatures match Stellaris binary byte-for-byte");
        }
    }
    std::fclose(fp);
}

// ============================================================================
// Test 2: S4D3 O(1) 5,000-Star Sensor Table, Sparse IDs & Mid-Tick Mutation
// ============================================================================
struct MockTerraIncognita {
    uint8_t         pad0[0x48]{};
    void*           arr_vtable = nullptr; // +0x48
    const uint32_t* data       = nullptr; // +0x50
    int32_t         cap        = 0;       // +0x58
    int32_t         count      = 0;       // +0x5c
};
static_assert(offsetof(MockTerraIncognita, data)  == mac_dm_off::kTerraExploredDataOff,  "TI data offset");
static_assert(offsetof(MockTerraIncognita, count) == mac_dm_off::kTerraExploredCountOff, "TI count offset");

uint32_t scalar_has_explored_ref(const std::vector<uint32_t>& vec, uint32_t h) noexcept {
    for (uint32_t x : vec) {
        if (x == h) return 1u;
    }
    return 0u;
}

void test_s4d3_explored_cache_and_mutations() {
    std::printf("[Test 2] S4D3 O(1) 5,000-star explored table, sparse IDs & mid-tick mutations...\n");
    mac_explored_cache_reset_tls();

    // 2A. NEON contains & hash tail/alignment fuzzing across lengths 0..137
    for (int32_t len = 0; len <= 137; ++len) {
        std::vector<uint32_t> buf(static_cast<size_t>(len + 4), 0xDEADBEEFu);
        uint32_t* ptr = buf.data() + (len & 3);
        for (int32_t k = 0; k < len; ++k) {
            ptr[k] = static_cast<uint32_t>(1000 + k * 7);
        }
        bool ok = (mac_neon_contains_u32(ptr, len, 0x77777777u) == 0u);
        for (int32_t k = 0; k < len; ++k) {
            if (mac_neon_contains_u32(ptr, len, static_cast<uint32_t>(1000 + k * 7)) != 1u) {
                ok = false;
                break;
            }
        }
        if (len >= 2) {
            const uint64_t h_orig = mac_neon_hash_u32_array(ptr, len);
            std::swap(ptr[0], ptr[len - 1]);
            const uint64_t h_swap = mac_neon_hash_u32_array(ptr, len);
            if (h_orig == h_swap) ok = false;
        }
        if (!ok) {
            CHECK(false, "NEON contains/hash mismatch during length/alignment sweep");
            return;
        }
    }
    CHECK(true, "NEON contains & position-sensitive hash exact across lengths 0..137 and alignments");

    // 2B. 5,000-star dense galaxy inside SensorVisOuter pass bracket
    std::vector<uint32_t> stars5k;
    stars5k.reserve(4500);
    for (uint32_t id = 0; id < 5000; ++id) {
        if ((id % 10u) != 7u) {
            stars5k.push_back(id);
        }
    }
    MockTerraIncognita ti{};
    ti.data  = stars5k.data();
    ti.cap   = static_cast<int32_t>(stars5k.size());
    ti.count = static_cast<int32_t>(stars5k.size());

    const MacDailyMicroStats st_before = get_mac_daily_micro_stats();
    mac_explored_cache_enter_pass();
    bool pass5k_ok = true;
    for (uint32_t id = 0; id < 5200; ++id) {
        const uint32_t got  = mac_explored_cache_lookup(&ti, id);
        const uint32_t want = (id < 5000u && (id % 10u) != 7u) ? 1u : 0u;
        if (got != want) {
            pass5k_ok = false;
            break;
        }
        if (mac_explored_cache_lookup(&ti, (1u << 24) | id) != 0u) {
            pass5k_ok = false;
            break;
        }
    }
    mac_explored_cache_exit_pass();
    const MacDailyMicroStats st_after = get_mac_daily_micro_stats();
    CHECK(pass5k_ok, "5,000-star O(1) bitset lookup 100% bit-exact (incl. generation-bit rejection)");
    CHECK(st_after.explored_o1_hits > st_before.explored_o1_hits + 10000u,
          "5,000-star pass served via O(1) L1D bitset hits");

    // 2C. Sparse system IDs > num_sys (inline <8192, extended 8192..65535, huge >=65536, and recycled gens)
    std::vector<uint32_t> sparse_arr;
    for (uint32_t i = 0; i < 60; ++i) {
        sparse_arr.push_back(i * 3u);
    }
    sparse_arr.push_back(999u);                    // > num_sys (980) inside 8K inline bitset
    sparse_arr.push_back(24500u);                  // > 8192 inside 64K extended bitset
    sparse_arr.push_back(0x00E43210u);             // > 65536 huge sparse 24-bit pool index
    sparse_arr.push_back((0x05u << 24) | 777u);    // non-zero generation handle
    sparse_arr.push_back((0x02u << 24) | 888u);    // index collision pair #1
    sparse_arr.push_back((0x09u << 24) | 888u);    // index collision pair #2

    MockTerraIncognita ti_sparse{};
    ti_sparse.data  = sparse_arr.data();
    ti_sparse.cap   = static_cast<int32_t>(sparse_arr.size());
    ti_sparse.count = static_cast<int32_t>(sparse_arr.size());

    const uint32_t probes[] = {
        0u, 1u, 3u, 980u, 999u, 1000u, 8191u, 8192u, 24500u, 24501u, 65535u,
        0x00E43210u, 0x00E43211u, 0x00FFFFFEu,
        777u, (0x04u << 24) | 777u, (0x05u << 24) | 777u,
        888u, (0x02u << 24) | 888u, (0x09u << 24) | 888u, (0x0Au << 24) | 888u
    };
    bool sparse_ok = true;
    for (uint32_t h : probes) {
        if (mac_explored_cache_lookup(&ti_sparse, h) != scalar_has_explored_ref(sparse_arr, h)) {
            sparse_ok = false;
            break;
        }
    }
    CHECK(sparse_ok, "Sparse handles > num_sys (999, 24500, 0x00E43210) & generation collisions 100% exact");

    // 2D. Mid-tick array mutation invalidation (all mutation modes!)
    const uint32_t old_mid = stars5k[2111];
    const uint32_t new_mid = 7u;
    CHECK(mac_explored_cache_lookup(&ti, old_mid) == 1u &&
          mac_explored_cache_lookup(&ti, new_mid) == 0u,
          "Baseline before mid-tick in-place mutation");
    stars5k[2111] = new_mid;
    CHECK(mac_explored_cache_lookup(&ti, new_mid) == 1u &&
          mac_explored_cache_lookup(&ti, old_mid) == 0u,
          "Adversarial raw in-place middle-element mutation detected & rebuilt immediately");

    mac_explored_cache_enter_pass();
    CHECK(mac_explored_cache_lookup(&ti, 17u) == 0u, "Unexplored star 17 before mid-pass AddExploredSystem");
    stars5k.push_back(17u);
    ti.data  = stars5k.data();
    ti.count = static_cast<int32_t>(stars5k.size());
    mac_explored_cache_notify_mutated();
    CHECK(mac_explored_cache_lookup(&ti, 17u) == 1u, "Mid-pass AddExploredSystem epoch + count mutation visible immediately");
    mac_explored_cache_exit_pass();

    std::vector<uint32_t> stars_realloc = stars5k;
    stars_realloc[1000] = 27u;
    ti.data = stars_realloc.data();
    CHECK(mac_explored_cache_lookup(&ti, 27u) == 1u, "Buffer pointer reallocation invalidated & rebuilt");

    // 2E. 8-thread concurrent P-core stress test with live epoch bumps
    std::atomic<bool> stress_ok{true};
    std::vector<std::thread> workers;
    for (int t = 0; t < 8; ++t) {
        workers.emplace_back([&, t]() {
            for (int iter = 0; iter < 1500; ++iter) {
                const uint32_t q = static_cast<uint32_t>((iter * 37 + t * 131) % 5100);
                const uint32_t got  = mac_explored_cache_lookup(&ti, q);
                const uint32_t want = scalar_has_explored_ref(stars_realloc, q);
                if (got != want) {
                    stress_ok.store(false, std::memory_order_relaxed);
                    break;
                }
                if (iter == 500 && t == 0) {
                    mac_explored_cache_notify_mutated();
                }
            }
        });
    }
    for (auto& th : workers) th.join();
    CHECK(stress_ok.load(), "8-thread concurrent explored-cache stress test (12,000 queries, 0 mismatches)");
}

// ============================================================================
// Test 3: Exhaustive Sin_QuarterTurn LUT & Full-Circle 4-Quadrant Bit-Exactness
// ============================================================================
int64_t arm64_insn_sin_quarter_ref(int64_t x8) noexcept {
    const uint64_t x9  = 0x16a09e667ULL;
    const uint64_t x10 = 0xb504f333ULL;
    const int64_t  x11 = 100000LL;
    const int64_t  x12 = static_cast<int64_t>(x10 + 1ULL);
    const int64_t  lim_neg1 = -3037000499LL;
    const int64_t  lim_neg2 = -3037000500LL;

    int64_t x2 = 0;
    if ((static_cast<uint64_t>(x8) + x10) >= x9) {
        const int64_t q = x8 / x11;
        const int64_t r = x8 - q * x11;
        x2 = q * x8 + (r * x8) / x11;
    } else {
        x2 = static_cast<int64_t>((static_cast<uint64_t>(x8 * x8)) / static_cast<uint64_t>(x11));
    }

    auto fmul_arm = [&](int64_t a, int64_t b, int64_t neg_lim, bool strict_gt) -> int64_t {
        const int64_t hi = (b > a) ? b : a;
        const int64_t lo = (a < b) ? a : b;
        const int64_t q  = hi / x11;
        const int64_t r  = hi - q * x11;
        const int64_t slow = q * lo + (r * lo) / x11;
        const bool in_range = ((static_cast<uint64_t>(a) + x10) < x9) &&
                              (b < x12) &&
                              (strict_gt ? (b > neg_lim) : (b >= neg_lim));
        return in_range ? ((a * b) / x11) : slow;
    };

    const int64_t x3 = fmul_arm(x2, x8, lim_neg1, false);
    const int64_t x4 = fmul_arm(x3, x8, lim_neg2, true);
    const int64_t x5 = fmul_arm(x4, x8, lim_neg2, true);

    return x8 - (x3 / 6LL) + (x5 / 120LL);
}

int64_t arm64_insn_sin_ref(int64_t angle) noexcept {
    int64_t r = angle % 628319LL;
    if (r < 0) r += 628319LL;
    const bool gt_pi = (r > 314159LL);
    int64_t folded = gt_pi ? (r - 314159LL) : r;
    if (folded > 157080LL) {
        folded = 314159LL - folded + 1LL;
    }
    const int64_t s = arm64_insn_sin_quarter_ref(folded);
    return gt_pi ? -s : s;
}

int64_t arm64_insn_cos_ref(int64_t angle) noexcept {
    return arm64_insn_sin_ref(angle + 157080LL);
}

int64_t arm64_newton_isqrt_ref(int64_t n) noexcept {
    if (n < 2) return n;
    int64_t x8  = n >> 1;
    for (;;) {
        int64_t x10 = (n / x8) + x8;
        if (x10 < 0) ++x10;
        x10 >>= 1;
        if (x10 >= x8) break;
        x8 = x10;
    }
    return x8;
}

void test_sin_lut_and_fixed_math_exhaustive() {
    std::printf("[Test 3] Exhaustive Sin_QuarterTurn LUT (157,081 entries) & 4-quadrant sweep...\n");

    std::vector<int32_t> lut(kMacSinLutSize, 0);
    mac_build_sin_quarter_lut(lut.data());

    bool quarter_ok = true;
    for (size_t i = 0; i < kMacSinLutSize; ++i) {
        const int64_t got  = lut[i];
        const int64_t want = arm64_insn_sin_quarter_ref(static_cast<int64_t>(i));
        if (got != want) {
            quarter_ok = false;
            std::fprintf(stderr, "  Sin_QuarterTurn mismatch at i=%zu: got=%lld want=%lld\n",
                         i, static_cast<long long>(got), static_cast<long long>(want));
            break;
        }
    }
    CHECK(quarter_ok, "All 157,081 Sin_QuarterTurn LUT entries match arm64 0x0272efa4 bit-for-bit");

    bool full_circle_ok = true;
    for (int64_t a = -1256640LL; a <= 1256640LL; ++a) {
        if (mac_fixed_sin_lut(a, lut.data()) != arm64_insn_sin_ref(a) ||
            mac_fixed_cos_lut(a, lut.data()) != arm64_insn_cos_ref(a)) {
            full_circle_ok = false;
            std::fprintf(stderr, "  Sin/Cos quadrant mismatch at angle=%lld\n", static_cast<long long>(a));
            break;
        }
    }
    CHECK(full_circle_ok, "Exhaustive [-4*pi, +4*pi] Sin & Cos (5,026,562 checks) 100% bit-exact");

    CHECK(mac_fixed_div_exact(12345LL, 0LL) == static_cast<int64_t>(0x00000000FFFFFFFFULL),
          "mac_fixed_div_exact divide-by-zero matches arm64 mov w8, #-1 (0x00000000FFFFFFFF)");
    CHECK(mac_fixed_mul_exact(5000000000LL, -300000LL) == -15000000000LL,
          "mac_fixed_mul_exact large-operand overflow split exact");
    CHECK(mac_fixed_div_exact(200000000000000LL, 200000LL) == 100000000000000LL,
          "mac_fixed_div_exact large-numerator overflow split exact");

    const int64_t sq_samples[] = {
        0LL, 1LL, 2LL, 3LL, 4LL, 15LL, 16LL, 9999999999LL,
        10000000000LL, 0x3FFFFFFFFFFFFFFFLL, (std::numeric_limits<int64_t>::max)()
    };
    bool sqrt_ok = true;
    for (int64_t v : sq_samples) {
        if (mac_isqrt64_exact(v) != arm64_newton_isqrt_ref(v)) {
            sqrt_ok = false;
            break;
        }
    }
    CHECK(sqrt_ok, "mac_isqrt64_exact matches arm64 Newton-Raphson sdiv loop up to INT64_MAX");
}

// ============================================================================
// Test 4: D1 SectorHopBFS Parity (Sparse Pool IDs > Active Count & Hop Matrix)
// ============================================================================
struct MockHyperlane {
    uint64_t pad0 = 0;
    uint32_t to   = 0;
    uint8_t  pad1[20]{};
};
static_assert(sizeof(MockHyperlane) == mac_dm_off::kHyperlaneStride, "MockHyperlane stride 0x20");

struct MockGalObj {
    uint8_t bytes[0x1640]{};

    void init(void* vt, uint32_t handle, uint32_t owner_h, uint32_t sector_id,
              const MockHyperlane* edges, int32_t edge_cnt, uint32_t starbase_h = 0u) noexcept {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<void**>(bytes + 0x00u) = vt;
        *reinterpret_cast<uint32_t*>(bytes + mac_dm_off::kGalObjHandleOff)          = handle;
        *reinterpret_cast<uint32_t*>(bytes + mac_dm_off::kGalObjSectorOff)          = sector_id;
        *reinterpret_cast<const MockHyperlane**>(bytes + mac_dm_off::kGalObjHyperlanesDataOff) = edges;
        *reinterpret_cast<int32_t*>(bytes + mac_dm_off::kGalObjHyperlanesCountOff)  = edge_cnt;
        *reinterpret_cast<uint32_t*>(bytes + mac_dm_off::kGalObjStarbaseHandleOff)  = starbase_h;
        *reinterpret_cast<uint32_t*>(bytes + mac_dm_off::kGalObjOwnerHandleOff)     = owner_h;
    }
};

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};
static_assert(sizeof(MockPoolSlot) == 16, "MockPoolSlot 16 bytes");

uint16_t vanilla_sector_astar_ref(
    const std::vector<MockPoolSlot>& slots,
    int32_t                          max_id,
    const MockGalObj*                null_gal,
    const void*                      src,
    const void*                      dst,
    uint16_t*                        out_err,
    uint32_t                         country_id,
    uint32_t                         allowed_sec,
    uint16_t                         max_jumps,
    bool                             allow_unassigned)
{
    const int32_t num_sys = max_id + 1;
    const auto* sb = static_cast<const uint8_t*>(src);
    const uint32_t src_h   = *reinterpret_cast<const uint32_t*>(sb + mac_dm_off::kGalObjHandleOff);
    const uint32_t src_idx = src_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_idx) >= num_sys) {
        *out_err = 0xFFFFu;
        return 0xFFFFu;
    }

    std::vector<uint8_t>     state(static_cast<size_t>(num_sys), 0u);
    std::vector<uint16_t>    g_cost(static_cast<size_t>(num_sys), 0u);
    std::vector<const void*> node_ptr(static_cast<size_t>(num_sys), nullptr);

    using PItem = std::pair<uint16_t, int16_t>;
    std::priority_queue<PItem, std::vector<PItem>, std::greater<PItem>> pq;

    const int16_t s16 = static_cast<int16_t>(src_h & 0xFFFFu);
    state[static_cast<size_t>(s16)]    = 1u;
    g_cost[static_cast<size_t>(s16)]   = 0u;
    node_ptr[static_cast<size_t>(s16)] = src;
    pq.push({0u, s16});

    while (!pq.empty()) {
        const auto [_, u16] = pq.top();
        pq.pop();
        if (state[static_cast<size_t>(u16)] == 2u) continue;
        state[static_cast<size_t>(u16)] = 2u;

        const void* u_obj = node_ptr[static_cast<size_t>(u16)];
        if (u_obj == dst) {
            return g_cost[static_cast<size_t>(u16)];
        }

        const uint16_t ug = g_cost[static_cast<size_t>(u16)];
        const auto* ub = static_cast<const uint8_t*>(u_obj);
        const int32_t ecnt = *reinterpret_cast<const int32_t*>(ub + mac_dm_off::kGalObjHyperlanesCountOff);
        const auto* edges = *reinterpret_cast<const MockHyperlane* const*>(ub + mac_dm_off::kGalObjHyperlanesDataOff);

        for (int32_t e = 0; e < ecnt; ++e) {
            const uint32_t nh = edges[e].to;
            const int16_t n16 = static_cast<int16_t>(nh & 0xFFFFu);
            if (n16 < 0 || static_cast<int32_t>(n16) >= num_sys) continue;
            if (state[static_cast<size_t>(n16)] == 2u) continue;
            if (ug > max_jumps) continue;

            const void* n_obj = null_gal->bytes;
            const uint32_t pidx = nh & 0x00FFFFFFu;
            if (pidx < slots.size() && slots[pidx].ptr) {
                const auto* cand = static_cast<const uint8_t*>(slots[pidx].ptr);
                if (*reinterpret_cast<const uint32_t*>(cand + mac_dm_off::kGalObjHandleOff) == nh) {
                    n_obj = cand;
                }
            }

            const auto* nb = static_cast<const uint8_t*>(n_obj);
            const uint32_t owner = *reinterpret_cast<const uint32_t*>(nb + mac_dm_off::kGalObjOwnerHandleOff);
            const uint32_t sec   = *reinterpret_cast<const uint32_t*>(nb + mac_dm_off::kGalObjSectorOff);
            const bool ok = (owner == country_id) &&
                            (sec == allowed_sec || (allow_unassigned && sec == 0xFFFFFFFFu));
            if (!ok) {
                state[static_cast<size_t>(n16)] = 2u;
                continue;
            }

            const uint16_t ng = static_cast<uint16_t>(ug + 1u);
            if (state[static_cast<size_t>(n16)] != 1u || ng < g_cost[static_cast<size_t>(n16)]) {
                state[static_cast<size_t>(n16)]    = 1u;
                g_cost[static_cast<size_t>(n16)]   = ng;
                node_ptr[static_cast<size_t>(n16)] = n_obj;
                pq.push({ng, n16});
            }
        }
    }

    *out_err = 0xFFFFu;
    return 0xFFFFu;
}

void test_d1_sector_hop_bfs_parity() {
    std::printf("[Test 4] D1 SectorHopBFS Strict & AllowUnassigned parity (sparse pool max_id > active)...\n");

    constexpr int32_t kMaxId  = 319;
    constexpr int32_t kNumSys = kMaxId + 1;
    constexpr int32_t kActive = 40;

    std::vector<int32_t> active_ids(kActive);
    for (int32_t i = 0; i < kActive; ++i) {
        active_ids[static_cast<size_t>(i)] = i * 8 + (i % 3);
    }

    std::vector<MockGalObj> stars(kActive);
    MockGalObj null_star{};
    null_star.init(nullptr, 0x00FFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, nullptr, 0);

    std::vector<std::vector<MockHyperlane>> adj(kActive);
    auto add_undirected = [&](int a, int b) {
        const uint32_t ha = (0x01u << 24) | static_cast<uint32_t>(active_ids[static_cast<size_t>(a)]);
        const uint32_t hb = (0x01u << 24) | static_cast<uint32_t>(active_ids[static_cast<size_t>(b)]);
        adj[static_cast<size_t>(a)].push_back({0, hb, {}});
        adj[static_cast<size_t>(b)].push_back({0, ha, {}});
    };

    for (int i = 0; i < 27; ++i) add_undirected(i, i + 1);
    add_undirected(0, 10);
    add_undirected(3, 18);
    add_undirected(6, 22);
    for (int i = 28; i < 39; ++i) add_undirected(i, i + 1);

    std::vector<MockPoolSlot> slots(kNumSys);
    for (int i = 0; i < kActive; ++i) {
        const int32_t pid = active_ids[static_cast<size_t>(i)];
        const uint32_t h  = (0x01u << 24) | static_cast<uint32_t>(pid);
        const uint32_t owner = (i == 9 || i == 20) ? 2u : 1u;
        uint32_t sec = 10u;
        if (i % 4 == 2) sec = 0xFFFFFFFFu;
        else if (i % 7 == 5) sec = 22u;
        stars[static_cast<size_t>(i)].init(
            nullptr, h, owner, sec,
            adj[static_cast<size_t>(i)].data(),
            static_cast<int32_t>(adj[static_cast<size_t>(i)].size()));
        slots[static_cast<size_t>(pid)].ptr = stars[static_cast<size_t>(i)].bytes;
    }

    std::vector<uint32_t> row_off(static_cast<size_t>(kNumSys - 1), 0u);
    uint32_t cur_off = 0;
    for (int32_t u = 0; u < kNumSys - 1; ++u) {
        row_off[static_cast<size_t>(u)] = cur_off;
        cur_off += static_cast<uint32_t>(kNumSys - 1 - u);
    }
    std::vector<uint16_t> hop_vals(cur_off, 0xFFFFu);

    for (int src_i = 0; src_i < kActive; ++src_i) {
        std::vector<int> dist(kActive, -1);
        std::queue<int> q;
        dist[static_cast<size_t>(src_i)] = 0;
        q.push(src_i);
        while (!q.empty()) {
            const int u = q.front();
            q.pop();
            for (const auto& hl : adj[static_cast<size_t>(u)]) {
                const int32_t nb_pid = static_cast<int32_t>(hl.to & 0x00FFFFFFu);
                for (int v = 0; v < kActive; ++v) {
                    if (active_ids[static_cast<size_t>(v)] == nb_pid && dist[static_cast<size_t>(v)] < 0) {
                        dist[static_cast<size_t>(v)] = dist[static_cast<size_t>(u)] + 1;
                        q.push(v);
                    }
                }
            }
        }
        const uint32_t pu = static_cast<uint32_t>(active_ids[static_cast<size_t>(src_i)]);
        for (int dst_i = src_i + 1; dst_i < kActive; ++dst_i) {
            if (dist[static_cast<size_t>(dst_i)] >= 0) {
                const uint32_t pv = static_cast<uint32_t>(active_ids[static_cast<size_t>(dst_i)]);
                const uint32_t lo = std::min(pu, pv);
                const uint32_t hi = std::max(pu, pv);
                hop_vals[row_off[lo] + (hi - lo - 1u)] =
                    static_cast<uint16_t>(dist[static_cast<size_t>(dst_i)]);
            }
        }
    }

    uint8_t mock_pool[0x40]{};
    *reinterpret_cast<MockPoolSlot**>(mock_pool + mac_dm_off::kPoolSlotsOff) = slots.data();
    *reinterpret_cast<uint32_t*>(mock_pool + mac_dm_off::kPoolCapOff)        = static_cast<uint32_t>(kNumSys);
    *reinterpret_cast<int32_t*>(mock_pool + mac_dm_off::kPoolMaxIdOff)       = kMaxId;

    MacSectorBfsEnv env{};
    env.gal_pool             = mock_pool;
    env.null_gal             = null_star.bytes;
    env.hop_values           = hop_vals.data();
    env.hop_row_offsets      = row_off.data();
    env.hop_row_offsets_size = kNumSys - 1;

    bool all_ok = true;
    uint64_t total_checks = 0;
    for (bool allow_unassigned : {false, true}) {
        for (uint16_t max_j : {uint16_t{0}, uint16_t{1}, uint16_t{3}, uint16_t{5}}) {
            for (int i = 0; i < kActive && all_ok; ++i) {
                for (int j = 0; j < kActive; ++j) {
                    uint16_t err_fast = 0x1234u;
                    uint16_t err_ref  = 0x1234u;
                    const uint16_t r_fast = mac_sector_hop_bfs_core(
                        env, stars[static_cast<size_t>(i)].bytes, stars[static_cast<size_t>(j)].bytes,
                        &err_fast, 1u, 10u, max_j, allow_unassigned);
                    const uint16_t r_ref = vanilla_sector_astar_ref(
                        slots, kMaxId, &null_star,
                        stars[static_cast<size_t>(i)].bytes, stars[static_cast<size_t>(j)].bytes,
                        &err_ref, 1u, 10u, max_j, allow_unassigned);
                    ++total_checks;
                    if (r_fast != r_ref || err_fast != err_ref) {
                        all_ok = false;
                        std::fprintf(stderr, "  D1 mismatch i=%d j=%d max_j=%u allow=%d: fast=(%u,0x%x) ref=(%u,0x%x)\n",
                                     i, j, max_j, allow_unassigned ? 1 : 0, r_fast, err_fast, r_ref, err_ref);
                        break;
                    }
                }
            }
        }
    }
    CHECK(all_ok && total_checks == 12800u,
          "All 12,800 sparse-pool SectorHopBFS (Strict & AllowUnassigned) pairs match A* reference 100%");
}

// ============================================================================
// Test 5: S4M4 ARM NEON CRandom::GenerateBatch, Combat Map & Stationary Ship
// ============================================================================
uint32_t arm64_insn_crandom_ref(uint32_t seed, uint32_t counter) noexcept {
    uint32_t w9 = counter * 0xb5297a4du + seed;
    w9 ^= (w9 >> 8);
    w9 += 0x68e31da4u;
    w9 ^= (w9 << 8);
    w9 *= 0x1b56c4e9u;
    w9 ^= (w9 >> 8);
    w9 *= 0x92d68ca2u;
    const uint32_t w8 = w9 & 0x7ffffffeu;
    return w8 ^ (w9 >> 8);
}

void test_micro_prng_combat_map_and_stationary_ship() {
    std::printf("[Test 5] S4M4 4x2 NEON CRandom::GenerateBatch, Robin-Hood map & stationary ship...\n");

    const uint32_t seeds[]    = { 0u, 1u, 42u, 0x811c9dc5u, 0xFFFFFFFFu };
    const uint32_t counters[] = { 0u, 17u, 0x7FFFFFFDu, 0xFFFFFFFCu };
    bool prng_ok = true;
    for (uint32_t s : seeds) {
        for (uint32_t c0 : counters) {
            for (uint32_t len : { 1u, 2u, 3u, 4u, 7u, 8u, 9u, 15u, 16u, 63u, 64u, 257u }) {
                std::vector<uint32_t> out(len, 0xAAAAAAAAu);
                mac_crandom_generate_batch_neon(s, c0, out.data(), len);
                for (uint32_t k = 0; k < len; ++k) {
                    if (out[k] != arm64_insn_crandom_ref(s, c0 + k)) {
                        prng_ok = false;
                        break;
                    }
                }
            }
        }
    }
    CHECK(prng_ok, "4x2 NEON CRandom::GenerateBatch matches arm64 0x02735370 bit-for-bit (incl. u32 wraparound)");

    constexpr uint32_t kBuckets = 8u;
    std::vector<uint8_t> buckets((kBuckets + 4u) * 0xC0u, 0u);
    auto insert_mock = [&](uint32_t key, uint8_t tag) {
        uint32_t idx = mac_fnv1a_u32(key) & (kBuckets - 1u);
        uint8_t  psl = 1u;
        while (buckets[idx * 0xC0u + 0x04u] != 0u) {
            ++idx;
            ++psl;
        }
        buckets[idx * 0xC0u + 0x04u] = psl;
        *reinterpret_cast<uint32_t*>(buckets.data() + idx * 0xC0u + 0x08u) = key;
        buckets[idx * 0xC0u + 0x10u] = tag;
    };
    insert_mock(0x01000011u, 0xA1u);
    insert_mock(0x01000022u, 0xB2u);
    insert_mock(0x01000011u + kBuckets, 0xC3u);

    uint8_t map_hdr[0x20]{};
    *reinterpret_cast<uint8_t**>(map_hdr + 0x00u) = buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x08u)  = 3;
    *reinterpret_cast<uint32_t*>(map_hdr + 0x0cu) = kBuckets - 1u;

    const uint8_t* h1 = mac_probe_fleet_combat_map(map_hdr, 0x01000011u);
    const uint8_t* h2 = mac_probe_fleet_combat_map(map_hdr, 0x01000022u);
    const uint8_t* h3 = mac_probe_fleet_combat_map(map_hdr, 0x01000011u + kBuckets);
    const uint8_t* hm = mac_probe_fleet_combat_map(map_hdr, 0x01009999u);
    CHECK(h1 && h1[0] == 0xA1u && h2 && h2[0] == 0xB2u && h3 && h3[0] == 0xC3u && hm == nullptr,
          "arm64 g_FleetCombatBuffMap Robin-Hood probe exact on hits, PSL chains, and misses");

    std::vector<int32_t> lut(kMacSinLutSize, 0);
    mac_build_sin_quarter_lut(lut.data());

    std::vector<uint8_t> ship(0x1380u, 0u);
    const int64_t ang = 123456LL;
    int64_t dx = 0, dy = 0;
    mac_normalize_angle_to_dir_exact(ang, lut.data(), &dx, &dy);

    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipMaxTurnOff)   = 5000LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipTgtXOff)      = -450000LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipTgtYOff)      = 890000LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipTgtZOff)      = 1200LL;
    *reinterpret_cast<uint32_t*>(ship.data() + mac_dm_off::kShipTgtSysOff)   = 0x01000044u;
    ship[mac_dm_off::kShipTgtF0Off]                                          = 1u;
    ship[mac_dm_off::kShipTgtF1Off]                                          = 0u;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurXOff)      = -450000LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurYOff)      = 890000LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurZOff)      = 1200LL;
    *reinterpret_cast<uint32_t*>(ship.data() + mac_dm_off::kShipCurSysOff)   = 0x01000044u;
    ship[mac_dm_off::kShipCurF0Off]                                          = 1u;
    ship[mac_dm_off::kShipCurF1Off]                                          = 0u;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurSpeedOff)  = 0LL;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurDirXOff)   = dx;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurDirYOff)   = dy;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipCurAngleOff)  = ang;
    *reinterpret_cast<int64_t*>(ship.data() + mac_dm_off::kShipTgtAngleOff)  = ang;

    CHECK(mac_ship_is_stationary_exact(ship.data(), lut.data()),
          "Stationary in-orbit ship recognized for zero-write fast skip");

    auto check_perturbed = [&](auto mutate_fn) -> bool {
        std::vector<uint8_t> copy = ship;
        mutate_fn(copy.data());
        return !mac_ship_is_stationary_exact(copy.data(), lut.data());
    };
    CHECK(check_perturbed([](uint8_t* s) { *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipCurXOff) += 1; }) &&
          check_perturbed([](uint8_t* s) { *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipCurSpeedOff) = 1; }) &&
          check_perturbed([](uint8_t* s) { *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipTgtAngleOff) += 1; }) &&
          check_perturbed([](uint8_t* s) { *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipCurDirYOff) ^= 1; }) &&
          check_perturbed([](uint8_t* s) { *reinterpret_cast<uint32_t*>(s + mac_dm_off::kShipCurSysOff) += 1; }) &&
          check_perturbed([](uint8_t* s) { *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipMaxTurnOff) = -1; }) &&
          check_perturbed([](uint8_t* s) {
              *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipCurAngleOff) = 314201LL;
              *reinterpret_cast<int64_t*>(s + mac_dm_off::kShipTgtAngleOff) = 314201LL;
          }),
          "Every coordinate/speed/angle/dir/turn perturbation rejected cleanly by stationary check");
}

// ============================================================================
// Test 6: Live ARM64 Mock-Executable Integration (D4, S4D3, M2, S4M4 + VERIFY=1)
// ============================================================================
struct MockHookRecord {
    uintptr_t rva       = 0;
    void*     detour_fn = nullptr;
};

std::vector<MockHookRecord> g_mock_hooks;
uint8_t*  g_mock_image    = nullptr;
uintptr_t g_mock_exe_base = 0;
uint8_t   g_mock_dbg_slot[0x40]{};
void*     g_mock_dbg_slot_ptr = g_mock_dbg_slot;
uint32_t  g_mock_combat_calls = 0;

uint32_t mock_vfn_true(void*) { return 1u; }
uint32_t mock_is_main_thread() { return 1u; }
void*    mock_pdx_malloc(size_t n) { return std::malloc(n); }
void     mock_set_dbg_idx(int64_t idx) { *reinterpret_cast<int32_t*>(g_mock_dbg_slot + 0x10u) = static_cast<int32_t>(idx); }
void*    mock_tlv_thunk(void*) { return &g_mock_dbg_slot_ptr; }
void     mock_ship_par_body(uint8_t*, uint32_t, const void*) { ++g_mock_combat_calls; }
void     mock_move_formation(uint8_t*, uint8_t* pos, int64_t* ang, int64_t*, int64_t* spd) {
    *reinterpret_cast<int64_t*>(pos + 0x08u) += 100LL;
    *ang += 5LL;
    *spd = 50LL;
}

uint32_t mock_orig_has_explored(const void* ti, const void* sys) {
    if (g_mock_image[mac_dm_off::kExploreEnabledByte] == 0u) return 1u;
    const auto* tb = static_cast<const uint8_t*>(ti);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + mac_dm_off::kTerraExploredCountOff);
    if (cnt < 1) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(tb + mac_dm_off::kTerraExploredDataOff);
    const uint32_t sh = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff);
    for (int32_t i = 0; i < cnt; ++i) if (arr[i] == sh) return 1u;
    return 0u;
}

void mock_orig_add_explored(void* ti, const void* sys, uint32_t) {
    auto* tb = static_cast<uint8_t*>(ti);
    int32_t& cnt = *reinterpret_cast<int32_t*>(tb + mac_dm_off::kTerraExploredCountOff);
    uint32_t* arr = *reinterpret_cast<uint32_t**>(tb + mac_dm_off::kTerraExploredDataOff);
    arr[cnt++] = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff);
}

int64_t mock_orig_sin_quarter(const int64_t* in) {
    return arm64_insn_sin_quarter_ref(*in);
}

void mock_orig_ship_move(uint8_t* ship) {
    // Copy live -> shadow identically to stationary ship
    std::memcpy(ship + mac_dm_off::kShipShadowXOff, ship + mac_dm_off::kShipCurXOff, 24u);
    std::memcpy(ship + mac_dm_off::kShipShadowXOff + 0x16u, ship + mac_dm_off::kShipCurXOff + 0x16u, 8u);
    *reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowSpeedOff) =
        *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurSpeedOff);
    *reinterpret_cast<int64_t*>(ship + mac_dm_off::kShipShadowAngleOff) =
        *reinterpret_cast<const int64_t*>(ship + mac_dm_off::kShipCurAngleOff);
    std::memcpy(ship + mac_dm_off::kShipShadowDirOff, ship + mac_dm_off::kShipCurDirXOff, 16u);
    *reinterpret_cast<uint32_t*>(ship + mac_dm_off::kShipShadowExtraU32Off) =
        *reinterpret_cast<const uint32_t*>(ship + mac_dm_off::kShipCurExtraU32Off);
    ship[mac_dm_off::kShipShadowDirtyByteOff] = 1u;
}

void mock_orig_ship_copyback(uint8_t* ship) {
    if (ship[mac_dm_off::kShipShadowDirtyByteOff] == 1u) {
        ship[mac_dm_off::kShipShadowDirtyByteOff] = 0u;
    }
}

void mock_orig_crandom_batch(const char*, int32_t, uint32_t* out_buf, uint32_t count) {
    auto* cnt_p = reinterpret_cast<uint32_t*>(g_mock_image + mac_dm_off::kRngCounterGlobal);
    auto* shd_p = reinterpret_cast<uint32_t*>(g_mock_image + mac_dm_off::kRngCounterShadowGlobal);
    const uint32_t seed = *reinterpret_cast<const uint32_t*>(g_mock_image + mac_dm_off::kRngSeedGlobal);
    for (uint32_t i = 0; i < count; ++i) {
        out_buf[i] = arm64_insn_crandom_ref(seed, (*cnt_p)++);
    }
    *shd_p = *cnt_p;
}

uint32_t mock_helper_has_access(void* country, int32_t access_type, void* owner, void*) {
    if (owner == country) return 1u;
    const uintptr_t tag = reinterpret_cast<uintptr_t>(owner) >> 5;
    return static_cast<uint32_t>(((tag + static_cast<uintptr_t>(access_type)) & 1u));
}

int32_t mock_helper_sys_vis(void*, void* sys) {
    const uint32_t h = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff);
    return ((h & 3u) == 0u) ? 0 : 3;
}

uint32_t mock_helper_sys_hostile(void* sys, void*, uint32_t, uint32_t) {
    const uint32_t h = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(sys) + mac_dm_off::kGalObjHandleOff);
    return ((h % 5u) == 2u) ? 1u : 0u;
}

void mock_orig_update_sys_access(void* country) {
    auto* cb = static_cast<uint8_t*>(country);
    const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(g_mock_image + mac_dm_off::kGameStatePtr);
    const uint8_t* gm = *reinterpret_cast<const uint8_t* const*>(gs + mac_dm_off::kGameStateGalMgrPtrOff);
    const int32_t dim = *reinterpret_cast<const int32_t*>(gm + mac_dm_off::kGalMgrMaxSysIdOff) + 1;

    uint16_t* out_data = *reinterpret_cast<uint16_t**>(cb + mac_dm_off::kCountrySysAccessArrOff + 0x08u);
    *reinterpret_cast<int32_t*>(cb + mac_dm_off::kCountrySysAccessArrOff + 0x14u) = dim;
    std::memset(out_data, 0, static_cast<size_t>(dim) * sizeof(uint16_t));

    const int32_t   sys_cnt = *reinterpret_cast<const int32_t*>(gs + mac_dm_off::kGameStateSysCountOff);
    const uint32_t* sys_arr = *reinterpret_cast<const uint32_t* const*>(gs + mac_dm_off::kGameStateSysDataOff);

    const uint8_t* gpool  = *reinterpret_cast<const uint8_t* const*>(g_mock_image + mac_dm_off::kGalObjPoolPtr);
    const auto*    gslots = *reinterpret_cast<const MockPoolSlot* const*>(gpool + mac_dm_off::kPoolSlotsOff);
    const uint8_t* cpool  = *reinterpret_cast<const uint8_t* const*>(g_mock_image + mac_dm_off::kCountryPoolPtr);
    const auto*    cslots = *reinterpret_cast<const MockPoolSlot* const*>(cpool + mac_dm_off::kPoolSlotsOff);
    void*          nullc  = *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullCountryPtr);
    const uint8_t* sbpool = *reinterpret_cast<const uint8_t* const*>(g_mock_image + mac_dm_off::kStarbasePoolPtr);
    const auto*    sbslots = *reinterpret_cast<const MockPoolSlot* const*>(sbpool + mac_dm_off::kPoolSlotsOff);
    void*          nullsb = *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullStarbasePtr);

    const int32_t   b_cnt = *reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryBlockedCountOff);
    const uint32_t* b_arr = *reinterpret_cast<const uint32_t* const*>(cb + mac_dm_off::kCountryBlockedDataOff);
    const int32_t   r_cnt = *reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryRestrictCountOff);
    const uint32_t* r_arr = *reinterpret_cast<const uint32_t* const*>(cb + mac_dm_off::kCountryRestrictDataOff);
    const bool has_sens   = (*reinterpret_cast<const int32_t*>(cb + mac_dm_off::kCountryVisCountOff) != 0);
    const bool fow        = (*reinterpret_cast<const int32_t*>(g_mock_image + mac_dm_off::kGlobalFowModeInt) == 1);

    for (int32_t i = 0; i < sys_cnt; ++i) {
        const uint32_t sh  = sys_arr[i];
        auto*          sys = static_cast<uint8_t*>(gslots[sh & 0xFFFFFFu].ptr);
        const uint32_t idx = sh & 0xFFFFFFu;
        const uint32_t oh  = *reinterpret_cast<const uint32_t*>(sys + mac_dm_off::kGalObjOwnerHandleOff);
        void* owner = ((oh & 0xFFFFFFu) < 16u && cslots[oh & 0xFFFFFFu].ptr)
            ? cslots[oh & 0xFFFFFFu].ptr : nullc;

        uint16_t f = 0;
        if (owner != country) {
            for (int32_t k = 0; k < b_cnt; ++k) if (b_arr[k] == sh) { f |= 1u; break; }
        }
        if (has_sens && mock_helper_sys_hostile(sys, country, 1, 0)) f |= 2u;
        if (fow && mock_helper_sys_vis(country, sys) == 0) f |= 4u;
        for (int32_t k = 0; k < r_cnt; ++k) if (r_arr[k] == sh) { f |= 8u; break; }

        const uint32_t sbh = *reinterpret_cast<const uint32_t*>(sys + mac_dm_off::kGalObjStarbaseHandleOff);
        const auto* sb = static_cast<const uint8_t*>(
            ((sbh & 0xFFFFFFu) < 8u && sbslots[sbh & 0xFFFFFFu].ptr) ? sbslots[sbh & 0xFFFFFFu].ptr : nullsb);
        const uint8_t* sbt = *reinterpret_cast<const uint8_t* const*>(sb + mac_dm_off::kStarbaseTypePtrOff);
        if (sbt && ((sbt[mac_dm_off::kStarbaseTypeFlagsOff] >> 3) & 1u)) f |= 0x10u;

        for (int32_t a = 0; a < 6; ++a) {
            if (mock_helper_has_access(country, a, owner, nullptr)) {
                f |= static_cast<uint16_t>(0x100u << a);
            }
        }
        out_data[idx] = f;
    }
}

bool mock_install_detour(const char*, uintptr_t target_addr, const uint8_t[12],
                         void* detour_fn, void** out_orig) {
    const uintptr_t rva = target_addr - g_mock_exe_base;
    if (rva == 0x00dd434cu) *out_orig = reinterpret_cast<void*>(&mock_orig_has_explored);
    else if (rva == 0x00dd4414u) *out_orig = reinterpret_cast<void*>(&mock_orig_add_explored);
    else if (rva == 0x002619b4u) *out_orig = reinterpret_cast<void*>(&mock_orig_update_sys_access);
    else if (rva == 0x0272efa4u) *out_orig = reinterpret_cast<void*>(&mock_orig_sin_quarter);
    else if (rva == 0x012d8960u) *out_orig = reinterpret_cast<void*>(&mock_orig_ship_move);
    else if (rva == 0x012d3434u) *out_orig = reinterpret_cast<void*>(&mock_orig_ship_copyback);
    else if (rva == 0x024d3e50u) *out_orig = reinterpret_cast<void*>(&mock_orig_crandom_batch);
    else *out_orig = nullptr;
    g_mock_hooks.push_back({rva, detour_fn});
    return true;
}

#if defined(__APPLE__) && defined(__aarch64__)
void write_arm64_abs_stub(uint8_t* base, uintptr_t rva, void* fn_target) noexcept {
    // LDR X16, #8 (0x58000050); BR X16 (0xD61F0200); .quad fn_target
    uint32_t* p = reinterpret_cast<uint32_t*>(base + rva);
    p[0] = 0x58000050u;
    p[1] = 0xD61F0200u;
    const uint64_t va = reinterpret_cast<uint64_t>(fn_target);
    std::memcpy(p + 2, &va, sizeof(va));
}
#endif

void test_lifecycle_and_live_arm64_detours() {
    std::printf("[Test 6] Live ARM64 mock-executable detours (D4, S4D3, M2, S4M4 + VERIFY=1)...\n");

    constexpr size_t kImageSize = 0x03640000u;
    constexpr size_t kTextSize  = 0x03298000u; // exact 16 KiB multiple

#if defined(__APPLE__) && defined(__aarch64__)
    void* mapped = mmap(nullptr, kImageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(mapped != MAP_FAILED, "mmap anonymous 56.9 MB mock Mach-O image");
    if (mapped == MAP_FAILED) return;
    g_mock_image = static_cast<uint8_t*>(mapped);

    // Install callable ARM64 helper stubs inside mock __TEXT before switching __TEXT to RX (W^X!)
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperCountryHasAccessTo, reinterpret_cast<void*>(&mock_helper_has_access));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperCountryGetSysVis,   reinterpret_cast<void*>(&mock_helper_sys_vis));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperSysHasHostile,      reinterpret_cast<void*>(&mock_helper_sys_hostile));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperShipMoveFormation,  reinterpret_cast<void*>(&mock_move_formation));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperShipMicroParBody,   reinterpret_cast<void*>(&mock_ship_par_body));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperSetDebugLoopIdx,    reinterpret_cast<void*>(&mock_set_dbg_idx));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperIsMainThread,       reinterpret_cast<void*>(&mock_is_main_thread));
    write_arm64_abs_stub(g_mock_image, mac_dm_off::kHelperPdxMalloc,          reinterpret_cast<void*>(&mock_pdx_malloc));

    CHECK(mprotect(g_mock_image, kTextSize, PROT_READ | PROT_EXEC) == 0,
          "W^X mprotect mock __TEXT to PROT_READ | PROT_EXEC");
    sys_icache_invalidate(g_mock_image, kTextSize);
#else
    std::vector<uint8_t> fallback_img(kImageSize, 0u);
    g_mock_image = fallback_img.data();
#endif

    g_mock_exe_base = reinterpret_cast<uintptr_t>(g_mock_image);
    g_mock_hooks.clear();

    setenv("MTS_OPT_DAILY_MICRO", "1", 1);
    setenv("MTS_DAILY_VERIFY", "1", 1);
    setenv("MTS_MICRO_VERIFY", "1", 1);

    MacContext ctx{};
    ctx.exe_base       = g_mock_exe_base;
    ctx.topo           = { 10u, 8u, 2u, 24ULL * 1024ULL * 1024ULL, 24000000ULL };
    ctx.log_fn         = nullptr;
    ctx.install_detour = &mock_install_detour;
    ctx.apply_patch    = nullptr;

    const MacModuleStatus st = init_opt_mac_daily_micro(ctx);
    CHECK(st.enabled && st.installed && st.hooks_ok == 12u && st.hooks_failed == 0u,
          "init_opt_mac_daily_micro installed all 12 arm64 detours cleanly");

    auto find_hook = [&](uintptr_t rva) -> void* {
        for (const auto& h : g_mock_hooks) if (h.rva == rva) return h.detour_fn;
        return nullptr;
    };

    // 6A. M2a Sin_QuarterTurn + S4D3a/b HasExplored / AddExplored detours
    auto hk_sin = reinterpret_cast<int64_t (*)(const int64_t*)>(find_hook(0x0272efa4u));
    auto hk_exp = reinterpret_cast<uint32_t (*)(const void*, const void*)>(find_hook(0x00dd434cu));
    auto hk_add = reinterpret_cast<void (*)(void*, const void*, uint32_t)>(find_hook(0x00dd4414u));

    const int64_t angle_in = 78540LL;
    CHECK(hk_sin(&angle_in) == arm64_insn_sin_quarter_ref(angle_in),
          "M2a detour exact under MTS_MICRO_VERIFY=1");

    g_mock_image[mac_dm_off::kExploreEnabledByte] = 1u;
    std::vector<uint32_t> exp_vec(80, 0u);
    for (uint32_t i = 0; i < 64; ++i) exp_vec[i] = i * 2u;
    MockTerraIncognita mti{};
    mti.data  = exp_vec.data();
    mti.cap   = 80;
    mti.count = 64;

    uint8_t sys_44[16]{}, sys_45[16]{};
    *reinterpret_cast<uint32_t*>(sys_44 + 8) = 44u;
    *reinterpret_cast<uint32_t*>(sys_45 + 8) = 45u;
    CHECK(hk_exp(&mti, sys_44) == 1u && hk_exp(&mti, sys_45) == 0u,
          "S4D3a detour exact on present & absent systems under MTS_DAILY_VERIFY=1");
    hk_add(&mti, sys_45, 1u);
    CHECK(hk_exp(&mti, sys_45) == 1u,
          "S4D3b AddExploredSystem detour invalidated cache and S4D3a saw new star 45 immediately");

#if defined(__APPLE__) && defined(__aarch64__)
    // 6B. D4 UpdateSystemAccessCache (64 stars across 8 empire owners -> 56 owner cache hits, 0 verify mismatches!)
    void* vtable_32[24]{};
    for (auto& fn : vtable_32) fn = reinterpret_cast<void*>(&mock_vfn_true);

    constexpr int32_t kNumAccessStars = 64;
    std::vector<MockGalObj> acc_stars(kNumAccessStars);
    MockGalObj acc_null_star{};
    acc_null_star.init(vtable_32, 0x00FFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, nullptr, 0);

    std::vector<std::vector<uint8_t>> owners(8, std::vector<uint8_t>(0x3000u, 0u));
    std::vector<MockPoolSlot> cslots(16);
    for (uint32_t c = 0; c < 8u; ++c) {
        *reinterpret_cast<void***>(owners[c].data()) = vtable_32;
        *reinterpret_cast<uint32_t*>(owners[c].data() + mac_dm_off::kCountryHandleOff) = c;
        cslots[c].ptr = owners[c].data();
    }

    uint8_t sb_type_flag1[0x80]{};
    sb_type_flag1[mac_dm_off::kStarbaseTypeFlagsOff] = (1u << 3);
    uint8_t sb_type_flag0[0x80]{};
    std::vector<std::vector<uint8_t>> starbases(2, std::vector<uint8_t>(0x340u, 0u));
    *reinterpret_cast<uint32_t*>(starbases[0].data() + mac_dm_off::kStarbaseHandleOff) = 0u;
    *reinterpret_cast<uint8_t**>(starbases[0].data() + mac_dm_off::kStarbaseTypePtrOff) = sb_type_flag0;
    *reinterpret_cast<uint32_t*>(starbases[1].data() + mac_dm_off::kStarbaseHandleOff) = 1u;
    *reinterpret_cast<uint8_t**>(starbases[1].data() + mac_dm_off::kStarbaseTypePtrOff) = sb_type_flag1;
    std::vector<MockPoolSlot> sbslots(8);
    sbslots[0].ptr = starbases[0].data();
    sbslots[1].ptr = starbases[1].data();

    std::vector<MockPoolSlot> gslots(kNumAccessStars);
    std::vector<uint32_t> sys_handles(kNumAccessStars);
    for (int32_t i = 0; i < kNumAccessStars; ++i) {
        const uint32_t sh = static_cast<uint32_t>(i);
        sys_handles[static_cast<size_t>(i)] = sh;
        acc_stars[static_cast<size_t>(i)].init(
            vtable_32, sh, static_cast<uint32_t>(i % 8), 0u, nullptr, 0,
            static_cast<uint32_t>(i & 1));
        gslots[static_cast<size_t>(i)].ptr = acc_stars[static_cast<size_t>(i)].bytes;
    }

    uint8_t gpool[0x40]{}, cpool[0x40]{}, sbpool[0x40]{};
    *reinterpret_cast<MockPoolSlot**>(gpool + mac_dm_off::kPoolSlotsOff)  = gslots.data();
    *reinterpret_cast<uint32_t*>(gpool + mac_dm_off::kPoolCapOff)         = kNumAccessStars;
    *reinterpret_cast<int32_t*>(gpool + mac_dm_off::kPoolMaxIdOff)        = kNumAccessStars - 1;
    *reinterpret_cast<MockPoolSlot**>(cpool + mac_dm_off::kPoolSlotsOff)  = cslots.data();
    *reinterpret_cast<uint32_t*>(cpool + mac_dm_off::kPoolCapOff)         = 16u;
    *reinterpret_cast<MockPoolSlot**>(sbpool + mac_dm_off::kPoolSlotsOff) = sbslots.data();
    *reinterpret_cast<uint32_t*>(sbpool + mac_dm_off::kPoolCapOff)        = 8u;

    std::vector<uint8_t> gal_mgr(0x1100u, 0u);
    *reinterpret_cast<int32_t*>(gal_mgr.data() + mac_dm_off::kGalMgrMaxSysIdOff) = kNumAccessStars - 1;
    std::vector<uint8_t> gamestate(0x800u, 0u);
    *reinterpret_cast<uint8_t**>(gamestate.data() + mac_dm_off::kGameStateGalMgrPtrOff) = gal_mgr.data();
    *reinterpret_cast<uint32_t**>(gamestate.data() + mac_dm_off::kGameStateSysDataOff)  = sys_handles.data();
    *reinterpret_cast<int32_t*>(gamestate.data() + mac_dm_off::kGameStateSysCountOff)   = kNumAccessStars;

    *reinterpret_cast<uint8_t**>(g_mock_image + mac_dm_off::kGameStatePtr)    = gamestate.data();
    *reinterpret_cast<uint8_t**>(g_mock_image + mac_dm_off::kGalObjPoolPtr)   = gpool;
    *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullGalObjPtr)      = acc_null_star.bytes;
    *reinterpret_cast<uint8_t**>(g_mock_image + mac_dm_off::kCountryPoolPtr)  = cpool;
    *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullCountryPtr)     = owners[7].data();
    *reinterpret_cast<uint8_t**>(g_mock_image + mac_dm_off::kStarbasePoolPtr) = sbpool;
    *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullStarbasePtr)    = starbases[0].data();
    *reinterpret_cast<int32_t*>(g_mock_image + mac_dm_off::kGlobalFowModeInt) = 1;

    uint8_t* my_country = owners[0].data();
    std::vector<uint16_t> access_out(kNumAccessStars, 0u);
    const uint32_t blocked_list[3]  = { 3u, 11u, 29u };
    const uint32_t restrict_list[2] = { 5u, 19u };
    *reinterpret_cast<uint16_t**>(my_country + mac_dm_off::kCountrySysAccessArrOff + 0x08u) = access_out.data();
    *reinterpret_cast<int32_t*>(my_country + mac_dm_off::kCountrySysAccessArrOff + 0x10u)   = kNumAccessStars;
    *reinterpret_cast<int32_t*>(my_country + mac_dm_off::kCountryVisCountOff)               = kNumAccessStars;
    *reinterpret_cast<const uint32_t**>(my_country + mac_dm_off::kCountryBlockedDataOff)    = blocked_list;
    *reinterpret_cast<int32_t*>(my_country + mac_dm_off::kCountryBlockedCountOff)           = 3;
    *reinterpret_cast<const uint32_t**>(my_country + mac_dm_off::kCountryRestrictDataOff)   = restrict_list;
    *reinterpret_cast<int32_t*>(my_country + mac_dm_off::kCountryRestrictCountOff)          = 2;

    auto hk_access = reinterpret_cast<void (*)(void*)>(find_hook(0x002619b4u));
    hk_access(my_country);

    // 6C. M2b/c stationary ShipUpdateMove + CopyBackShadow & S4M4a/b RNG + UpdateShipParallel_Range
    auto hk_move     = reinterpret_cast<void (*)(uint8_t*)>(find_hook(0x012d8960u));
    auto hk_copyback = reinterpret_cast<void (*)(uint8_t*)>(find_hook(0x012d3434u));
    auto hk_rng      = reinterpret_cast<void (*)(const char*, int32_t, uint32_t*, uint32_t)>(find_hook(0x024d3e50u));
    auto hk_shippar  = reinterpret_cast<void (*)(void*, int32_t, int32_t)>(find_hook(0x00844a80u));

    std::vector<int32_t> lut(kMacSinLutSize, 0);
    mac_build_sin_quarter_lut(lut.data());
    int64_t sdx = 0, sdy = 0;
    mac_normalize_angle_to_dir_exact(0LL, lut.data(), &sdx, &sdy);

    std::vector<uint8_t> stat_ship(0x1380u, 0u);
    *reinterpret_cast<void***>(stat_ship.data()) = vtable_32;
    *reinterpret_cast<int64_t*>(stat_ship.data() + mac_dm_off::kShipCurDirXOff) = sdx;
    *reinterpret_cast<int64_t*>(stat_ship.data() + mac_dm_off::kShipCurDirYOff) = sdy;
    hk_move(stat_ship.data());
    CHECK(stat_ship[mac_dm_off::kShipShadowDirtyByteOff] == 0u,
          "M2b stationary ship left shadow_dirty == 0 after MTS_MICRO_VERIFY=1 check");
    hk_copyback(stat_ship.data());

    *reinterpret_cast<uint32_t*>(g_mock_image + mac_dm_off::kRngCounterGlobal) = 100u;
    *reinterpret_cast<uint32_t*>(g_mock_image + mac_dm_off::kRngSeedGlobal)    = 0x12345678u;
    std::vector<uint32_t> rng_buf(131u, 0u);
    hk_rng("test.cpp", 1, rng_buf.data(), 131u);
    CHECK(*reinterpret_cast<uint32_t*>(g_mock_image + mac_dm_off::kRngCounterGlobal) == 231u,
          "S4M4a CRandom::GenerateBatch advanced g_rng_counter by exact batch count under MTS_MICRO_VERIFY=1");

    // Wire Mach-O TLV descriptor + 2 fleets (1 OOC, 1 in-combat) for S4M4b UpdateShipParallel_Range
    *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kDebugThreadSlotTlv) =
        reinterpret_cast<void*>(&mock_tlv_thunk);
    std::vector<uint8_t> flt_ooc(0x1300u, 0u), flt_cmb(0x1300u, 0u);
    *reinterpret_cast<uint32_t*>(flt_ooc.data() + mac_dm_off::kFleetHandleOff)    = 1u;
    *reinterpret_cast<uint32_t*>(flt_cmb.data() + mac_dm_off::kFleetHandleOff)    = 2u;
    *reinterpret_cast<int32_t*>(flt_cmb.data() + mac_dm_off::kFleetShipCountOff)  = 5;
    *reinterpret_cast<uint8_t**>(flt_cmb.data() + mac_dm_off::kFleetCombatFleetPtrOff) = flt_cmb.data();
    *reinterpret_cast<int32_t*>(flt_cmb.data() + mac_dm_off::kFleetCombatActiveIntOff) = 1;

    MockPoolSlot fslots[4]{};
    fslots[1].ptr = flt_ooc.data();
    fslots[2].ptr = flt_cmb.data();
    uint8_t fpool[0x40]{};
    *reinterpret_cast<MockPoolSlot**>(fpool + mac_dm_off::kPoolSlotsOff) = fslots;
    *reinterpret_cast<uint32_t*>(fpool + mac_dm_off::kPoolCapOff)        = 4u;
    *reinterpret_cast<uint8_t**>(g_mock_image + mac_dm_off::kFleetPoolPtr) = fpool;
    *reinterpret_cast<void**>(g_mock_image + mac_dm_off::kNullFleetPtr)    = flt_ooc.data();

    std::vector<uint8_t> ship_in_cmb(0x1380u, 0u);
    *reinterpret_cast<uint32_t*>(stat_ship.data() + mac_dm_off::kShipFleetHandleOff)   = 1u;
    *reinterpret_cast<uint32_t*>(ship_in_cmb.data() + mac_dm_off::kShipFleetHandleOff) = 2u;
    uint8_t* ship_ptrs[4] = { stat_ship.data(), stat_ship.data(), ship_in_cmb.data(), stat_ship.data() };
    uint8_t ship_arr_hdr[24]{}, rand_arr_hdr[24]{}, map_empty[24]{};
    *reinterpret_cast<uint8_t***>(ship_arr_hdr + 8) = ship_ptrs;
    *reinterpret_cast<uint32_t**>(rand_arr_hdr + 8) = rng_buf.data();
    void* range_ctx[3] = { ship_arr_hdr, rand_arr_hdr, map_empty };

    g_mock_combat_calls = 0;
    hk_shippar(range_ctx, 0, 4);
    CHECK(g_mock_combat_calls == 1u && *reinterpret_cast<int32_t*>(g_mock_dbg_slot + 0x10u) == 3,
          "S4M4b skipped 3 OOC ships, invoked zero-copy body on 1 in-combat ship, and updated TLV loop index");
#endif

    const MacDailyMicroStats telem = get_mac_daily_micro_stats();
    CHECK(telem.daily_verify_checks >= 3u && telem.daily_verify_mismatches == 0u &&
          telem.micro_verify_checks >= 2u && telem.micro_verify_mismatches == 0u,
          "Zero daily/micro shadow-verifier mismatches across all exercised detours");
#if defined(__APPLE__) && defined(__aarch64__)
    CHECK(telem.access_owner_misses == 8u && telem.access_owner_hits == 56u,
          "D4 AccessOwnerCache memoized 8 distinct owners across 64 stars (56/64 O(1) hits)");
#endif

    shutdown_opt_mac_daily_micro();
    unsetenv("MTS_DAILY_VERIFY");
    unsetenv("MTS_MICRO_VERIFY");

#if defined(__APPLE__) && defined(__aarch64__)
    munmap(g_mock_image, kImageSize);
    g_mock_image = nullptr;
#endif
}

} // namespace

int main() {
    std::printf("=== Stage M3B: test_mac_daily_micro (Apple Silicon arm64) ===\n");
    test_hook_specs_and_binary_signatures();
    test_s4d3_explored_cache_and_mutations();
    test_sin_lut_and_fixed_math_exhaustive();
    test_d1_sector_hop_bfs_parity();
    test_micro_prng_combat_map_and_stationary_ship();
    test_lifecycle_and_live_arm64_detours();

    std::printf("=== Summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
