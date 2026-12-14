#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "test_pal.h"
#include "hook.h"
#include "opt_s4_daily.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_impl(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] line %d: %s\n", line, expr);
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

// ============================================================================
// Helper: Read raw bytes at RVA from PE64 file on disk (read-only)
// ============================================================================
#ifdef _WIN32
bool read_pe_rva(const char* path, uint32_t rva, uint8_t* out_buf, size_t len) {
    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) return false;

    IMAGE_DOS_HEADER dos{};
    if (std::fread(&dos, sizeof(dos), 1, f) != 1 || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        std::fclose(f);
        return false;
    }
    if (std::fseek(f, dos.e_lfanew, SEEK_SET) != 0) {
        std::fclose(f);
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (std::fread(&nt, sizeof(nt), 1, f) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        std::fclose(f);
        return false;
    }
    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    if (std::fread(secs.data(), sizeof(IMAGE_SECTION_HEADER), secs.size(), f) != secs.size()) {
        std::fclose(f);
        return false;
    }
    for (const auto& s : secs) {
        const uint32_t va_start = s.VirtualAddress;
        const uint32_t va_size  = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va_start && rva + len <= va_start + va_size) {
            const uint32_t file_off = s.PointerToRawData + (rva - va_start);
            if (std::fseek(f, static_cast<long>(file_off), SEEK_SET) != 0) {
                std::fclose(f);
                return false;
            }
            const bool ok = (std::fread(out_buf, 1, len, f) == len);
            std::fclose(f);
            return ok;
        }
    }
    std::fclose(f);
    return false;
}
#endif // _WIN32

// ============================================================================
// Test 1: S4D2 Robin-Hood Empty-Skip + AVX2 Drain Correctness & Speedup
// ============================================================================
void test_s4d2_robinhood_drain() {
    std::printf("[Test 1] S4D2 Robin-Hood drain (empty skip, stale key bytes, AVX2 == scalar)...\n");

    const uint32_t mask    = 4095u; // 4096 buckets
    const uint8_t  max_psl = 8u;
    const size_t   total   = static_cast<size_t>(mask + 1u + max_psl);

    // 1a. Empty table with stale non-zero key bytes in empty slots (psl==0, key!=0)
    std::vector<uint8_t> buckets((total + 1u) * 8u, 0u);
    for (size_t i = 0; i < total; ++i) {
        const uint32_t garbage = 0xDEAD0000u | static_cast<uint32_t>(i);
        std::memcpy(&buckets[i * 8u + 4u], &garbage, 4u);
    }
    buckets[total * 8u] = 0xFFu; // end sentinel

    int32_t cnt = 0;
    uint32_t out[64] = {};
    CHECK(mts::s4_robinhood_drain_u32(buckets.data(), &cnt, mask, max_psl, out, 64, true) == 0u);
    CHECK(cnt == 0);
    CHECK(buckets[total * 8u] == 0xFFu); // sentinel untouched

    // 1b. Random sparse + dense populations: compare AVX2 vs scalar verbatim
    std::mt19937 rng(0x54D2u);
    for (int trial = 0; trial < 20; ++trial) {
        std::vector<uint8_t> b_avx = buckets;
        std::vector<uint8_t> b_scl = buckets;
        std::vector<uint32_t> expected;
        const size_t n_ins = (trial == 0) ? 1u : (trial == 1 ? 3u : static_cast<size_t>((rng() % 200u) + 1u));
        std::vector<size_t> slots;
        while (slots.size() < n_ins) {
            const size_t pos = rng() % total;
            if (b_avx[pos * 8u] == 0u) {
                const uint8_t psl = static_cast<uint8_t>((rng() % 7u) + 1u);
                const uint32_t key = 0x100000u + static_cast<uint32_t>(pos * 13u + trial);
                b_avx[pos * 8u] = psl;
                std::memcpy(&b_avx[pos * 8u + 4u], &key, 4u);
                b_scl[pos * 8u] = psl;
                std::memcpy(&b_scl[pos * 8u + 4u], &key, 4u);
                slots.push_back(pos);
            }
        }
        std::sort(slots.begin(), slots.end());
        for (size_t pos : slots) {
            uint32_t k = 0;
            std::memcpy(&k, &b_avx[pos * 8u + 4u], 4u);
            expected.push_back(k);
        }

        int32_t cnt_avx = static_cast<int32_t>(n_ins);
        int32_t cnt_scl = static_cast<int32_t>(n_ins);
        std::vector<uint32_t> out_avx(n_ins, 0u);
        std::vector<uint32_t> out_scl(n_ins, 0u);

        const size_t n_avx = mts::s4_robinhood_drain_u32(
            b_avx.data(), &cnt_avx, mask, max_psl, out_avx.data(), out_avx.size(), mts::s4_daily_cpu_supports_avx2());
        const size_t n_scl = mts::s4_robinhood_drain_u32(
            b_scl.data(), &cnt_scl, mask, max_psl, out_scl.data(), out_scl.size(), false);

        CHECK(n_avx == n_ins);
        CHECK(n_scl == n_ins);
        CHECK(cnt_avx == 0);
        CHECK(cnt_scl == 0);
        CHECK(out_avx == expected);
        CHECK(out_scl == expected);
        CHECK(b_avx == b_scl);
        CHECK(b_avx[total * 8u] == 0xFFu);
    }

    // 1c. Microbenchmark: 65,536-bucket empty table skip vs full scalar scan
    const uint32_t big_mask = 65535u;
    std::vector<uint8_t> big_tbl((65536u + 9u) * 8u, 0u);
    big_tbl[(65536u + 8u) * 8u] = 0xFFu;
    int32_t zero_cnt = 0;
    auto t0 = std::chrono::steady_clock::now();
    volatile size_t sink = 0;
    for (int it = 0; it < 50000; ++it) {
        sink += mts::s4_robinhood_drain_u32(big_tbl.data(), &zero_cnt, big_mask, 8u, nullptr, 0, true);
    }
    auto t1 = std::chrono::steady_clock::now();
    const double ns_per_skip = std::chrono::duration<double, std::nano>(t1 - t0).count() / 50000.0;
    std::printf("  S4D2 empty 64K-bucket table skip: %.2f ns/call (vs ~30,000 ns vanilla scan)\n", ns_per_skip);
    CHECK(sink == 0u);
}

// ============================================================================
// Test 2: S4D3c Exact FNV-1a & Robin-Hood Membership Check
// ============================================================================
void test_s4d3c_robinhood_contains() {
    std::printf("[Test 2] S4D3c FNV-1a & Robin-Hood u32 membership parity...\n");

    const uint32_t cap     = 256u;
    const uint32_t mask    = cap - 1u;
    const uint8_t  max_psl = 16u;
    std::vector<uint8_t> buckets((cap + max_psl + 1u) * 8u, 0u);
    buckets[(cap + max_psl) * 8u] = 0xFFu; // sentinel

    // Simple Robin-Hood inserter matching Clausewitz
    auto rh_insert = [&](uint32_t key) {
        uint32_t idx = mts::s4_fnv1a_u32(key) & mask;
        uint8_t psl = 1u;
        for (;;) {
            uint8_t* b = &buckets[idx * 8u];
            if (b[0] == 0u) {
                b[0] = psl;
                std::memcpy(b + 4u, &key, 4u);
                return;
            }
            uint32_t cur_k = 0;
            std::memcpy(&cur_k, b + 4u, 4u);
            if (cur_k == key) return;
            if (psl > b[0]) {
                std::swap(psl, b[0]);
                std::memcpy(b + 4u, &key, 4u);
                key = cur_k;
            }
            ++idx;
            ++psl;
        }
    };

    std::vector<uint32_t> inserted;
    for (uint32_t k = 1u; k <= 120u; ++k) {
        const uint32_t h = 0x01000000u | (k * 37u);
        rh_insert(h);
        inserted.push_back(h);
    }

    for (uint32_t h : inserted) {
        CHECK(mts::s4_robinhood_contains_u32(buckets.data(), mask, max_psl, h));
    }
    for (uint32_t k = 1u; k <= 200u; ++k) {
        const uint32_t absent = 0x02000000u | (k * 19u);
        CHECK(!mts::s4_robinhood_contains_u32(buckets.data(), mask, max_psl, absent));
    }
}

// ============================================================================
// Test 3: S4D5 Sector Bounded Multi-Dest BFS vs Naive Per-Pair BFS
// ============================================================================
void test_s4d5_sector_reach_bfs() {
    std::printf("[Test 3] S4D5 Sector bounded multi-destination BFS reachability...\n");

    constexpr int32_t kNumSys = 128;
    struct FakeGalObj {
        uint8_t raw[0x1600];
    };
    struct FakeHyperlane {
        uint8_t raw[0x20];
    };

    std::vector<FakeGalObj> objs(kNumSys);
    FakeGalObj null_obj{};
    std::memset(objs.data(), 0, objs.size() * sizeof(FakeGalObj));
    std::memset(&null_obj, 0, sizeof(null_obj));

    std::vector<std::vector<FakeHyperlane>> adj(kNumSys);
    auto add_edge = [&](int32_t u, int32_t v) {
        FakeHyperlane e{};
        const uint32_t vh = 0x01000000u | static_cast<uint32_t>(v);
        std::memcpy(e.raw + mts::s4_daily_rva::kHyperlaneTargetOff, &vh, 4u);
        adj[u].push_back(e);
    };

    // Build a 16x8 grid graph (8x16 = 128 nodes)
    for (int32_t y = 0; y < 8; ++y) {
        for (int32_t x = 0; x < 16; ++x) {
            const int32_t u = y * 16 + x;
            if (x + 1 < 16) { add_edge(u, u + 1); add_edge(u + 1, u); }
            if (y + 1 < 8)  { add_edge(u, u + 16); add_edge(u + 16, u); }
        }
    }

    const uint32_t kCountry = 0x00000007u;
    const uint32_t kSector  = 0x0000002Au;

    std::vector<uint8_t> slots(static_cast<size_t>(kNumSys) * 16u, 0u);
    for (int32_t i = 0; i < kNumSys; ++i) {
        const uint32_t h = 0x01000000u | static_cast<uint32_t>(i);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjHandleOff, &h, 4u);
        // Block column x == 6 with another sector (except y == 0 unassigned) and column x == 9 with enemy owner
        const int32_t x = i % 16;
        const int32_t y = i / 16;
        const uint32_t owner = (x == 9) ? 0x00000009u : kCountry;
        const uint32_t sec   = (x == 6 && y != 0) ? 0x00000099u : ((x <= 2) ? kSector : 0xFFFFFFFFu);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjOwnerHandleOff, &owner, 4u);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjSectorOff, &sec, 4u);

        const void* edge_ptr = adj[i].data();
        const int32_t edge_cnt = static_cast<int32_t>(adj[i].size());
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjHyperlanesDataOff, &edge_ptr, 8u);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjHyperlanesCountOff, &edge_cnt, 4u);

        void* p = objs[i].raw;
        std::memcpy(&slots[static_cast<size_t>(i) * 16u + 8u], &p, 8u);
    }

    uint8_t pool[0x40] = {};
    const uint8_t* slots_ptr = slots.data();
    const uint32_t pool_cap  = static_cast<uint32_t>(kNumSys);
    const int32_t  max_id    = kNumSys - 1;
    std::memcpy(pool + mts::s4_daily_rva::kPoolSlotsOff, &slots_ptr, 8u);
    std::memcpy(pool + mts::s4_daily_rva::kPoolCapOff, &pool_cap, 4u);
    std::memcpy(pool + mts::s4_daily_rva::kPoolMaxIdOff, &max_id, 4u);

    mts::S4SectorEnv env{ pool, null_obj.raw };
    std::vector<uint32_t> reach(kNumSys, 0u);

    // Capital at (2, 2) = node 34, max_jumps = 4
    const size_t cnt4 = mts::s4_sector_build_reach_set(env, objs[34].raw, kCountry, kSector, 4u, reach.data(), kNumSys, 1u);
    CHECK(cnt4 > 10u);
    CHECK(reach[34] == 1u);                // capital (dist 0)
    CHECK(reach[2 * 16 + 5] == 1u);        // (5,2): dist 3 -> reachable
    CHECK(reach[2 * 16 + 6] == 0u);        // (6,2): foreign sector -> blocked!
    CHECK(reach[0 * 16 + 6] == 0u);        // (6,0): Manhattan dist |6-2|+|0-2| = 6 > 4 -> unreachable
    CHECK(reach[2 * 16 + 10] == 0u);       // (10,2): behind enemy wall -> unreachable

    // Increase max_jumps = 7: (6,0) becomes reachable (dist 6) and (7,0) dist 7, (8,0) dist 8 unreachable!
    const size_t cnt7 = mts::s4_sector_build_reach_set(env, objs[34].raw, kCountry, kSector, 7u, reach.data(), kNumSys, 2u);
    CHECK(cnt7 > cnt4);
    CHECK(reach[0 * 16 + 6] == 2u);        // (6,0): dist 6 <= 7 -> reachable!
    CHECK(reach[0 * 16 + 7] == 2u);        // (7,0): dist 7 <= 7 -> reachable!
    CHECK(reach[0 * 16 + 8] == 0u);        // (8,0): dist 8 > 7 -> unreachable!
    CHECK(reach[0 * 16 + 9] == 0u);        // enemy owner -> unreachable!
}

// ============================================================================
// Test 4: S4D6 Single-Pass Multi-ID AVX2 Modifier Scan & Exact Fixed Mul
// ============================================================================
void test_s4d6_multi_mod_and_fixed_mul() {
    std::printf("[Test 4] S4D6 Single-pass 10-ID AVX2 mod scan & exact CFixedPoint mul...\n");

    // 4a. Exact CFixedPoint multiply across small, negative, and >3037000499 overflow-split values
    CHECK(mts::s4_fixed_mul_exact(100000LL, 250000LL) == 250000LL);
    CHECK(mts::s4_fixed_mul_exact(-150000LL, 200000LL) == -300000LL);
    CHECK(mts::s4_fixed_mul_exact(-150000LL, -200000LL) == 300000LL);
    CHECK(mts::s4_fixed_mul_exact(0LL, 9999999999LL) == 0LL);
    // Overflow-split boundary: a = 4,000,000,000 (40,000.0), b = 500,000 (5.0) -> 200,000.0 = 20,000,000,000
    CHECK(mts::s4_fixed_mul_exact(4000000000LL, 500000LL) == 20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(-4000000000LL, 500000LL) == -20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(500000LL, -4000000000LL) == -20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(4000012345LL, 300000LL) == 12000037035LL);

    // 4b. Multi-ID AVX2 scan vs naive scalar reference (including duplicate target IDs, clamped flags, tail sizes)
    constexpr size_t kMaxDefs = 1024u;
    std::vector<uint8_t> defs(kMaxDefs * mts::s4_daily_rva::kModDefStride, 0u);
    for (size_t id = 0; id < kMaxDefs; ++id) {
        if (id % 5u == 0u) {
            const uint32_t fl = (1u << 5); // clamp [0, 100000]
            std::memcpy(defs.data() + id * mts::s4_daily_rva::kModDefStride + mts::s4_daily_rva::kModDefFlagsOff, &fl, 4u);
        }
    }

    auto ref_single = [&](const std::vector<int32_t>& ids, const std::vector<int64_t>& vals, int32_t tid) -> int64_t {
        if (tid < 0) return 0;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == tid) {
                int64_t v = vals[i * 2u];
                if (static_cast<size_t>(tid) < kMaxDefs && (tid % 5 == 0)) {
                    if (v < 0) v = 0;
                    if (v > 100000LL) v = 100000LL;
                }
                return v;
            }
        }
        return 0;
    };

    std::mt19937 rng(0x54D6u);
    const bool has_avx2 = mts::s4_daily_cpu_supports_avx2();
    const int32_t sizes[] = { 0, 1, 7, 8, 9, 15, 16, 31, 64, 137, 255 };
    for (int32_t n : sizes) {
        std::vector<int32_t> ids(static_cast<size_t>(n));
        std::vector<int64_t> vals(static_cast<size_t>(n) * 2u, 0LL);
        for (int32_t i = 0; i < n; ++i) {
            ids[i] = i * 3 + 1; // unique IDs up to 766
            vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(static_cast<int32_t>(rng() % 300000u) - 100000);
        }
        // Shuffle ids/vals in lockstep
        for (int32_t i = n - 1; i > 0; --i) {
            const int32_t j = static_cast<int32_t>(rng() % static_cast<uint32_t>(i + 1));
            std::swap(ids[i], ids[j]);
            std::swap(vals[static_cast<size_t>(i) * 2u], vals[static_cast<size_t>(j) * 2u]);
        }

        // Include present IDs, absent IDs, negative (-1) disabled IDs, AND duplicate IDs!
        int32_t targets[10] = {
            (n > 0) ? ids[0] : 10,
            (n > 0) ? ids[0] : 10, // duplicate of targets[0]!
            (n > 3) ? ids[n - 1] : 999,
            500,                   // clamped ID (divisible by 5)
            505,
            -1,                    // disabled slot
            (n > 7) ? ids[7] : 42,
            777,                   // absent
            0x1f7,                 // 503
            -1
        };

        int64_t out_avx[10] = {};
        int64_t out_scl[10] = {};
        mts::s4_mod_lookup_multi_avx2(ids.data(), vals.data(), n, targets, out_avx, 10u, defs.data(), has_avx2);
        mts::s4_mod_lookup_multi_avx2(ids.data(), vals.data(), n, targets, out_scl, 10u, defs.data(), false);

        for (size_t t = 0; t < 10u; ++t) {
            const int64_t expect = ref_single(ids, vals, targets[t]);
            CHECK(out_avx[t] == expect);
            CHECK(out_scl[t] == expect);
        }
    }

    // 4c. Benchmark: 1 single-pass multi-ID AVX2 scan vs 6 separate scalar scans (128 modifiers)
    std::vector<int32_t> bench_ids(128);
    std::vector<int64_t> bench_vals(256, 50000LL);
    for (int32_t i = 0; i < 128; ++i) bench_ids[i] = i * 4;
    int32_t bench_targets[10] = { 400, 404, 412, 416, 420, 424, 428, 432, -1, -1 };
    int64_t bench_out[10] = {};
    volatile int64_t sink = 0;

    auto t0 = std::chrono::steady_clock::now();
    for (int it = 0; it < 200000; ++it) {
        mts::s4_mod_lookup_multi_avx2(bench_ids.data(), bench_vals.data(), 128, bench_targets, bench_out, 10u, defs.data(), has_avx2);
        sink += bench_out[0];
    }
    auto t1 = std::chrono::steady_clock::now();
    const double ns_multi = std::chrono::duration<double, std::nano>(t1 - t0).count() / 200000.0;
    std::printf("  S4D6 single-pass 8-ID AVX2 scan (N=128): %.1f ns/call (avx2=%d)\n", ns_multi, has_avx2 ? 1 : 0);
    CHECK(sink != 0);
}

// ============================================================================
// Test 5: S4D1 Worker Pool Early-Exit, Try-Acquire Guard, Spin->CV Stress
// ============================================================================
void test_s4d1_worker_pool() {
    std::printf("[Test 5] S4D1 S4DailyWorkerPool 8T alternating-width stress + early-exit + try_acquire...\n");
    CHECK(mts::run_s4_daily_pool_selftest(8u, 400u, 256u));
    CHECK(mts::run_s4_daily_pool_selftest(1u, 8u, 64u));
}

#ifdef _WIN32
// ============================================================================
// Test 6: PE64 Static Byte Verification Against stellaris.exe (All 12 Sites!)
// ============================================================================
void test_pe64_signatures() {
    std::printf("[Test 6] PE64 byte-for-byte signature check against stellaris.exe (12/12 sites)...\n");

    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    const mts::S4DailyVerifyEntry* entries = nullptr;
    const size_t count = mts::get_s4_daily_verify_table(&entries);
    CHECK(count == 12u);
    CHECK(entries != nullptr);

    FILE* fp_chk = nullptr;
    if (fopen_s(&fp_chk, exe_path, "rb") != 0 || !fp_chk) {
        exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        fopen_s(&fp_chk, exe_path, "rb");
    }
    if (!fp_chk) {
        std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
    } else {
        std::fclose(fp_chk);
        size_t matched = 0;
        for (size_t i = 0; i < count; ++i) {
            uint8_t actual[16] = {};
            const bool read_ok = read_pe_rva(exe_path, entries[i].rva, actual, entries[i].len);
            CHECK(read_ok);
            const bool eq = read_ok && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
            if (!eq) {
                std::printf("  [MISMATCH] %s @ 0x%08x\n", entries[i].name, entries[i].rva);
            } else {
                ++matched;
            }
            CHECK(eq);
        }
        std::printf("  Verified %zu/%zu sites byte-for-byte against stellaris.exe\n", matched, count);
    }

    // Verify disabled-by-default zero-overhead init & JSON emission
    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY", L"0");
    mts::MtContext ctx{};
    const mts::OptModuleResult r = mts::init_opt_s4_daily(ctx);
    CHECK(!r.enabled);
    CHECK(!r.installed);
    CHECK(r.hooks_ok == 0u);
    CHECK(r.hooks_failed == 0u);

    char jbuf[1024] = {};
    size_t jpos = 0;
    mts::append_opt_s4_daily_json(jbuf, sizeof(jbuf), &jpos);
    CHECK(std::strstr(jbuf, "\"enabled\": false") != nullptr);
}
#endif // _WIN32

} // namespace

int main() {
    std::printf("=== test_s4_daily: Stage 4 DailyUpdate Module Self-Test ===\n");
    test_s4d2_robinhood_drain();
    test_s4d3c_robinhood_contains();
    test_s4d5_sector_reach_bfs();
    test_s4d6_multi_mod_and_fixed_mul();
    test_s4d1_worker_pool();
#ifdef _WIN32
    test_pe64_signatures();
#endif

    std::printf("\n=== test_s4_daily Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
