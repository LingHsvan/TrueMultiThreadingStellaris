#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "test_pal.h"
#include "../src/opt_s4_ai.h"

#ifdef _WIN32
#include <intrin.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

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

uint64_t xorshift64(uint64_t& s) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

// Exact 128-bit reference for (a * b) / 100000 (signed truncation toward zero)
int64_t ref_fixed_mul_128(int64_t a, int64_t b) {
    if (a == 0 || b == 0) return 0;
    const bool neg = (a < 0) != (b < 0);
    const uint64_t ua = (a < 0) ? (0ULL - static_cast<uint64_t>(a)) : static_cast<uint64_t>(a);
    const uint64_t ub = (b < 0) ? (0ULL - static_cast<uint64_t>(b)) : static_cast<uint64_t>(b);
#if defined(_MSC_VER)
    uint64_t hi = 0;
    const uint64_t lo = _umul128(ua, ub, &hi);
    // Divide 128-bit (hi:lo) by 100000 using _udiv128 (hi < 100000 for all inputs tested here)
    uint64_t rem = 0;
    const uint64_t q = _udiv128(hi, lo, 100000ULL, &rem);
#else
    const unsigned __int128 prod = static_cast<unsigned __int128>(ua) * static_cast<unsigned __int128>(ub);
    const uint64_t q = static_cast<uint64_t>(prod / 100000ULL);
#endif
    return neg ? (0LL - static_cast<int64_t>(q)) : static_cast<int64_t>(q);
}

// ============================================================================
// Test 1: S4A5 Exact CFixedPoint Multiply (fast path + overflow-split path)
// ============================================================================
void test_fixed_mul_exact() {
    std::printf("[Test 1] S4A5 s4_ai_fixed_mul_exact...\n");
    const int64_t edge_cases[] = {
        0LL, 1LL, -1LL, 100000LL, -100000LL, 99999LL, -99999LL,
        150000LL, -150000LL, 3037000499LL, -3037000499LL,
        3037000500LL, -3037000500LL, 10000000000LL, -10000000000LL,
        1234567890123LL, -1234567890123LL
    };

    bool all_ok = true;
    for (int64_t a : edge_cases) {
        for (int64_t b : edge_cases) {
            // Avoid 128-bit quotient overflow when |a*b| >= 100000 * 2^64 (not possible with <=1.2e12)
            // Keep |hi| < 100000 for _udiv128: |a|*|b| < 100000 * 2^64 (~1.8e24), safe for <=1.2e12^2=1.44e24!
            // Also check overflow-split doesn't overflow int64 in Stellaris itself (|a*b/100000| < 2^62):
            const double prod_d = static_cast<double>(a) * static_cast<double>(b) / 100000.0;
            if (prod_d > 4e18 || prod_d < -4e18) continue;
            const int64_t got = mts::s4_ai_fixed_mul_exact(a, b);
            const int64_t ref = ref_fixed_mul_128(a, b);
            if (got != ref) {
                std::printf("    mismatch a=%lld b=%lld got=%lld ref=%lld\n",
                            static_cast<long long>(a), static_cast<long long>(b),
                            static_cast<long long>(got), static_cast<long long>(ref));
                all_ok = false;
            }
        }
    }
    check_cond(all_ok, "fixed_mul edge-case matrix matches 128-bit exact reference");

    uint64_t rng = 0x123456789ABCDEF0ULL;
    bool rand_ok = true;
    for (int i = 0; i < 2000; ++i) {
        const int64_t a = static_cast<int64_t>(xorshift64(rng) % 200000000000ULL) - 100000000000LL;
        const int64_t b = static_cast<int64_t>(xorshift64(rng) % 40000000000ULL)  - 20000000000LL;
        const int64_t got = mts::s4_ai_fixed_mul_exact(a, b);
        const int64_t ref = ref_fixed_mul_128(a, b);
        if (got != ref) {
            rand_ok = false;
            break;
        }
    }
    check_cond(rand_ok, "fixed_mul 2000 random large-value trials match 128-bit exact reference");
}

// ============================================================================
// Test 2: S4A5 3-ID AVX2/Scalar Scan + Open-Addressed Planet Modifier Cache
// ============================================================================
void test_planet_mod_lookup_and_cache() {
    std::printf("[Test 2] S4A5 3-ID AVX2/scalar scan & S4AiPlanetModCache...\n");
    const bool has_avx2 = mts::s4_ai_cpu_supports_avx2();
    std::printf("  CPU AVX2 support: %s\n", has_avx2 ? "YES" : "NO");

    // Synthetic mod_defs table (512 entries, stride 0xb0, flags at +0xa8; every 5th mod has clamp bit 5 set)
    constexpr int32_t kNumDefs = 512;
    std::vector<uint8_t> mod_defs(static_cast<size_t>(kNumDefs) * mts::s4_ai_rva::kModDefStride, 0u);
    for (int32_t m = 0; m < kNumDefs; ++m) {
        if ((m % 5) == 0) {
            *reinterpret_cast<uint32_t*>(mod_defs.data() + static_cast<size_t>(m) * mts::s4_ai_rva::kModDefStride +
                                         mts::s4_ai_rva::kModDefFlagsOff) = (1u << 5);
        }
    }

    auto ref_lookup_one = [&](const std::vector<int32_t>& ids, const std::vector<int64_t>& vals2, int32_t target) -> int64_t {
        if (target == mts::S4AiPlanetModCache::kEmptyKey) return 0;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == target) {
                int64_t v = vals2[i * 2u];
                if (target >= 0 && target < kNumDefs && ((target % 5) == 0)) {
                    if (v < 0) v = 0;
                    if (v > mts::s4_ai_rva::kFixedPointOne) v = mts::s4_ai_rva::kFixedPointOne;
                }
                return v;
            }
        }
        return 0;
    };

    const int32_t counts[] = { 0, 1, 3, 7, 8, 9, 15, 16, 17, 63, 64, 128, 300 };
    uint64_t rng = 0xCAFEBABE11223344ULL;
    mts::S4AiPlanetModCache cache{};

    bool all_match = true;
    for (int32_t cnt : counts) {
        std::vector<int32_t> ids(static_cast<size_t>(cnt));
        std::vector<int64_t> vals2(static_cast<size_t>(cnt) * 2u, 0LL);
        for (int32_t i = 0; i < cnt; ++i) {
            // Deliberately inject ~10% duplicate IDs to verify first-occurrence-wins semantics!
            ids[static_cast<size_t>(i)] = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            vals2[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(xorshift64(rng) % 400000ULL) - 100000LL;
            vals2[static_cast<size_t>(i) * 2u + 1u] = 0x11111111LL; // canary second qword
        }

        cache.build(1u + static_cast<uint64_t>(cnt), &cnt, ids.data(), vals2.data(), cnt, mod_defs.data());
        if (cache.overflow) {
            all_match = false;
            break;
        }

        for (int trial = 0; trial < 40; ++trial) {
            int32_t q[3];
            for (int k = 0; k < 3; ++k) {
                const uint64_t r = xorshift64(rng) % 10u;
                if (r == 0u)      q[k] = mts::S4AiPlanetModCache::kEmptyKey;
                else if (r == 1u) q[k] = -1;
                else if (r < 6u && cnt > 0) q[k] = ids[static_cast<size_t>(xorshift64(rng) % static_cast<uint64_t>(cnt))];
                else              q[k] = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            }
            int64_t out_sc[3]  = {};
            int64_t out_avx[3] = {};
            mts::s4_ai_mod_lookup_3id(ids.data(), vals2.data(), cnt, q[0], q[1], q[2], out_sc, mod_defs.data(), false);
            mts::s4_ai_mod_lookup_3id(ids.data(), vals2.data(), cnt, q[0], q[1], q[2], out_avx, mod_defs.data(), has_avx2);

            for (int k = 0; k < 3; ++k) {
                const int64_t ref = ref_lookup_one(ids, vals2, q[k]);
                const int64_t hsh = cache.lookup(q[k]);
                if (out_sc[k] != ref || out_avx[k] != ref || hsh != ref) {
                    std::printf("    mod mismatch cnt=%d q=%d ref=%lld sc=%lld avx=%lld hash=%lld\n",
                                cnt, q[k],
                                static_cast<long long>(ref), static_cast<long long>(out_sc[k]),
                                static_cast<long long>(out_avx[k]), static_cast<long long>(hsh));
                    all_match = false;
                    break;
                }
            }
            if (!all_match) break;
        }
        if (!all_match) break;
    }
    check_cond(all_match, "AVX2 3-ID scan, scalar 3-ID scan, and S4AiPlanetModCache match 100% (incl. duplicates & clamping)");

    // Overflow guard check (>700 entries)
    std::vector<int32_t> big_ids(750, 1);
    std::vector<int64_t> big_vals(1500, 100);
    cache.build(999u, &big_ids, big_ids.data(), big_vals.data(), 750, mod_defs.data());
    check_cond(cache.overflow, "S4AiPlanetModCache safely sets overflow=true for count > 700");
}

// ============================================================================
// Test 3: S4A2/S4A3 Binary Min-Heap & Resumable Dijkstra Bit-Exactness
// ============================================================================
void test_heap_and_resumable_dijkstra() {
    std::printf("[Test 3] S4A2/S4A3 S4AiMinHeap & Resumable Dijkstra...\n");

    // Verify exact right-child preference on equal-cost tie (0x00cbd77e)
    mts::S4AiHeapEntry buf[16]{};
    int16_t pos[16]{};
    std::fill(std::begin(pos), std::end(pos), static_cast<int16_t>(-1));
    mts::S4AiMinHeap h{ buf, pos, 0, 16 };
    h.push(0, 10);
    h.push(1, 50); // left child of root
    h.push(2, 50); // right child of root
    h.push(3, 90);
    check_cond(h.pop_min() == 0, "min-heap pops minimum element 0");
    // After popping 0, last element (3, cost=90) moved to root; left=(1,50), right=(2,50).
    // Exact vanilla 0x00cbd77e picks RIGHT child (2) on tie!
    check_cond(h.data[0].idx == 2, "min-heap sift-down picks right child on exact tie (matches 0x00cbd77e)");
    check_cond(pos[2] == 0 && pos[3] == 2 && pos[1] == 1, "min-heap pos_map stays coherent after tie sift-down");

    // Random decrease_key + pop_min stress test
    constexpr int32_t kN = 64;
    std::vector<mts::S4AiHeapEntry> rbuf(kN);
    std::vector<int16_t> rpos(kN, -1);
    std::vector<int64_t> cur_cost(kN, 0);
    std::vector<bool> in_heap(kN, false);
    mts::S4AiMinHeap rh{ rbuf.data(), rpos.data(), 0, kN };

    uint64_t rng = 0x5555AAAA12349876ULL;
    for (int32_t i = 0; i < kN; ++i) {
        cur_cost[static_cast<size_t>(i)] = static_cast<int64_t>(100000ULL + (xorshift64(rng) % 500000ULL));
        rh.push(i, cur_cost[static_cast<size_t>(i)]);
        in_heap[static_cast<size_t>(i)] = true;
    }
    for (int step = 0; step < 300; ++step) {
        const int32_t idx = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kN));
        if (in_heap[static_cast<size_t>(idx)] && cur_cost[static_cast<size_t>(idx)] > 100) {
            cur_cost[static_cast<size_t>(idx)] -= static_cast<int64_t>(1ULL + (xorshift64(rng) % 100ULL));
            rh.decrease_key(idx, cur_cost[static_cast<size_t>(idx)]);
        }
    }
    int64_t prev = INT64_MIN;
    bool mono_ok = true;
    int popped = 0;
    while (rh.size > 0) {
        const int32_t u = rh.pop_min();
        if (cur_cost[static_cast<size_t>(u)] < prev) mono_ok = false;
        prev = cur_cost[static_cast<size_t>(u)];
        ++popped;
    }
    check_cond(mono_ok && popped == kN, "min-heap 300 decrease_key ops pop all 64 nodes in non-decreasing order");

    // 50 random graphs x 24 destinations = 1,200 resumable vs fresh bit-exact path comparisons
    const bool dijk_ok = mts::s4_ai_run_resumable_dijkstra_selftest(0x20261204u, 50u);
    check_cond(dijk_ok, "Resumable Dijkstra matches fresh Dijkstra 100% across 1,200 queries (zero-cost bypasses + impassable + ties)");
}

// ============================================================================
// Test 4: S4A4 O(N) Distance-Key Precompute Stable Fleet Sort
// ============================================================================
void test_fleet_stable_sort() {
    std::printf("[Test 4] S4A4 s4_ai_stable_sort_by_key...\n");
    struct FakeFleet {
        int64_t  dist;
        uint32_t id;
    };
    struct Ctx {
        uint64_t evals = 0;
    };
    auto key_fn = [](void* item, void* u) -> int64_t {
        ++static_cast<Ctx*>(u)->evals;
        return static_cast<FakeFleet*>(item)->dist;
    };

    const size_t sizes[] = { 0, 1, 2, 17, 32, 33, 128, 256, 300 };
    uint64_t rng = 0xDEADBEEF87654321ULL;
    bool all_ok = true;
    for (size_t n : sizes) {
        std::vector<FakeFleet> objs(n);
        std::vector<void*> fast_ptrs(n);
        std::vector<void*> ref_ptrs(n);
        for (size_t i = 0; i < n; ++i) {
            // Only 7 distinct distances -> heavy tie-breaking stress!
            objs[i] = { static_cast<int64_t>((xorshift64(rng) % 7u) * 100000LL), static_cast<uint32_t>(i) };
            fast_ptrs[i] = &objs[i];
            ref_ptrs[i]  = &objs[i];
        }

        Ctx ctx{};
        mts::s4_ai_stable_sort_by_key(fast_ptrs.data(), fast_ptrs.data() + n, key_fn, &ctx);
        std::stable_sort(ref_ptrs.begin(), ref_ptrs.end(), [](void* a, void* b) {
            return static_cast<FakeFleet*>(a)->dist < static_cast<FakeFleet*>(b)->dist;
        });

        const uint64_t expected_evals = (n <= 1u) ? 0u : static_cast<uint64_t>(n);
        if (ctx.evals != expected_evals || fast_ptrs != ref_ptrs) {
            all_ok = false;
            break;
        }
    }
    check_cond(all_ok, "s4_ai_stable_sort_by_key preserves exact stability & executes exactly N key evals (stack + vector paths)");
}

// ============================================================================
// Test 5: S4A6 Scope Mask Decoder Unit Tests
// ============================================================================
void test_scope_mask_decoder() {
    std::printf("[Test 5] S4A6 s4_ai_decode_scope_mask_stub...\n");
    uint64_t m = 0xDEAD;

    const uint8_t pat_xor33[] = { 0x33, 0xc0, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_xor33, sizeof(pat_xor33), &m) && m == 0ULL, "decode 33 c0 c3 -> 0");

    const uint8_t pat_xor31[] = { 0x31, 0xc0, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_xor31, sizeof(pat_xor31), &m) && m == 0ULL, "decode 31 c0 c3 -> 0");

    const uint8_t pat_imm32[] = { 0xb8, 0x04, 0x00, 0x01, 0x00, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_imm32, sizeof(pat_imm32), &m) && m == 0x00010004ULL, "decode b8 imm32 c3");

    const uint8_t pat_imm64[] = { 0x48, 0xb8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_imm64, sizeof(pat_imm64), &m) && m == 0x0807060504030201ULL, "decode 48 b8 imm64 c3");

    const uint8_t pat_bad[] = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0xc3 };
    check_cond(!mts::s4_ai_decode_scope_mask_stub(pat_bad, sizeof(pat_bad), &m), "reject non-constant function prologue");
    check_cond(!mts::s4_ai_decode_scope_mask_stub(pat_imm64, 5, &m), "reject truncated buffer");

#ifdef _WIN32
    check_cond(mts::s4_ai_run_trigger_dispatch_selftest(),
               "S4A6 iterative evaluator handles CScopeTrigger non-virtual base call (0x01aff860->0x003dc8a0) + AND/OR/Scripted with 0 recursion");
#endif
}

// ============================================================================
// Test 6: Multi-Threaded Concurrent Core Stress + Default-Off Contract
// ============================================================================
void test_multithreaded_and_contract() {
    std::printf("[Test 6] Concurrent 8-thread stress & default-off lifecycle contract...\n");

#ifdef _WIN32
    // Verify MTS_OPT_S4_AI default-off contract
    SetEnvironmentVariableW(L"MTS_OPT_S4_AI", nullptr);
    mts::MtContext ctx{};
    const mts::OptModuleResult r = mts::init_opt_s4_ai(ctx);
    check_cond(!r.enabled && !r.installed && r.hooks_ok == 0u && r.hooks_failed == 0u,
               "init_opt_s4_ai returns disabled when MTS_OPT_S4_AI is unset");

    char jbuf[256]{};
    size_t jpos = 0;
    mts::append_opt_s4_ai_json(jbuf, sizeof(jbuf), &jpos);
    check_cond(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "disabled JSON matches exact contract");
#endif

    // 8 threads concurrently exercising pure algorithms
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (uint32_t tid = 0; tid < 8u; ++tid) {
        threads.emplace_back([tid, &failures]() {
            if (!mts::s4_ai_run_resumable_dijkstra_selftest(0x1000u + tid * 97u, 15u)) {
                failures.fetch_add(1, std::memory_order_relaxed);
            }
            mts::S4AiPlanetModCache pmc{};
            int32_t ids[32];
            int64_t vals[64]{};
            for (int32_t i = 0; i < 32; ++i) {
                ids[i] = i * 3 + static_cast<int32_t>(tid);
                vals[i * 2] = static_cast<int64_t>(i + 1) * 100000LL;
            }
            pmc.build(tid + 1u, &pmc, ids, vals, 32, nullptr);
            for (int32_t i = 0; i < 32; ++i) {
                if (pmc.lookup(ids[i]) != vals[i * 2]) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    check_cond(failures.load() == 0, "8-thread concurrent stress test completed with 0 failures");
}

#ifdef _WIN32
// ============================================================================
// Test 7: Live PE64 Signature, Patch & CTrigger Vtable Scan on stellaris.exe
// ============================================================================
bool rva_to_file_offset(const IMAGE_NT_HEADERS64* nt, uint32_t rva, size_t file_size, size_t* out_off) {
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint32_t sec_va  = sec->VirtualAddress;
        const uint32_t sec_sz  = std::max(sec->Misc.VirtualSize, sec->SizeOfRawData);
        if (rva >= sec_va && rva < sec_va + sec_sz) {
            const uint32_t delta = rva - sec_va;
            if (delta < sec->SizeOfRawData) {
                const size_t off = static_cast<size_t>(sec->PointerToRawData) + delta;
                if (off < file_size) {
                    *out_off = off;
                    return true;
                }
            }
        }
    }
    return false;
}

void test_live_pe64_stellaris() {
    std::printf("[Test 7] Live PE64 signature, 29B patch & .rdata CTrigger scan on stellaris.exe...\n");
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    FILE* fp = nullptr;
    if (fopen_s(&fp, exe_path, "rb") != 0 || !fp) {
        exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        fopen_s(&fp, exe_path, "rb");
    }
    if (!fp) {
        std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
        return;
    }
    std::fseek(fp, 0, SEEK_END);
    const long fsz_l = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    check_cond(fsz_l > 0, "stellaris.exe opened cleanly (read-only)");
    const size_t fsz = static_cast<size_t>(fsz_l);
    std::vector<uint8_t> raw(fsz);
    const size_t nread = std::fread(raw.data(), 1, fsz, fp);
    std::fclose(fp);
    check_cond(nread == fsz, "stellaris.exe fully read");

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    check_cond(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "valid PE64 headers");
    const uint64_t ib = nt->OptionalHeader.ImageBase;
    check_cond(ib == 0x140000000ULL, "ImageBase == 0x140000000");

    // Verify all 13/13 verify table sites byte-for-byte
    const mts::S4AiVerifyEntry* tbl = nullptr;
    const size_t tbl_cnt = mts::get_s4_ai_verify_table(&tbl);
    check_cond(tbl_cnt == 13u, "verify table has exact 13 sites");

    size_t matched = 0;
    for (size_t i = 0; i < tbl_cnt; ++i) {
        size_t off = 0;
        const bool ok_off = rva_to_file_offset(nt, tbl[i].rva, fsz, &off);
        const bool ok_cmp = ok_off && (off + tbl[i].len <= fsz) &&
                            (std::memcmp(raw.data() + off, tbl[i].expected_bytes, tbl[i].len) == 0);
        if (!ok_cmp) {
            std::printf("    [FAIL] Site %s @ 0x%08x mismatch!\n", tbl[i].name, tbl[i].rva);
        } else {
            ++matched;
        }
    }
    check_cond(matched == tbl_cnt, "all 13/13 S4A hook/patch expected byte signatures match stellaris.exe");

    // Verify untouched loop tail at 0x017d25dd..0x017d25e4 immediately after our 29B SumCountry patch
    const uint8_t* p_exp = nullptr;
    const uint8_t* p_pat = nullptr;
    size_t p_len = 0;
    mts::s4_ai_get_sum_country_patch(&p_exp, &p_pat, &p_len);
    check_cond(p_len == 29u, "SumCountry patch is exactly 29 bytes (<= 32B verify_all.py window)");
    size_t tail_off = 0;
    const uint8_t expected_tail[8] = { 0x48, 0xff, 0xc0, 0x49, 0x3b, 0xc3, 0x7c, 0xdb };
    const bool tail_ok = rva_to_file_offset(nt, mts::s4_ai_rva::kSumCountryLoopPatch + 29u, fsz, &tail_off) &&
                         (std::memcmp(raw.data() + tail_off, expected_tail, sizeof(expected_tail)) == 0);
    check_cond(tail_ok, "SumCountry untouched loop tail (0x017d25dd..0x017d25e4: inc rax; cmp rax, r11; jl 0x017d25c0) verified");

    // Run offline equivalent of S4A6 .rdata CTrigger vtable scanner on stellaris.exe
    const IMAGE_SECTION_HEADER* sec_text  = nullptr;
    const IMAGE_SECTION_HEADER* sec_rdata = nullptr;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::memcmp(sec->Name, ".text", 5) == 0)  sec_text  = sec;
        if (std::memcmp(sec->Name, ".rdata", 6) == 0) sec_rdata = sec;
    }
    check_cond(sec_text != nullptr && sec_rdata != nullptr, "found .text and .rdata sections");

    if (sec_text && sec_rdata) {
        const uint64_t text_va_lo  = ib + sec_text->VirtualAddress;
        const uint64_t text_va_hi  = text_va_lo + sec_text->SizeOfRawData;
        const uint64_t va_eval     = ib + mts::s4_ai_rva::kTriggerEvaluate;
        const uint64_t va_chk      = ib + mts::s4_ai_rva::kTriggerCheckScope;
        const uint64_t va_and      = ib + mts::s4_ai_rva::kAndTriggerEvalImpl;
        const uint64_t va_or       = ib + mts::s4_ai_rva::kOrTriggerEvalImpl;
        const uint64_t va_scripted = ib + mts::s4_ai_rva::kScriptedTriggerEvalImpl;

        const auto* qwords = reinterpret_cast<const uint64_t*>(raw.data() + sec_rdata->PointerToRawData);
        const size_t total_q = sec_rdata->SizeOfRawData / sizeof(uint64_t);

        uint32_t total_vt = 0, cnt_and = 0, cnt_or = 0, cnt_scr = 0, cnt_leaf = 0, max_probe = 0;
        std::vector<uint64_t> hash_tbl(4096u, 0ULL);
        uint32_t insert_fail = 0;

        for (size_t i = 0; i + 24u < total_q; ++i) {
            if (qwords[i + 2] != va_eval || qwords[i + 23] != va_chk) continue;
            const uint64_t fn_impl = qwords[i + 3];
            const uint64_t fn_mask = qwords[i + 14];
            if (fn_impl < text_va_lo || fn_impl >= text_va_hi) continue;
            if (fn_mask < text_va_lo || fn_mask + 16u > text_va_hi) continue;
            const size_t mask_off = static_cast<size_t>(sec_text->PointerToRawData) +
                                    static_cast<size_t>(fn_mask - text_va_lo);
            uint64_t mask = 0;
            if (!mts::s4_ai_decode_scope_mask_stub(raw.data() + mask_off, 16u, &mask)) continue;

            ++total_vt;
            if (fn_impl == va_and)           ++cnt_and;
            else if (fn_impl == va_or)       ++cnt_or;
            else if (fn_impl == va_scripted) ++cnt_scr;
            else                             ++cnt_leaf;

            const uint64_t vt_va = ib + sec_rdata->VirtualAddress + i * 8u;
            uint32_t slot = static_cast<uint32_t>(((vt_va >> 3) * 11400714819323198485ULL) >> 52) & 4095u;
            bool placed = false;
            for (uint32_t p = 0u; p < 32u; ++p) {
                if (hash_tbl[slot] == 0ULL) {
                    hash_tbl[slot] = vt_va;
                    if (p + 1u > max_probe) max_probe = p + 1u;
                    placed = true;
                    break;
                }
                slot = (slot + 1u) & 4095u;
            }
            if (!placed) ++insert_fail;
        }
        std::printf("  S4A6 live .rdata scan: %u vtables (And=%u Or=%u Scripted=%u Leaf=%u max_probe=%u fails=%u)\n",
                    total_vt, cnt_and, cnt_or, cnt_scr, cnt_leaf, max_probe, insert_fail);
        check_cond(total_vt >= 1100u, "S4A6 .rdata scanner discovers >= 1,100 CTrigger vtables");
        check_cond(cnt_and >= 1u && cnt_or >= 1u && cnt_scr >= 1u && cnt_leaf >= 1000u,
                   "S4A6 discovers And, Or, Scripted, and >= 1,000 Leaf trigger vtables");
        check_cond(insert_fail == 0u && max_probe <= 16u,
                   "S4A6 4096-entry immutable hash table inserts 100% of vtables with low probe length");
    }
}
#endif // _WIN32

} // namespace

int main() {
    std::printf("=== Stage 4 opt_s4_ai Standalone Verification Suite ===\n");
    test_fixed_mul_exact();
    test_planet_mod_lookup_and_cache();
    test_heap_and_resumable_dijkstra();
    test_fleet_stable_sort();
    test_scope_mask_decoder();
    test_multithreaded_and_contract();
#ifdef _WIN32
    test_live_pe64_stellaris();
#endif

    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
