#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/opt_s4_ai.h"

#include <intrin.h>
#include <windows.h>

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
    uint64_t hi = 0;
    const uint64_t lo = _umul128(ua, ub, &hi);
    // Divide 128-bit (hi:lo) by 100000 using _udiv128 (hi < 100000 for all inputs tested here)
    uint64_t rem = 0;
    const uint64_t q = _udiv128(hi, lo, 100000ULL, &rem);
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

    check_cond(mts::s4_ai_run_trigger_dispatch_selftest(),
               "S4A6 iterative evaluator handles CScopeTrigger non-virtual base call (0x01aff860->0x003dc8a0) + AND/OR/Scripted with 0 recursion");
}

// ============================================================================
// Test 6: S4A2b Cross-Phase CBypass::CanCountryUse Cache + S4A3 Fleet Key
// ============================================================================
namespace {

uint8_t __fastcall mock_vt_ret1(const void*) noexcept { return 1u; }
uint8_t __fastcall mock_vt_ret0(const void*) noexcept { return 0u; }

#pragma warning(push)
#pragma warning(disable: 4324)

struct MockBpEnv {
    void* vt_valid[20]{};
    void* vt_null[20]{};

    struct alignas(64) GalObj {
        uint8_t data[0x1600]{};
        void* const* vt() const { return *reinterpret_cast<void* const* const*>(data); }
        void set_vt(void** v) { *reinterpret_cast<void***>(data) = v; }
        uint32_t handle() const     { return *reinterpret_cast<const uint32_t*>(data + mts::s4_ai_rva::kGalObjHandleOff); }
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kGalObjHandleOff) = h; }
        void set_owner(uint32_t h)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kGalObjOwnerCountryOff) = h; }
        void set_ctrl(uint32_t h)   { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kGalObjCtrlCountryOff) = h; }
    };
    struct alignas(64) MegaObj {
        uint8_t data[0x200]{};
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kMegaHandleOff) = h; }
        void set_owner(uint32_t h)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kMegaOwnerCountryOff) = h; }
    };
    struct alignas(64) DiploObj {
        uint8_t data[0x40]{};
        void set_vt(void** v)      { *reinterpret_cast<void***>(data) = v; }
        void set_owner_ptr(void* p){ *reinterpret_cast<void**>(data + 0x10) = p; }
    };
    struct alignas(64) TechObj {
        uint8_t data[0x40]{};
        void set_vt(void** v)      { *reinterpret_cast<void***>(data) = v; }
        void set_owner_ptr(void* p){ *reinterpret_cast<void**>(data + 0x10) = p; }
    };
    struct alignas(64) RelObj {
        uint8_t data[0x140]{};
        void set_truce(int32_t t)   { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kRelTruceOff) = t; }
        void set_flags(uint32_t f)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kRelFlagsOff) = f; }
        int32_t  truce() const      { return *reinterpret_cast<const int32_t*>(data + mts::s4_ai_rva::kRelTruceOff); }
        uint32_t flags() const      { return *reinterpret_cast<const uint32_t*>(data + mts::s4_ai_rva::kRelFlagsOff); }
    };
    struct alignas(64) CountryType {
        uint8_t data[0xa0]{};
        void set_flags(uint32_t f)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryTypeFlagsOff) = f; }
    };
    struct alignas(64) CountryObj {
        uint8_t data[0x3a00]{};
        void set_valid_vt(void** v) { *reinterpret_cast<void***>(data + mts::s4_ai_rva::kCountryValidIfaceOff) = v; }
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryHandleOff) = h; }
        uint32_t handle() const     { return *reinterpret_cast<const uint32_t*>(data + mts::s4_ai_rva::kCountryHandleOff); }
        bool is_valid() const {
            const auto* vt = *reinterpret_cast<void* const* const*>(data + mts::s4_ai_rva::kCountryValidIfaceOff);
            return reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(data + mts::s4_ai_rva::kCountryValidIfaceOff) != 0u;
        }
        void set_access(const uint16_t* p, int32_t c) {
            *reinterpret_cast<const uint16_t**>(data + mts::s4_ai_rva::kCountryAccessDataOff) = p;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryAccessCntOff) = c;
        }
        void set_hostile(const uint8_t* p, int32_t c) {
            *reinterpret_cast<const uint8_t**>(data + mts::s4_ai_rva::kCountryHostileDataOff) = p;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryHostileCntOff) = c;
        }
        void set_type(const void* p)  { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTypePtrOff) = p; }
        void set_diplo(const void* p) { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryDiploObjOff) = p; }
        void set_tech(const void* p)  { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTechObjOff) = p; }
        void set_tech_vecs(const void* vec, int32_t vcnt, const int32_t* map, int32_t mcnt) {
            *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTechVecPtrOff) = vec;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryTechVecCntOff) = vcnt;
            *reinterpret_cast<const int32_t**>(data + 0x1ad8u) = map;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryTechMapCntOff) = mcnt;
        }
        void set_rel_map(const void* self, const uint32_t* keys, const void** vals, int32_t cnt) {
            uint8_t* m = data + mts::s4_ai_rva::kDiploMgrRelMapOff;
            *reinterpret_cast<const void**>(m + 0x08) = self;
            *reinterpret_cast<const void***>(m + mts::s4_ai_rva::kRelMapValsOff) = vals;
            *reinterpret_cast<const uint32_t**>(m + mts::s4_ai_rva::kRelMapKeysOff) = keys;
            *reinterpret_cast<int32_t*>(m + mts::s4_ai_rva::kRelMapCntOff) = cnt;
        }
        void set_usable(const void** p, uint32_t c) {
            *reinterpret_cast<const void***>(data + mts::s4_ai_rva::kCountryUsableBpPtrOff) = p;
            *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryUsableBpCntOff) = c;
        }
        void set_explored(const uint32_t* p, uint32_t c) {
            *reinterpret_cast<const uint32_t**>(data + mts::s4_ai_rva::kCountryExpBpPtrOff) = p;
            *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryExpBpCntOff) = c;
        }
    };
    struct alignas(64) BpType {
        uint8_t data[0x700]{};
        void set_enabled(uint8_t v)       { data[mts::s4_ai_rva::kBpTypeEnabledOff] = v; }
        void set_req_explored(uint8_t v)  { data[mts::s4_ai_rva::kBpTypeReqExploredOff] = v; }
        void set_chk_usable(uint8_t v)    { data[mts::s4_ai_rva::kBpTypeChkUsableOff] = v; }
        void set_chk_access(uint8_t v)    { data[mts::s4_ai_rva::kBpTypeCheckAccessOff] = v; }
        void set_chk_hostile(uint8_t v)   { data[mts::s4_ai_rva::kBpTypeCheckHostileOff] = v; }
        void set_trig1_cnt(int32_t c)     { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBpTypeTrig1CntOff) = c; }
        void set_prereq_cnt(int32_t c)    { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBpTypePrereqCntOff) = c; }
    };
    struct alignas(64) BypassObj {
        uint8_t data[0x90]{};
        void set_handle(uint32_t h)    { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassHandleOff) = h; }
        void set_sys18(uint32_t h)     { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassSys18Off) = h; }
        void set_type(const void* t)   { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kBypassTypePtrOff) = t; }
        void set_owner_type(int32_t t) { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBypassOwnerTypeOff) = t; }
        void set_owner_h(uint32_t h)   { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassOwnerHandleOff) = h; }
        void set_active(uint8_t a)     { data[mts::s4_ai_rva::kBypassActiveOff] = a; }
        void set_ctrl_h(uint32_t h)    { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassCtrlCountryOff) = h; }
        void set_sys78(uint32_t h)     { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassSystemOff) = h; }
    };
    struct alignas(64) Pool {
        uint8_t  data[0x30]{};
        uint64_t slots[32]{};
        void init(uint32_t cap) {
            *reinterpret_cast<uint64_t**>(data + mts::s4_ai_rva::kPoolSlotsOff) = slots;
            *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kPoolCapOff) = cap;
        }
        void put(uint32_t idx, const void* obj) {
            slots[static_cast<size_t>(idx) * 2u + 1u] = reinterpret_cast<uintptr_t>(obj);
        }
    };

    static inline MockBpEnv* active = nullptr;

    Pool        gal_pool{}, country_pool{}, mega_pool{};
    GalObj      null_gal{}, sys[4]{};
    MegaObj     null_mega{}, mega0{};
    CountryObj  null_country{}, c[3]{};
    CountryType ctype_norm{}, ctype_fallen{};
    DiploObj    null_diplo{}, diplo[3]{};
    TechObj     tech[3]{};
    RelObj      null_rel{}, rel_01{}, rel_02{}, rel_12{};
    Pool        unused_dummy{};

    uint16_t    acc_buf[3][8]{};
    uint8_t     hos_buf[3][8]{};
    uint32_t    rel_keys[3][4]{};
    const void* rel_vals[3][4]{};
    const void* usable_buf[3][4]{};
    uint32_t    exp_buf[3][8]{};
    uint8_t     tech_vec_buf[3][2 * 40]{};
    int32_t     tech_map_buf[3][4]{};

    BpType      bpt_gw{}, bpt_wh{}, bpt_scripted{};
    BypassObj   bp_gw{}, bp_wh{}, bp_mega{}, bp_scripted{};
    uint8_t     scripted_global_allow = 1u;
    bool        unbuilt_acc_bitmap_allow = true;

    void init_all() {
        vt_valid[1]  = reinterpret_cast<void*>(&mock_vt_ret1);
        vt_valid[17] = reinterpret_cast<void*>(&mock_vt_ret1);
        vt_null[1]   = reinterpret_cast<void*>(&mock_vt_ret0);
        vt_null[17]  = reinterpret_cast<void*>(&mock_vt_ret0);

        gal_pool.init(8u);
        country_pool.init(8u);
        mega_pool.init(4u);

        null_gal.set_vt(vt_null);
        null_gal.set_handle(0xFFFFFFFFu);
        null_gal.set_owner(0xFFFFFFFFu);
        null_gal.set_ctrl(0xFFFFFFFFu);

        null_country.set_valid_vt(vt_null);
        null_country.set_handle(0xFFFFFFFFu);
        null_diplo.set_vt(vt_null);
        null_diplo.set_owner_ptr(&null_country);
        null_mega.set_handle(0xFFFFFFFFu);
        null_mega.set_owner(0xFFFFFFFFu);

        ctype_norm.set_flags(1u << 21);
        ctype_fallen.set_flags(0u);

        for (uint32_t i = 0u; i < 4u; ++i) {
            sys[i].set_vt(vt_valid);
            sys[i].set_handle(0x01000000u | i);
            sys[i].set_owner(0x01000001u); // owned by country 1
            sys[i].set_ctrl(0x01000001u);
            gal_pool.put(i, &sys[i]);
        }
        sys[2].set_owner(0xFFFFFFFFu); // sys[2] unowned
        sys[2].set_ctrl(0xFFFFFFFFu);

        for (uint32_t i = 0u; i < 3u; ++i) {
            c[i].set_valid_vt(vt_valid);
            c[i].set_handle(0x01000000u | i);
            c[i].set_type(&ctype_norm);
            diplo[i].set_vt(vt_valid);
            diplo[i].set_owner_ptr(&c[i]);
            tech[i].set_vt(vt_valid);
            tech[i].set_owner_ptr(&c[i]);
            c[i].set_diplo(&diplo[i]);
            c[i].set_tech(&tech[i]);
            for (int j = 0; j < 8; ++j) {
                acc_buf[i][j] = (1u << 11); // pass check_access bit
                hos_buf[i][j] = 0u;
            }
            c[i].set_access(acc_buf[i], 8);
            c[i].set_hostile(hos_buf[i], 8);
            std::memset(tech_map_buf[i], -1, sizeof(tech_map_buf[i]));
            c[i].set_tech_vecs(tech_vec_buf[i], 0, tech_map_buf[i], 4);
            c[i].set_usable(usable_buf[i], 0u);
            c[i].set_explored(exp_buf[i], 0u);
            country_pool.put(i, &c[i]);
        }

        // c[1] relation map contains c[0] (rel_01) and c[2] (rel_12); c[2] contains c[0] (rel_02)
        rel_keys[1][0] = c[0].handle(); rel_vals[1][0] = &rel_01;
        rel_keys[1][1] = c[2].handle(); rel_vals[1][1] = &rel_12;
        c[1].set_rel_map(&c[1], rel_keys[1], rel_vals[1], 2);

        rel_keys[2][0] = c[0].handle(); rel_vals[2][0] = &rel_02;
        c[2].set_rel_map(&c[2], rel_keys[2], rel_vals[2], 1);

        mega0.set_handle(0x02000001u);
        mega0.set_owner(c[1].handle());
        mega_pool.put(1u, &mega0);

        bpt_gw.set_enabled(1u);
        bpt_gw.set_chk_access(1u);
        bpt_gw.set_chk_hostile(1u);

        bpt_wh.set_enabled(1u);
        bpt_wh.set_req_explored(1u);
        bpt_wh.set_chk_usable(1u);
        bpt_wh.set_chk_access(0u);
        bpt_wh.set_chk_hostile(1u);

        bpt_scripted.set_enabled(1u);
        bpt_scripted.set_trig1_cnt(1);

        usable_buf[0][0] = &bpt_wh;
        usable_buf[1][0] = &bpt_wh;
        c[0].set_usable(usable_buf[0], 1u);
        c[1].set_usable(usable_buf[1], 1u);
        exp_buf[0][0] = 0x05000001u;
        c[0].set_explored(exp_buf[0], 1u);

        bp_gw.set_handle(0x05000000u);
        bp_gw.set_type(&bpt_gw);
        bp_gw.set_active(1u);
        bp_gw.set_sys78(sys[0].handle());
        bp_gw.set_sys18(sys[0].handle());
        bp_gw.set_ctrl_h(c[1].handle());

        bp_wh.set_handle(0x05000001u);
        bp_wh.set_type(&bpt_wh);
        bp_wh.set_active(1u);
        bp_wh.set_sys78(sys[2].handle()); // unowned sys[2]
        bp_wh.set_sys18(sys[2].handle());
        bp_wh.set_ctrl_h(0xFFFFFFFFu);

        bp_mega.set_handle(0x05000002u);
        bp_mega.set_type(&bpt_gw);
        bp_mega.set_active(1u);
        bp_mega.set_owner_type(6);
        bp_mega.set_owner_h(0x02000001u); // mega0
        bp_mega.set_sys78(sys[1].handle());
        bp_mega.set_sys18(sys[1].handle());
        bp_mega.set_ctrl_h(c[1].handle());

        bp_scripted.set_handle(0x05000003u);
        bp_scripted.set_type(&bpt_scripted);
        bp_scripted.set_active(1u);
        bp_scripted.set_sys78(sys[0].handle());
        bp_scripted.set_sys18(sys[0].handle());
        bp_scripted.set_ctrl_h(c[1].handle());
    }

    mts::S4AiBypassEnv make_env(uint32_t days, uint32_t ticks) const {
        mts::S4AiBypassEnv e{};
        e.date_days              = days;
        e.date_ticks             = ticks;
        e.gal_pool               = gal_pool.data;
        e.null_gal               = null_gal.data;
        e.country_pool           = country_pool.data;
        e.null_country           = null_country.data;
        e.mega_pool              = mega_pool.data;
        e.null_mega              = null_mega.data;
        e.null_relation          = null_rel.data;
        e.null_diplo_obj         = null_diplo.data;
        e.use_trig_table         = false;
        e.allow_mock_tech_prereq = true;
        return e;
    }

    const uint8_t* resolve_gal(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(gal_pool.data + mts::s4_ai_rva::kPoolCapOff);
        if (idx < cap) {
            const auto* obj = reinterpret_cast<const uint8_t*>(gal_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + mts::s4_ai_rva::kGalObjHandleOff) == h) return obj;
        }
        return null_gal.data;
    }
    const CountryObj* resolve_country(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(country_pool.data + mts::s4_ai_rva::kPoolCapOff);
        if (idx < cap) {
            const auto* obj = reinterpret_cast<const CountryObj*>(country_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && obj->handle() == h) return obj;
        }
        return &null_country;
    }
    const MegaObj* resolve_mega(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(mega_pool.data + mts::s4_ai_rva::kPoolCapOff);
        if (idx < cap) {
            const auto* raw = reinterpret_cast<const uint8_t*>(mega_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (raw && *reinterpret_cast<const uint32_t*>(raw + mts::s4_ai_rva::kMegaHandleOff) == h) {
                return reinterpret_cast<const MegaObj*>(raw);
            }
        }
        return &null_mega;
    }

    static uint8_t __fastcall oracle_can_use(const void* bp_v, const void* country_v) {
        const MockBpEnv& m = *active;
        const auto* bp = static_cast<const BypassObj*>(bp_v);
        const auto* co = static_cast<const CountryObj*>(country_v);
        const auto* bpt = *reinterpret_cast<const BpType* const*>(bp->data + mts::s4_ai_rva::kBypassTypePtrOff);
        if (!bpt || bpt->data[mts::s4_ai_rva::kBpTypeEnabledOff] == 0u) return 0u;

        // 0x00823510 check_usable
        if (bpt->data[mts::s4_ai_rva::kBpTypeChkUsableOff] != 0u) {
            const auto* ct = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTypePtrOff);
            const uint32_t f = ct ? *reinterpret_cast<const uint32_t*>(ct + mts::s4_ai_rva::kCountryTypeFlagsOff) : 0u;
            if (((f >> 21) & 1u) != 0u) {
                const uint32_t uc = *reinterpret_cast<const uint32_t*>(co->data + mts::s4_ai_rva::kCountryUsableBpCntOff);
                const auto* up = *reinterpret_cast<const void* const* const*>(co->data + mts::s4_ai_rva::kCountryUsableBpPtrOff);
                bool found = false;
                for (uint32_t i = 0u; i < uc; ++i) {
                    if (up[i] == bpt) { found = true; break; }
                }
                if (!found) return 0u;
            }
        }
        if (bp->data[mts::s4_ai_rva::kBypassActiveOff] == 0u) return 0u;

        // Mock scripted trigger / tech prereq gate
        const int32_t trig1_cnt = *reinterpret_cast<const int32_t*>(bpt->data + mts::s4_ai_rva::kBpTypeTrig1CntOff);
        if (trig1_cnt > 0 && m.scripted_global_allow == 0u) return 0u;
        const int32_t prereq_cnt = *reinterpret_cast<const int32_t*>(bpt->data + mts::s4_ai_rva::kBpTypePrereqCntOff);
        if (prereq_cnt > 0) {
            const int32_t vcnt = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryTechVecCntOff);
            if (vcnt <= 0) return 0u;
            const auto* vptr = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTechVecPtrOff);
            const int32_t lv = *reinterpret_cast<const int32_t*>(vptr + static_cast<size_t>(vcnt - 1) * 40u + 8u);
            if (lv < 1) return 0u;
        }

        // 0x006f0c20 HasExploredBypass
        if (bpt->data[mts::s4_ai_rva::kBpTypeReqExploredOff] != 0u) {
            const auto* ct = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTypePtrOff);
            const uint32_t f = ct ? *reinterpret_cast<const uint32_t*>(ct + mts::s4_ai_rva::kCountryTypeFlagsOff) : 0u;
            if (((f >> 21) & 1u) != 0u) {
                const uint32_t bp_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassHandleOff);
                const uint32_t ec   = *reinterpret_cast<const uint32_t*>(co->data + mts::s4_ai_rva::kCountryExpBpCntOff);
                const auto* ep      = *reinterpret_cast<const uint32_t* const*>(co->data + mts::s4_ai_rva::kCountryExpBpPtrOff);
                bool found = false;
                for (uint32_t i = 0u; i < ec; ++i) {
                    if (ep[i] == bp_h) { found = true; break; }
                }
                if (!found) return 0u;
            }
        }

        // sys78 + owner
        const uint32_t sys78_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassSystemOff);
        const uint8_t* sys78   = m.resolve_gal(sys78_h);
        uint32_t owner_h       = *reinterpret_cast<const uint32_t*>(sys78 + mts::s4_ai_rva::kGalObjOwnerCountryOff);
        const int32_t otype    = *reinterpret_cast<const int32_t*>(bp->data + mts::s4_ai_rva::kBypassOwnerTypeOff);
        if (otype == 6) {
            const uint32_t oh = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassOwnerHandleOff);
            const MegaObj* mo = m.resolve_mega(oh);
            if (mo != &m.null_mega) {
                owner_h = *reinterpret_cast<const uint32_t*>(mo->data + mts::s4_ai_rva::kMegaOwnerCountryOff);
            }
        }
        const CountryObj* owner = m.resolve_country(owner_h);

        // 0x0049d260 access + owner hostility
        if (owner->is_valid() && owner != co) {
            if (bpt->data[mts::s4_ai_rva::kBpTypeCheckAccessOff] != 0u) {
                const uint32_t s_idx = sys78_h & 0x00FFFFFFu;
                const int32_t ac     = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryAccessCntOff);
                bool has_acc = false;
                if (static_cast<int32_t>(s_idx) < ac) {
                    const uint16_t* ap = *reinterpret_cast<const uint16_t* const*>(co->data + mts::s4_ai_rva::kCountryAccessDataOff);
                    const uint16_t bits = ap[s_idx];
                    has_acc = ((bits & ((1u << 11) | 0x10u)) != 0u);
                } else {
                    has_acc = m.unbuilt_acc_bitmap_allow;
                }
                if (!has_acc) {
                    if (bpt->data[mts::s4_ai_rva::kBpTypeCheckHostileOff] == 0u) return 0u;
                    const uint32_t co_idx = co->handle() & 0x00FFFFFFu;
                    const int32_t hc = *reinterpret_cast<const int32_t*>(owner->data + mts::s4_ai_rva::kCountryHostileCntOff);
                    const uint8_t* hp = *reinterpret_cast<const uint8_t* const*>(owner->data + mts::s4_ai_rva::kCountryHostileDataOff);
                    const bool is_hos = (static_cast<int32_t>(co_idx) < hc) ? (((hp[co_idx] >> 1) & 1u) != 0u) : false;
                    if (!is_hos) return 0u;
                }
            }
        }

        // 0x006f1ec0 -> 0x006f1e40 controller closed borders / hostile
        const uint32_t ctrl_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassCtrlCountryOff);
        const CountryObj* ctrl = m.resolve_country(ctrl_h);
        if (!ctrl->is_valid()) {
            const uint32_t sys18_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassSys18Off);
            const uint8_t* sys18   = m.resolve_gal(sys18_h);
            const uint8_t s18_ok   = reinterpret_cast<uint8_t(__fastcall*)(const void*)>(
                (*reinterpret_cast<void* const* const*>(sys18))[1])(sys18);
            if (s18_ok == 0u) return 1u;
            ctrl = m.resolve_country(*reinterpret_cast<const uint32_t*>(sys18 + mts::s4_ai_rva::kGalObjCtrlCountryOff));
            if (!ctrl->is_valid()) return 1u;
        }
        if (ctrl == co) return 1u;

        // lookup relation in ctrl->diplo_obj->mgr->rel_map for co->handle()
        const RelObj* rel = &m.null_rel;
        const auto* d_obj = *reinterpret_cast<const uint8_t* const*>(ctrl->data + mts::s4_ai_rva::kCountryDiploObjOff);
        const auto* mgr   = d_obj ? *reinterpret_cast<const uint8_t* const*>(d_obj + 0x10) : nullptr;
        if (mgr) {
            const auto* rm   = mgr + mts::s4_ai_rva::kDiploMgrRelMapOff;
            const auto* keys = *reinterpret_cast<const uint32_t* const*>(rm + mts::s4_ai_rva::kRelMapKeysOff);
            const auto* vals = *reinterpret_cast<const void* const* const*>(rm + mts::s4_ai_rva::kRelMapValsOff);
            const int32_t cnt = *reinterpret_cast<const int32_t*>(rm + mts::s4_ai_rva::kRelMapCntOff);
            for (int32_t i = 0; i < cnt; ++i) {
                if (keys[i] == co->handle()) { rel = static_cast<const RelObj*>(vals[i]); break; }
            }
        }
        if ((rel->flags() & 8u) != 0u && (rel->flags() & 0xC000u) == 0u && rel->truce() == 0) {
            const uint32_t ctrl_idx = ctrl->handle() & 0x00FFFFFFu;
            const int32_t hc        = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryHostileCntOff);
            const uint8_t* hp       = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryHostileDataOff);
            const bool is_hos       = (static_cast<int32_t>(ctrl_idx) < hc) ? (((hp[ctrl_idx] >> 1) & 1u) != 0u) : false;
            if (!is_hos) return 0u;
        }
        return 1u;
    }
};

#pragma warning(pop)

} // namespace

void test_bypass_cross_phase_and_fleetpath() {
    std::printf("[Test 6] S4A2b cross-phase CBypass::CanCountryUse cache + S4A3 fleet key...\n");

    MockBpEnv m{};
    m.init_all();
    MockBpEnv::active = &m;

    mts::S4AiBypassCache cache{};
    check_cond(cache.init_heap(), "S4AiBypassCache::init_heap allocates 16K 64B-aligned table");

    uint64_t calls = 0, hits = 0, cross_hits = 0, scope_hits = 0;
    auto eval_and_shadow = [&](const void* bp, const void* co, const mts::S4AiBypassEnv& env,
                               bool in_ai, uint64_t ai_ep, uint32_t s_depth, uint64_t s_ep) -> uint8_t {
        const uint8_t got = mts::s4_ai_bypass_can_use_eval(
            bp, co, cache, env, in_ai, ai_ep, s_depth, s_ep,
            &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
        const uint8_t ref = MockBpEnv::oracle_can_use(bp, co);
        if (got != ref) {
            std::printf("    [MISMATCH] got=%u ref=%u in_ai=%d s_depth=%u\n", got, ref, in_ai ? 1 : 0, s_depth);
        }
        return got == ref ? got : 0xFFu;
    };

    auto env = m.make_env(10u, 3u);

    // 6A: Multi-country interleaved cross-phase hits (in_ai=false, search_depth=0, DailyUpdate/MicroUpdate)
    const void* bps[3]  = { &m.bp_gw, &m.bp_wh, &m.bp_mega };
    const void* cos[3]  = { &m.c[0], &m.c[1], &m.c[2] };
    bool ok_interleaved = true;
    for (int iter = 0; iter < 60; ++iter) {
        for (int b = 0; b < 3; ++b) {
            for (int ci = 0; ci < 3; ++ci) {
                if (eval_and_shadow(bps[b], cos[ci], env, false, 0u, 0u, 0u) == 0xFFu) {
                    ok_interleaved = false;
                }
            }
        }
    }
    check_cond(ok_interleaved && cross_hits >= 500u && hits == cross_hits,
               "in_ai==false interleaved 3-country x 3-bypass achieves >90% cross-phase hits with 0 mismatches");

    // 6B: Mid-tick bypass activation & type disable (SAME date_days/date_ticks!)
    m.bp_gw.set_active(0u);
    const uint8_t r_deact = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_active(1u);
    const uint8_t r_react = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bpt_gw.set_enabled(0u);
    const uint8_t r_tdis  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bpt_gw.set_enabled(1u);
    const uint8_t r_tena  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    check_cond(r_deact == 0u && r_react == 1u && r_tdis == 0u && r_tena == 1u,
               "mid-tick bypass activation and bp_type disable immediately update with 0 stale hits");

    // 6C: Mid-tick system owner, controller fallback (sys18), and megastructure owner flips
    m.acc_buf[0][0] = 0u; // c[0] has no access bitmap permission for sys[0] -> allowed ONLY when sys[0] owner == c[0] or invalid
    const uint8_t r_noacc = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_owner(m.c[0].handle());
    const uint8_t r_own0  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_owner(m.c[1].handle());
    m.acc_buf[0][0] = (1u << 11);

    // Controller fallback sys18 test: set ctrl_h invalid, then flip sys[0].ctrl_h to c[1] with closed borders!
    m.rel_01.set_flags(0x8u); // closed borders between c[1] and c[0]
    const uint8_t r_cb1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_ctrl_h(0xFFFFFFFFu); // invalid -> falls back to sys[0].ctrl (c[1] -> still 0)
    const uint8_t r_fb0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_ctrl(m.c[0].handle()); // flip sys18 controller mid-tick -> allowed!
    const uint8_t r_fb1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_ctrl_h(m.c[1].handle());
    m.sys[0].set_ctrl(m.c[1].handle());
    m.rel_01.set_flags(0u);

    // Megastructure owner flip mid-tick
    m.acc_buf[0][1] = 0u; // deny sys[1] access bitmap when owner != c[0]
    const uint8_t r_mega_deny = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.mega0.set_owner(m.c[0].handle());
    const uint8_t r_mega_own0 = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.mega0.set_owner(m.c[1].handle());
    m.acc_buf[0][1] = (1u << 11);

    // Destroyed/missing megastructure handle falls back cleanly without stale result
    m.bp_mega.set_owner_h(0x02000003u); // unpopulated slot 3 -> null_mega
    const uint8_t r_mega_null = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_mega.set_owner_h(0x02000001u);

    const bool sub6c_ok = (r_noacc == 0u && r_own0 == 1u && r_cb1 == 0u && r_fb0 == 0u && r_fb1 == 1u &&
                           r_mega_deny == 0u && r_mega_own0 == 1u && r_mega_null == 1u);
    if (!sub6c_ok) {
        std::printf("    [DEBUG 6C] noacc=%u own0=%u cb1=%u fb0=%u fb1=%u m_deny=%u m_own0=%u m_null=%u\n",
                    r_noacc, r_own0, r_cb1, r_fb0, r_fb1, r_mega_deny, r_mega_own0, r_mega_null);
    }
    check_cond(sub6c_ok,
               "mid-tick sys78 owner, sys18 controller fallback, and megastructure owner flips stay 100% bit-exact");

    // 6D: War / Closed Borders / Truce / Hostility / Explored / Usable / Tech / Unbuilt-bitmap fallback
    m.rel_01.set_flags(0x8u);
    const uint8_t w_closed = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_truce(30); // truce opens bypass!
    const uint8_t w_truce  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_truce(0);
    m.hos_buf[0][1] = (1u << 1); // war / hostile to c[1] opens bypass!
    const uint8_t w_war    = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.hos_buf[0][1] = 0u;
    m.rel_01.set_flags(0x4008u); // special 0x4000 diplomacy flag opens bypass!
    const uint8_t w_f4k    = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_flags(0u);

    // Wormhole exploration & usable bypass type flip mid-tick
    const uint8_t wh_c2_no = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u);
    m.usable_buf[2][0] = &m.bpt_wh;
    m.c[2].set_usable(m.usable_buf[2], 1u);
    const uint8_t wh_c2_u  = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u); // usable added, still unexplored -> 0
    m.exp_buf[2][0] = 0x05000001u;
    m.c[2].set_explored(m.exp_buf[2], 1u);
    const uint8_t wh_c2_ok = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u); // explored -> 1!

    // Country-type mutation + Tech prerequisite unlock & in-place level update
    m.bpt_gw.set_prereq_cnt(1);
    const uint8_t t_pre0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 1;
    m.c[0].set_tech_vecs(m.tech_vec_buf[0], 1, m.tech_map_buf[0], 4);
    const uint8_t t_pre1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 0; // in-place level flip with same vec ptr & count!
    const uint8_t t_pre_rev = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 1;
    m.bpt_gw.set_prereq_cnt(0);

    m.c[2].set_type(&m.ctype_fallen); // fallen/special country_type ignores bit 21 explored/usable restrictions
    m.c[2].set_usable(m.usable_buf[2], 0u);
    const uint8_t wh_c2_fallen = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u);
    m.c[2].set_type(&m.ctype_norm);

    // Unbuilt access bitmap (access_cnt == 0): outside search_scope must NOT cache stale; inside search_scope MUST cache!
    m.c[0].set_access(m.acc_buf[0], 0);
    m.unbuilt_acc_bitmap_allow = true;
    const uint8_t ub0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.unbuilt_acc_bitmap_allow = false;
    const uint8_t ub1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    const uint64_t sh_before = scope_hits;
    const uint8_t ub_sc0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 1u, 55u);
    const uint8_t ub_sc1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 1u, 55u);
    check_cond(scope_hits == sh_before + 1u, "unbuilt access bitmap caches safely inside FleetFindPath search scope");
    m.c[0].set_access(m.acc_buf[0], 8);
    m.unbuilt_acc_bitmap_allow = true;

    check_cond(w_closed == 0u && w_truce == 1u && w_war == 1u && w_f4k == 1u &&
               wh_c2_no == 0u && wh_c2_u == 0u && wh_c2_ok == 1u && wh_c2_fallen == 1u &&
               t_pre0 == 0u && t_pre1 == 1u && t_pre_rev == 0u &&
               ub0 == 1u && ub1 == 0u && ub_sc0 == 0u && ub_sc1 == 0u,
               "war/closed-borders/truce/hostility/explored/usable/tech/unbuilt-bitmap flips stay 100% bit-exact");

    // 6E: Scripted bypass isolation + SearchScope epoch rollover + Date rollover
    m.scripted_global_allow = 1u;
    const uint8_t sc_out0 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 0u, 0u);
    m.scripted_global_allow = 0u; // mutated while search_depth == 0 -> must NOT be cached!
    const uint8_t sc_out1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 0u, 0u);

    m.scripted_global_allow = 1u;
    const uint64_t sh_s0 = scope_hits;
    const uint8_t sc_in0 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u);
    const uint8_t sc_in1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u); // hits SearchScope
    const uint8_t sc_in2 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u); // hits SearchScope
    m.scripted_global_allow = 0u;
    const uint8_t sc_in_next = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 102u); // new FleetFindPath epoch!

    // Date tick advance + UpdateAI epoch isolation
    env.date_ticks = 4u;
    const uint8_t d_roll = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    const uint8_t ai_ep1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000001ULL, 0u, 0u);
    const uint8_t ai_ep1b = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000001ULL, 0u, 0u);
    m.scripted_global_allow = 1u;
    const uint8_t ai_ep2 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000002ULL, 0u, 0u);

    check_cond(sc_out0 == 1u && sc_out1 == 0u &&
               sc_in0 == 1u && sc_in1 == 1u && sc_in2 == 1u && scope_hits == sh_s0 + 2u &&
               sc_in_next == 0u && d_roll == 1u && ai_ep1 == 0u && ai_ep1b == 0u && ai_ep2 == 1u,
               "scripted bypass, FleetFindPath SearchScope epochs, date advance, and AiEpoch isolation have 0 stale hits");

    // 6F: S4A3 s4_ai_fleet_effective_key verification
    const uint64_t ctx_no_fleet_flag[4] = { 0x1111222233334444ULL, 0xAAAAULL, 0ULL, (0x08ULL << 32) };
    const uint64_t ctx_with_flag40[4]   = { 0x1111222233334444ULL, 0xAAAAULL, 0ULL, (0x48ULL << 32) };
    check_cond(mts::s4_ai_fleet_effective_key(0u, ctx_no_fleet_flag) == 0ULL,
               "S4A3 variant 0 ignores fleet* when ctx_flags bit 6 (0x40) is clear");
    check_cond(mts::s4_ai_fleet_effective_key(0u, ctx_with_flag40) == 0x1111222233334444ULL,
               "S4A3 variant 0 keys on fleet* when ctx_flags bit 6 (0x40) is set");
    check_cond(mts::s4_ai_fleet_effective_key(1u, ctx_with_flag40) == 0ULL,
               "S4A3 variant 1 (PassAlt) always ignores fleet* even when ctx_flags bit 6 is set");

    cache.free_heap();
    MockBpEnv::active = nullptr;
}

// ============================================================================
// Test 7: Multi-Threaded Concurrent Core Stress + Default-Off Contract
// ============================================================================
void test_multithreaded_and_contract() {
    std::printf("[Test 7] Concurrent 8-thread stress & default-off lifecycle contract...\n");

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

    // 8 threads concurrently exercising pure algorithms (incl. per-thread S4AiBypassCache)
    MockBpEnv shared_bp_env{};
    shared_bp_env.init_all();
    MockBpEnv::active = &shared_bp_env;
    const auto shared_env = shared_bp_env.make_env(22u, 7u);

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (uint32_t tid = 0; tid < 8u; ++tid) {
        threads.emplace_back([tid, &failures, &shared_bp_env, &shared_env]() {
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

            mts::S4AiBypassCache bpc{};
            if (!bpc.init_heap()) {
                failures.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            uint64_t bcalls = 0, bhits = 0, bcross = 0, bscope = 0;
            const void* bps[4] = { &shared_bp_env.bp_gw, &shared_bp_env.bp_wh, &shared_bp_env.bp_mega, &shared_bp_env.bp_scripted };
            for (uint32_t step = 0u; step < 120u; ++step) {
                const void* bp = bps[(step + tid) & 3u];
                const void* co = &shared_bp_env.c[(step + tid) % 3u];
                const bool  in_scope = ((step % 5u) == 4u);
                const uint8_t got = mts::s4_ai_bypass_can_use_eval(
                    bp, co, bpc, shared_env, false, 0u, in_scope ? 1u : 0u, in_scope ? (100u + tid) : 0u,
                    &MockBpEnv::oracle_can_use, &bcalls, &bhits, &bcross, &bscope);
                if (got != MockBpEnv::oracle_can_use(bp, co)) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (bcross == 0u || bscope == 0u) {
                failures.fetch_add(1, std::memory_order_relaxed);
            }
            bpc.free_heap();
        });
    }
    for (auto& th : threads) th.join();
    MockBpEnv::active = nullptr;
    check_cond(failures.load() == 0, "8-thread concurrent stress test (incl. S4AiBypassCache) completed with 0 failures");
}

// ============================================================================
// Test 8: Live PE64 Signature, Patch & CTrigger Vtable Scan on stellaris.exe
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
    std::printf("[Test 8] Live PE64 signature, 29B patch & .rdata CTrigger scan on stellaris.exe...\n");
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

    // Verify all 14/14 verify table sites byte-for-byte
    const mts::S4AiVerifyEntry* tbl = nullptr;
    const size_t tbl_cnt = mts::get_s4_ai_verify_table(&tbl);
    check_cond(tbl_cnt == 14u, "verify table has exact 14 sites");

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
    check_cond(matched == tbl_cnt, "all 14/14 S4A hook/patch expected byte signatures match stellaris.exe");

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
        uint32_t cnt_always = 0, cnt_country_type = 0, cnt_nor = 0;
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

            if (fn_impl == ib + mts::s4_ai_rva::kAlwaysTriggerEvalImpl)      ++cnt_always;
            if (fn_impl == ib + mts::s4_ai_rva::kIsCountryTypeEvalImpl)      ++cnt_country_type;
            if (fn_impl == ib + mts::s4_ai_rva::kNorTriggerEvalImpl)         ++cnt_nor;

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
        std::printf("  S4A6 live .rdata scan: %u vtables (And=%u Or=%u Scripted=%u Leaf=%u Always=%u CountryType=%u Nor=%u max_probe=%u fails=%u)\n",
                    total_vt, cnt_and, cnt_or, cnt_scr, cnt_leaf, cnt_always, cnt_country_type, cnt_nor, max_probe, insert_fail);
        check_cond(total_vt >= 1100u, "S4A6 .rdata scanner discovers >= 1,100 CTrigger vtables");
        check_cond(cnt_and >= 1u && cnt_or >= 1u && cnt_scr >= 1u && cnt_leaf >= 1000u,
                   "S4A6 discovers And, Or, Scripted, and >= 1,000 Leaf trigger vtables");
        check_cond(cnt_always >= 1u && cnt_country_type >= 1u && cnt_nor >= 1u,
                   "S4A6 discovers Always, IsCountryType, and Nor vtables used by pure bypass triggers");
        check_cond(insert_fail == 0u && max_probe <= 16u,
                   "S4A6 4096-entry immutable hash table inserts 100% of vtables with low probe length");

        // Verify Stage 7C bypass & prerequisite RVAs in stellaris.exe
        size_t off_pr = 0;
        const bool ok_pr_list = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqListVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b21530ULL);
        const bool ok_pr_or   = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqOrListVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b21ae0ULL);
        const bool ok_pr_tech = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqTechVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b20af0ULL);
        check_cond(ok_pr_list && ok_pr_or && ok_pr_tech,
                   "Stage 7C prerequisite vtables (kPrereqListVtRva, kPrereqOrListVtRva, kPrereqTechVtRva) match stellaris.exe");

        struct AuxSig { const char* name; uint32_t rva; uint8_t bytes[12]; };
        const AuxSig aux_sigs[] = {
            { "BypassRelCheck_0x006f1e40", 0x006f1e40u, { 0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b } },
            { "BypassUsable_0x00823510",   0x00823510u, { 0x48,0x8b,0x81,0x28,0x2f,0x00,0x00,0x4c,0x8b,0xca,0x4c,0x8b } },
            { "BypassExplored_0x00823570", 0x00823570u, { 0x48,0x8b,0x42,0x50,0x4c,0x8b,0xd1,0x80,0xb8,0x67,0x06,0x00 } },
            { "CountryAccess_0x00824440",  0x00824440u, { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48 } },
            { "CountryHostile_0x008246d0", 0x008246d0u, { 0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b } },
            { "AlwaysEval_0x01b02a00",     0x01b02a00u, { 0x0f,0xb6,0x81,0x20,0x02,0x00,0x00,0xc3,0xcc,0xcc,0xcc,0xcc } },
            { "CountryTypeEval_0x01b400a0",0x01b400a0u, { 0x48,0x83,0xec,0x28,0x4c,0x8b,0xc1,0x48,0x8b,0xca,0xe8,0x01 } },
            { "FleetPassAlt_0x00f8a420",   0x00f8a420u, { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48 } },
        };
        bool aux_ok = true;
        for (const auto& s : aux_sigs) {
            size_t o = 0;
            if (!rva_to_file_offset(nt, s.rva, fsz, &o) || o + 12u > fsz ||
                std::memcmp(raw.data() + o, s.bytes, 12u) != 0)
            {
                std::printf("    [FAIL] Aux RVA %s @ 0x%08x mismatch!\n", s.name, s.rva);
                aux_ok = false;
            }
        }
        check_cond(aux_ok, "all 8 Stage 7C audited bypass/trigger/fleetpath helper RVAs match stellaris.exe");
    }
}

} // namespace

int main() {
    std::printf("=== Stage 4 opt_s4_ai Standalone Verification Suite ===\n");
    test_fixed_mul_exact();
    test_planet_mod_lookup_and_cache();
    test_heap_and_resumable_dijkstra();
    test_fleet_stable_sort();
    test_scope_mask_decoder();
    test_bypass_cross_phase_and_fleetpath();
    test_multithreaded_and_contract();
    test_live_pe64_stellaris();

    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
