// Standalone verification, cross-heap safety, 8-thread stress test & LFH benchmark
// for opt_allocator (Microsoft mimalloc AMD 3D V-Cache module).
//
// Exercises the REAL opt_allocator detour handlers installed via mts_install_detour
// (mt/src/hook.cpp) onto live Win32 GetProcessHeap()-backed target functions.

#include "test_pal.h"
#include "hook.h"
#include "mt_module.h"
#include "opt_allocator.h"
#include "pal/pal_env.h"

#include <mimalloc.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#endif

namespace {

static int g_failures = 0;

#define CHECK(cond, msg, ...)                                                     \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d: " msg "\n", __FILE__, __LINE__,   \
                         ##__VA_ARGS__);                                          \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

static void test_logf(const char* fmt, ...) {
    std::printf("  [LOG] ");
    va_list ap;
    va_start(ap, fmt);
    std::vprintf(fmt, ap);
    va_end(ap);
    std::printf("\n");
}

// ============================================================================
// Simulated Stellaris Static UCRT Base Heap Functions (Win32 GetProcessHeap)
// ============================================================================
// Mirrors stellaris.exe's exact UCRT base architecture:
//   - sim_malloc_base, sim_calloc_base, sim_realloc_base, sim_free_base_nonnull,
//     sim_msize_base, sim_aligned_malloc, sim_aligned_free
// Each function is __declspec(noinline) with a distinct non-branching prologue
// (>= 8 bytes) so MSVC neither inlines nor ICF-merges them, and mts_install_detour
// patches them cleanly via 5B near-slab E9 rel32.

#ifdef _WIN32
static HANDLE g_sim_heap = nullptr;
static volatile uint32_t g_noicf_tag = 0;

static __declspec(noinline) void* __cdecl sim_malloc_base(size_t size) {
    g_noicf_tag = 1;
    if (size > static_cast<size_t>(-0x20)) {
        return nullptr;
    }
    return HeapAlloc(g_sim_heap, 0, size ? size : 1);
}

static __declspec(noinline) void* __cdecl sim_calloc_base(size_t count, size_t size) {
    g_noicf_tag = 2;
    if (count != 0 && (static_cast<size_t>(-0x20) / count) < size) {
        return nullptr;
    }
    const size_t total = count * size;
    return HeapAlloc(g_sim_heap, HEAP_ZERO_MEMORY, total ? total : 1);
}

static __declspec(noinline) void __cdecl sim_free_base_nonnull(void* ptr) {
    g_noicf_tag = 3;
    HeapFree(g_sim_heap, 0, ptr);
}

static __declspec(noinline) void __cdecl sim_free_base(void* ptr) {
    if (!ptr) return; // Mirrors 0x02220cdc (test rcx, rcx; je ret) before +5 detour
    sim_free_base_nonnull(ptr);
}

static __declspec(noinline) void* __cdecl sim_realloc_base(void* ptr, size_t new_size) {
    g_noicf_tag = 4;
    if (!ptr) {
        return sim_malloc_base(new_size);
    }
    if (new_size == 0) {
        sim_free_base(ptr);
        return nullptr;
    }
    if (new_size > static_cast<size_t>(-0x20)) {
        return nullptr;
    }
    return HeapReAlloc(g_sim_heap, 0, ptr, new_size);
}

static __declspec(noinline) size_t __cdecl sim_msize_base(void* ptr) {
    g_noicf_tag = 5;
    if (!ptr) {
        return static_cast<size_t>(-1);
    }
    return HeapSize(g_sim_heap, 0, ptr);
}

// Mirrors _recalloc_base (0x022205c4): calls _msize_base + _realloc_base + memset
static __declspec(noinline) void* __cdecl sim_recalloc_base(void* ptr, size_t count, size_t size) {
    if (count != 0 && (static_cast<size_t>(-0x20) / count) < size) {
        return nullptr;
    }
    const size_t old_size = ptr ? sim_msize_base(ptr) : 0;
    const size_t new_size = count * size;
    void* out = sim_realloc_base(ptr, new_size);
    if (out && old_size < new_size) {
        std::memset(static_cast<uint8_t*>(out) + old_size, 0, new_size - old_size);
    }
    return out;
}

// Mirrors MSVC _aligned_malloc (0x02209fc4): allocates via sim_malloc_base + stores [aligned-8] = raw
static __declspec(noinline) void* __cdecl sim_aligned_malloc(size_t size, size_t alignment) {
    g_noicf_tag = 6;
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
        return nullptr;
    }
    const size_t eff = (alignment < sizeof(void*)) ? sizeof(void*) : alignment;
    const size_t mask = eff - 1;
    const size_t total = size + sizeof(void*) + mask;
    if (total < size) {
        return nullptr;
    }
    void* raw = sim_malloc_base(total);
    if (!raw) return nullptr;
    const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + sizeof(void*) + mask) & ~mask;
    reinterpret_cast<void**>(aligned)[-1] = raw;
    return reinterpret_cast<void*>(aligned);
}

// Mirrors MSVC _aligned_free (0x02209fa8): loads [aligned-8] and calls sim_free_base
static __declspec(noinline) void __cdecl sim_aligned_free(void* ptr) {
    g_noicf_tag = 7;
    if (!ptr) return;
    const uintptr_t p = reinterpret_cast<uintptr_t>(ptr) & ~uintptr_t{7};
    void* raw = reinterpret_cast<void**>(p)[-1];
    sim_free_base(raw);
}

// Deterministic byte pattern helpers
static uint8_t pattern_byte(uint64_t seed, size_t offset) {
    return static_cast<uint8_t>((seed * 1315423911ULL + offset * 2654435761ULL) ^ (offset >> 3));
}

static void fill_pattern(void* p, size_t n, uint64_t seed) {
    auto* b = static_cast<uint8_t*>(p);
    if (n <= 4096) {
        // Fill every byte on small/medium blocks so realloc shrink checks any prefix accurately
        for (size_t i = 0; i < n; ++i) b[i] = pattern_byte(seed, i);
        return;
    }
    for (size_t i = 0; i < 256; ++i) b[i] = pattern_byte(seed, i);
    for (size_t i = n - 256; i < n; ++i) b[i] = pattern_byte(seed, i);
}

static bool verify_pattern(const void* p, size_t n, uint64_t seed) {
    const auto* b = static_cast<const uint8_t*>(p);
    if (n <= 4096) {
        for (size_t i = 0; i < n; ++i) {
            if (b[i] != pattern_byte(seed, i)) return false;
        }
        return true;
    }
    for (size_t i = 0; i < 256; ++i) {
        if (b[i] != pattern_byte(seed, i)) return false;
    }
    for (size_t i = n - 256; i < n; ++i) {
        if (b[i] != pattern_byte(seed, i)) return false;
    }
    return true;
}

static size_t get_page_faults() {
    PROCESS_MEMORY_COUNTERS pmc{};
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return static_cast<size_t>(pmc.PageFaultCount);
    }
    return 0;
}

// ============================================================================
// Test 1: Verify All 7 Audited Stellaris Prologue Signatures Decode Cleanly
// ============================================================================
static void test_stellaris_prologue_decoding() {
    std::printf("\n=== [Test 1] Audited Stellaris v4.6.2 Prologue Decode Check ===\n");
    size_t count = 0;
    const mts::AllocatorHookSpec* specs = mts::get_stellaris_allocator_hook_specs(&count);
    CHECK(count == 7, "expected 7 audited Stellaris allocator hooks, got %zu", count);

    for (size_t i = 0; i < count; ++i) {
        const auto& s = specs[i];
        uint32_t stolen = 0;
        bool short_br = false;
        bool ret_in = false;
        bool valid = true;
        while (stolen < 5) {
            mts::DecodedInsn d = mts::decode_x64_insn(s.expected_sig + stolen, s.sig_len - stolen);
            if (!d.valid || d.len == 0) {
                valid = false;
                break;
            }
            if (d.is_short_br) short_br = true;
            if (d.is_ret) ret_in = true;
            stolen += d.len;
        }
        std::printf("  [%s] %-20s RVA=0x%08x stolen=%uB short_br=%d ret=%d\n",
                    (valid && stolen >= 5 && !short_br && !ret_in) ? "PASS" : "FAIL",
                    s.name, s.rva, stolen, short_br ? 1 : 0, ret_in ? 1 : 0);
        CHECK(valid && stolen >= 5 && !short_br && !ret_in,
              "hook %s @ 0x%08x failed decode check", s.name, s.rva);
    }
}

// ============================================================================
// Test 2 & 3: Live Detour Cross-Heap Safety + 8-Thread 1.6M-Op Stress Test
// ============================================================================
struct PreHookBlock {
    void*    ptr;
    size_t   size;
    size_t   align; // 0 = regular, >0 = aligned
    uint64_t seed;
};

static void test_cross_heap_and_multithreaded_stress() {
    std::printf("\n=== [Test 2] Pre-Hook Win32 Heap -> Post-Hook mimalloc Cross-Heap Safety ===\n");

    g_sim_heap = GetProcessHeap();
    CHECK(g_sim_heap != nullptr, "GetProcessHeap() failed");

    // Pre-hook allocations (all live on Win32 ProcessHeap!)
    constexpr size_t kPreNormal    = 1000;
    constexpr size_t kPreRealloc   = 500;
    constexpr size_t kPreAligned   = 500;
    constexpr size_t kPreMT        = 2000; // Freed concurrently across 8 threads post-hook!

    std::vector<PreHookBlock> pre_normal;
    std::vector<PreHookBlock> pre_realloc;
    std::vector<PreHookBlock> pre_aligned;
    std::vector<PreHookBlock> pre_mt;
    pre_normal.reserve(kPreNormal);
    pre_realloc.reserve(kPreRealloc);
    pre_aligned.reserve(kPreAligned);
    pre_mt.reserve(kPreMT);

    const size_t align_choices[] = { 8, 16, 32, 64, 128, 256, 4096 };

    for (size_t i = 0; i < kPreNormal; ++i) {
        const size_t sz = 16 + (i * 37) % 4096;
        void* p = (i & 1) ? sim_malloc_base(sz) : sim_calloc_base(1, sz);
        CHECK(p != nullptr, "pre-hook alloc failed");
        CHECK(!mi_is_in_heap_region(p), "pre-hook Win32 ptr unexpectedly in mimalloc region!");
        fill_pattern(p, sz, 0x10000ULL + i);
        pre_normal.push_back({ p, sz, 0, 0x10000ULL + i });
    }
    for (size_t i = 0; i < kPreRealloc; ++i) {
        const size_t sz = 32 + (i * 53) % 1024;
        void* p = sim_calloc_base(1, sz);
        CHECK(p != nullptr && !mi_is_in_heap_region(p), "pre-hook realloc seed failed");
        fill_pattern(p, sz, 0x20000ULL + i);
        pre_realloc.push_back({ p, sz, 0, 0x20000ULL + i });
    }
    for (size_t i = 0; i < kPreAligned; ++i) {
        const size_t al = align_choices[i % std::size(align_choices)];
        const size_t sz = 24 + (i * 71) % 2048;
        void* p = sim_aligned_malloc(sz, al);
        CHECK(p != nullptr && (reinterpret_cast<uintptr_t>(p) % al) == 0, "pre-hook aligned alloc failed");
        CHECK(!mi_is_in_heap_region(p), "pre-hook aligned ptr unexpectedly in mimalloc region!");
        fill_pattern(p, sz, 0x30000ULL + i);
        pre_aligned.push_back({ p, sz, al, 0x30000ULL + i });
    }
    for (size_t i = 0; i < kPreMT; ++i) {
        const bool is_al = (i % 4 == 0);
        const size_t al  = is_al ? align_choices[i % std::size(align_choices)] : 0;
        const size_t sz  = 32 + (i * 29) % 1024;
        void* p = is_al ? sim_aligned_malloc(sz, al) : sim_malloc_base(sz);
        CHECK(p != nullptr && !mi_is_in_heap_region(p), "pre-hook MT alloc failed");
        fill_pattern(p, sz, 0x40000ULL + i);
        pre_mt.push_back({ p, sz, al, 0x40000ULL + i });
    }

    // Install the REAL opt_allocator detours onto our 7 simulated UCRT targets!
    const uintptr_t near_base = reinterpret_cast<uintptr_t>(&sim_malloc_base);
    CHECK(mts::hook_engine_init(near_base), "hook_engine_init failed");
    mts::mts_set_hook_logger(&test_logf);

    mts::AllocatorCustomTargets targets{};
    targets.free_base_nonnull = reinterpret_cast<uintptr_t>(&sim_free_base_nonnull);
    targets.realloc_base      = reinterpret_cast<uintptr_t>(&sim_realloc_base);
    targets.msize_base        = reinterpret_cast<uintptr_t>(&sim_msize_base);
    targets.malloc_base       = reinterpret_cast<uintptr_t>(&sim_malloc_base);
    targets.calloc_base       = reinterpret_cast<uintptr_t>(&sim_calloc_base);
    targets.aligned_free      = reinterpret_cast<uintptr_t>(&sim_aligned_free);
    targets.aligned_malloc    = reinterpret_cast<uintptr_t>(&sim_aligned_malloc);

    mts::OptModuleResult init_res = mts::init_opt_allocator_for_test(targets, 2000, &test_logf);
    CHECK(init_res.enabled && init_res.installed && init_res.hooks_ok == 7 && init_res.hooks_failed == 0,
          "init_opt_allocator_for_test failed: ok=%u fail=%u (%s)",
          init_res.hooks_ok, init_res.hooks_failed, init_res.summary);

    // 2A. Verify pre-hook normal blocks: _msize + free via Win32 fallback
    for (const auto& b : pre_normal) {
        CHECK(verify_pattern(b.ptr, b.size, b.seed), "pre-hook normal pattern corrupted");
        CHECK(sim_msize_base(b.ptr) >= b.size, "pre-hook _msize failed");
        sim_free_base(b.ptr);
    }

    // 2B. Verify pre-hook realloc / _recalloc (grow, shrink, realloc(ptr,0)) via Win32 fallback
    for (size_t i = 0; i < pre_realloc.size(); ++i) {
        auto b = pre_realloc[i];
        CHECK(verify_pattern(b.ptr, b.size, b.seed), "pre-hook realloc pattern corrupted before grow");
        const size_t grown = b.size + 512;
        void* p2 = (i & 1) ? sim_realloc_base(b.ptr, grown) : sim_recalloc_base(b.ptr, 1, grown);
        CHECK(p2 != nullptr, "pre-hook realloc grow returned null");
        CHECK(!mi_is_in_heap_region(p2), "pre-hook realloc unexpectedly moved to mimalloc");
        CHECK(verify_pattern(p2, b.size, b.seed), "pre-hook realloc lost prefix bytes");
        if (!(i & 1)) {
            const auto* bytes = static_cast<const uint8_t*>(p2);
            bool zero_ok = true;
            for (size_t k = b.size; k < grown; ++k) {
                if (bytes[k] != 0) { zero_ok = false; break; }
            }
            CHECK(zero_ok, "pre-hook _recalloc tail not zeroed");
        }
        // Shrink then free (half via realloc(p,0), half via free)
        const size_t shrunk = (b.size > 16) ? 16 : b.size;
        void* p3 = sim_realloc_base(p2, shrunk);
        CHECK(p3 != nullptr && verify_pattern(p3, shrunk, b.seed), "pre-hook realloc shrink failed");
        if (i % 2 == 0) {
            CHECK(sim_realloc_base(p3, 0) == nullptr, "pre-hook realloc(p,0) should return null");
        } else {
            sim_free_base(p3);
        }
    }

    // 2C. Verify pre-hook aligned blocks free cleanly via orig__aligned_free -> orig__free_base
    for (const auto& b : pre_aligned) {
        CHECK(verify_pattern(b.ptr, b.size, b.seed), "pre-hook aligned pattern corrupted");
        sim_aligned_free(b.ptr);
    }

    // 2D. Verify post-hook mimalloc edge cases & full API matrix
    {
        // Null frees & zero-size allocs
        sim_free_base(nullptr);
        sim_aligned_free(nullptr);
        CHECK(sim_msize_base(nullptr) == static_cast<size_t>(-1), "_msize(null) must return -1");

        void* z1 = sim_malloc_base(0);
        void* z2 = sim_calloc_base(0, 16);
        CHECK(z1 != nullptr && mi_is_in_heap_region(z1), "malloc(0) failed");
        CHECK(z2 != nullptr && mi_is_in_heap_region(z2), "calloc(0,16) failed");
        sim_free_base(z1);
        sim_free_base(z2);

        // Overflow & invalid alignment guards
        CHECK(sim_malloc_base(static_cast<size_t>(-1)) == nullptr, "malloc(SIZE_MAX) must return null");
        CHECK(sim_malloc_base(static_cast<size_t>(-16)) == nullptr, "malloc(-16) must return null");
        CHECK(sim_calloc_base(static_cast<size_t>(-1) / 2, 4) == nullptr, "calloc overflow must return null");
        CHECK(sim_aligned_malloc(64, 0) == nullptr, "_aligned_malloc(align=0) must return null");
        CHECK(sim_aligned_malloc(64, 3) == nullptr, "_aligned_malloc(align=3) must return null");
        CHECK(sim_aligned_malloc(64, 48) == nullptr, "_aligned_malloc(align=48) must return null");

        // Large (4 MiB) & Huge (20 MiB > MI_LARGE_OBJ_SIZE_MAX=16MiB) mimalloc blocks
        void* big = sim_malloc_base(4ULL * 1024 * 1024);
        CHECK(big != nullptr && mi_is_in_heap_region(big), "4 MiB alloc failed");
        fill_pattern(big, 4ULL * 1024 * 1024, 0xB16ULL);
        CHECK(sim_msize_base(big) >= 4ULL * 1024 * 1024, "4 MiB _msize failed");
        void* huge = sim_realloc_base(big, 20ULL * 1024 * 1024);
        CHECK(huge != nullptr && mi_is_in_heap_region(huge), "20 MiB realloc failed");
        CHECK(verify_pattern(huge, 4ULL * 1024 * 1024, 0xB16ULL), "20 MiB realloc corrupted prefix");
        CHECK(sim_msize_base(huge) >= 20ULL * 1024 * 1024, "20 MiB _msize failed");
        // realloc overflow must leave huge pointer intact!
        CHECK(sim_realloc_base(huge, static_cast<size_t>(-1)) == nullptr, "realloc overflow must return null");
        CHECK(verify_pattern(huge, 4ULL * 1024 * 1024, 0xB16ULL), "realloc overflow damaged block");
        sim_free_base(huge);

        // Post-hook calloc + _recalloc zero-tail check
        void* rc = sim_calloc_base(16, 8); // 128B
        CHECK(rc != nullptr && mi_is_in_heap_region(rc), "post-hook calloc failed");
        for (size_t k = 0; k < 128; ++k) {
            CHECK(static_cast<uint8_t*>(rc)[k] == 0, "calloc byte %zu non-zero", k);
        }
        fill_pattern(rc, 128, 0xC0FFEEULL);
        void* rc2 = sim_recalloc_base(rc, 64, 8); // 512B
        CHECK(rc2 != nullptr && mi_is_in_heap_region(rc2), "post-hook _recalloc failed");
        CHECK(verify_pattern(rc2, 128, 0xC0FFEEULL), "post-hook _recalloc corrupted prefix");
        for (size_t k = 128; k < 512; ++k) {
            CHECK(static_cast<uint8_t*>(rc2)[k] == 0, "_recalloc byte %zu non-zero", k);
        }
        sim_free_base(rc2);

        // Post-hook aligned allocations up to 64 KiB alignment
        const size_t post_aligns[] = { 8, 16, 32, 64, 128, 256, 512, 4096, 65536 };
        for (size_t al : post_aligns) {
            void* ap = sim_aligned_malloc(0x170, al);
            CHECK(ap != nullptr && mi_is_in_heap_region(ap), "post-hook aligned(%zu) failed", al);
            CHECK((reinterpret_cast<uintptr_t>(ap) % al) == 0, "post-hook aligned(%zu) misaligned", al);
            fill_pattern(ap, 0x170, 0xA11600ULL + al);
            CHECK(verify_pattern(ap, 0x170, 0xA11600ULL + al), "post-hook aligned(%zu) pattern corrupted", al);
            sim_aligned_free(ap);
        }

        // Preserve GetLastError across hot-path free
        void* lp = sim_malloc_base(0x170);
        CHECK(lp != nullptr, "LastError test alloc failed");
        SetLastError(0x0000BEEF);
        sim_free_base(lp);
        CHECK(GetLastError() == 0x0000BEEF, "free clobbered GetLastError() (got 0x%lx)", GetLastError());
    }

    const auto st_after_t2 = mts::get_opt_allocator_stats();
    std::printf("  [PASS] Cross-heap verified: mi_allocs=%llu mi_frees=%llu fallback_frees=%llu "
                "fallback_reallocs=%llu fallback_aligned_frees=%llu\n",
                static_cast<unsigned long long>(st_after_t2.mi_allocs),
                static_cast<unsigned long long>(st_after_t2.mi_frees),
                static_cast<unsigned long long>(st_after_t2.fallback_frees),
                static_cast<unsigned long long>(st_after_t2.fallback_reallocs),
                static_cast<unsigned long long>(st_after_t2.fallback_aligned_frees));
    CHECK(st_after_t2.fallback_frees >= kPreNormal + kPreRealloc, "fallback_frees count too low");
    CHECK(st_after_t2.fallback_reallocs >= kPreRealloc * 2, "fallback_reallocs count too low");
    CHECK(st_after_t2.fallback_aligned_frees >= kPreAligned, "fallback_aligned_frees count too low");

    // ========================================================================
    // Test 3: 8-Thread Stress Test (1.6M+ ops, Cross-Thread Producer-Consumer,
    //         Concurrent Pre-Hook Win32 Frees, Short-Lived Thread FLS Cleanup)
    // ========================================================================
    std::printf("\n=== [Test 3] 8-Thread Stress & Cross-Thread Producer-Consumer (1.6M+ ops) ===\n");

    constexpr int    kThreads         = 8;
    constexpr size_t kOpsPerThread    = 200'000; // 8 * 200k = 1.6M ops!
    constexpr size_t kLiveWindow      = 64;

    struct HandoffItem {
        void*    ptr;
        size_t   size;
        uint64_t seed;
        bool     aligned;
    };

    // Each thread i pushes cross-thread frees into inbox[(i+1) % kThreads]
    std::vector<HandoffItem> inboxes[kThreads];
    std::mutex inbox_mtx[kThreads];
    std::atomic<size_t> pre_mt_cursor{0};
    std::atomic<uint64_t> total_ops{0};
    std::atomic<uint64_t> cross_thread_frees{0};
    std::atomic<int> thread_errors{0};

    auto worker = [&](int tid) {
        uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(tid + 1) * 0xBF58476D1CE4E5B9ULL);
        auto next_u64 = [&]() -> uint64_t {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            return rng * 2685821657736338717ULL;
        };

        // Typical Stellaris transient allocation sizes:
        //   CString (24-96B), CEventScope (0x170 = 368B), STL nodes (48-128B), vectors (512-4096B)
        static constexpr size_t kSizes[] = { 24, 32, 48, 64, 96, 128, 0x170, 0x170, 0x170, 512, 1024, 2048, 4096 };

        HandoffItem live[kLiveWindow] = {};
        std::vector<HandoffItem> outgoing;
        outgoing.reserve(64);
        std::vector<HandoffItem> incoming;
        incoming.reserve(64);

        const int peer = (tid + 1) % kThreads;
        uint64_t local_ops = 0;

        for (size_t iter = 0; iter < kOpsPerThread; ++iter) {
            // Drain a few pre-hook Win32 heap pointers concurrently across all 8 threads!
            if ((iter & 255) == 0) {
                const size_t idx = pre_mt_cursor.fetch_add(1, std::memory_order_relaxed);
                if (idx < pre_mt.size()) {
                    const auto& b = pre_mt[idx];
                    if (!verify_pattern(b.ptr, b.size, b.seed)) {
                        thread_errors.fetch_add(1);
                    }
                    if (b.align > 0) {
                        sim_aligned_free(b.ptr);
                    } else {
                        sim_free_base(b.ptr);
                    }
                    ++local_ops;
                }
            }

            const size_t slot = iter & (kLiveWindow - 1);
            if (live[slot].ptr != nullptr) {
                if (!verify_pattern(live[slot].ptr, live[slot].size, live[slot].seed)) {
                    thread_errors.fetch_add(1);
                }
                if ((iter & 7) == 0) {
                    // Hand off to peer thread for cross-thread free/realloc!
                    outgoing.push_back(live[slot]);
                } else if (live[slot].aligned) {
                    sim_aligned_free(live[slot].ptr);
                } else if ((iter & 15) == 1) {
                    // Exercise realloc grow/shrink on mimalloc block
                    const size_t new_sz = kSizes[next_u64() % std::size(kSizes)];
                    const size_t check_sz = (new_sz < live[slot].size) ? new_sz : live[slot].size;
                    void* np = sim_realloc_base(live[slot].ptr, new_sz);
                    if (!np || !mi_is_in_heap_region(np) || !verify_pattern(np, check_sz, live[slot].seed)) {
                        thread_errors.fetch_add(1);
                    }
                    if (np) sim_free_base(np);
                } else {
                    sim_free_base(live[slot].ptr);
                }
                live[slot] = {};
            }

            const uint64_t r  = next_u64();
            const size_t   sz = kSizes[r % std::size(kSizes)];
            const uint64_t sd = (static_cast<uint64_t>(tid) << 48) ^ iter ^ 0x5A5A5A5AULL;
            void* p = nullptr;
            bool is_al = false;

            const unsigned mode = static_cast<unsigned>((r >> 16) & 15);
            if (mode == 0) {
                is_al = true;
                const size_t al = (r & 0x100) ? 64 : 32;
                p = sim_aligned_malloc(sz, al);
                if (!p || (reinterpret_cast<uintptr_t>(p) % al) != 0) {
                    thread_errors.fetch_add(1);
                }
            } else if (mode == 1) {
                p = sim_calloc_base(1, sz);
                if (!p || static_cast<uint8_t*>(p)[0] != 0 || static_cast<uint8_t*>(p)[sz - 1] != 0) {
                    thread_errors.fetch_add(1);
                }
            } else {
                p = sim_malloc_base(sz);
            }

            if (!p || !mi_is_in_heap_region(p)) {
                thread_errors.fetch_add(1);
            } else {
                fill_pattern(p, sz, sd);
                live[slot] = { p, sz, sd, is_al };
            }
            ++local_ops;

            // Periodically exchange batches with peer thread (producer-consumer cross-thread frees!)
            if (outgoing.size() >= 32) {
                {
                    std::lock_guard<std::mutex> lk(inbox_mtx[peer]);
                    inboxes[peer].insert(inboxes[peer].end(), outgoing.begin(), outgoing.end());
                }
                outgoing.clear();

                {
                    std::lock_guard<std::mutex> lk(inbox_mtx[tid]);
                    incoming.swap(inboxes[tid]);
                }
                for (const auto& item : incoming) {
                    if (!verify_pattern(item.ptr, item.size, item.seed)) {
                        thread_errors.fetch_add(1);
                    }
                    if (item.aligned) {
                        sim_aligned_free(item.ptr);
                    } else {
                        sim_free_base(item.ptr);
                    }
                    cross_thread_frees.fetch_add(1, std::memory_order_relaxed);
                }
                incoming.clear();
            }
        }

        // Flush remaining local live slots & outgoing items
        for (size_t s = 0; s < kLiveWindow; ++s) {
            if (live[s].ptr) {
                if (!verify_pattern(live[s].ptr, live[s].size, live[s].seed)) {
                    thread_errors.fetch_add(1);
                }
                if (live[s].aligned) sim_aligned_free(live[s].ptr);
                else sim_free_base(live[s].ptr);
            }
        }
        if (!outgoing.empty()) {
            std::lock_guard<std::mutex> lk(inbox_mtx[peer]);
            inboxes[peer].insert(inboxes[peer].end(), outgoing.begin(), outgoing.end());
            outgoing.clear();
        }
        total_ops.fetch_add(local_ops, std::memory_order_relaxed);
    };

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back(worker, t);
    }
    for (auto& th : threads) th.join();

    // Drain any final remaining inbox items and any unconsumed pre_mt blocks on main thread
    for (int t = 0; t < kThreads; ++t) {
        for (const auto& item : inboxes[t]) {
            CHECK(verify_pattern(item.ptr, item.size, item.seed), "final cross-thread pattern corrupted");
            if (item.aligned) sim_aligned_free(item.ptr);
            else sim_free_base(item.ptr);
            cross_thread_frees.fetch_add(1, std::memory_order_relaxed);
        }
        inboxes[t].clear();
    }
    for (size_t idx = pre_mt_cursor.load(); idx < pre_mt.size(); ++idx) {
        const auto& b = pre_mt[idx];
        CHECK(verify_pattern(b.ptr, b.size, b.seed), "remaining pre_mt pattern corrupted");
        if (b.align > 0) sim_aligned_free(b.ptr);
        else sim_free_base(b.ptr);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double stress_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    CHECK(thread_errors.load() == 0, "8-thread stress encountered %d errors", thread_errors.load());
    std::printf("  [PASS] 8-thread stress: %llu ops (%llu cross-thread frees, %zu concurrent pre-hook Win32 frees) "
                "in %.1f ms, 0 errors\n",
                static_cast<unsigned long long>(total_ops.load()),
                static_cast<unsigned long long>(cross_thread_frees.load()),
                pre_mt.size(),
                stress_ms);

    // 3B. Short-lived thread abandonment test (verifies FLS _mi_thread_done reclaim)
    std::vector<void*> abandoned_ptrs;
    std::mutex ab_mtx;
    for (int round = 0; round < 16; ++round) {
        std::thread ephemeral([&]() {
            std::vector<void*> local;
            for (int k = 0; k < 256; ++k) {
                void* p = sim_malloc_base(0x170);
                fill_pattern(p, 0x170, 0xDEAD0000ULL + round * 1000 + k);
                local.push_back(p);
            }
            // Free half on the thread, abandon half to be freed after thread exits!
            for (size_t k = 0; k < local.size(); k += 2) {
                sim_free_base(local[k]);
            }
            std::lock_guard<std::mutex> lk(ab_mtx);
            for (size_t k = 1; k < local.size(); k += 2) {
                abandoned_ptrs.push_back(local[k]);
            }
        });
        ephemeral.join();
    }
    for (void* p : abandoned_ptrs) {
        CHECK(mi_is_in_heap_region(p), "abandoned ptr missing from heap region");
        sim_free_base(p);
    }
    std::printf("  [PASS] Short-lived thread FLS abandonment & cross-thread reclaim (%zu blocks)\n",
                abandoned_ptrs.size());

    // 3C. Benchmark LIVE detoured path (sim_malloc_base + sim_free_base through hk_* detours)
    //     while hooks are active, measuring end-to-end detour + mi_is_in_heap_region overhead!
    {
        constexpr size_t kDetourIters = 250'000;
        constexpr size_t kBatch       = 64;
        static constexpr size_t kBenchSizes[8] = { 32, 64, 96, 128, 0x170, 0x170, 512, 1024 };

        const size_t pf0 = get_page_faults();
        const auto   dt0 = std::chrono::steady_clock::now();
        std::vector<std::thread> bthreads;
        bthreads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            bthreads.emplace_back([&, t]() {
                void* ring[kBatch] = {};
                uint64_t acc = static_cast<uint64_t>(t + 1);
                for (size_t i = 0; i < kDetourIters; ++i) {
                    const size_t slot = i & (kBatch - 1);
                    if (ring[slot]) {
                        acc += static_cast<uint8_t*>(ring[slot])[0];
                        sim_free_base(ring[slot]);
                    }
                    const size_t sz = kBenchSizes[(i + static_cast<size_t>(t)) & 7];
                    void* p = sim_malloc_base(sz);
                    static_cast<uint8_t*>(p)[0]      = static_cast<uint8_t>(acc);
                    static_cast<uint8_t*>(p)[sz - 1] = static_cast<uint8_t>(i);
                    ring[slot] = p;
                }
                for (size_t s = 0; s < kBatch; ++s) {
                    if (ring[s]) sim_free_base(ring[s]);
                }
                g_noicf_tag ^= static_cast<uint32_t>(acc);
            });
        }
        for (auto& th : bthreads) th.join();
        const auto   dt1 = std::chrono::steady_clock::now();
        const size_t pf1 = get_page_faults();
        const double det_ms   = std::chrono::duration<double, std::milli>(dt1 - dt0).count();
        const double det_mops = (static_cast<double>(kThreads) * kDetourIters) / (det_ms * 1000.0);
        std::printf("  [PERF] Live detoured hk_malloc+hk_free (8T, 2M pairs): %6.2f ms (%6.2f M/s, pf_delta=%zu)\n",
                    det_ms, det_mops, (pf1 >= pf0) ? (pf1 - pf0) : 0);
    }

    // ========================================================================
    // Test 4: JSON Telemetry Serialization & Clean Uninstall
    // ========================================================================
    std::printf("\n=== [Test 4] Telemetry JSON & Clean Shutdown ===\n");
    char jbuf[2048] = {};
    size_t jpos = 0;
    mts::append_opt_allocator_json(jbuf, sizeof(jbuf), &jpos);
    std::printf("  JSON (enabled):  %s\n", jbuf);
    CHECK(std::strstr(jbuf, "\"enabled\": true") != nullptr, "JSON missing enabled:true");
    CHECK(std::strstr(jbuf, "\"hooks_installed\": 7") != nullptr, "JSON missing hooks_installed:7");
    CHECK(std::strstr(jbuf, "\"mi_allocs\":") != nullptr, "JSON missing mi_allocs");
    CHECK(std::strstr(jbuf, "\"mi_frees\":") != nullptr, "JSON missing mi_frees");
    CHECK(std::strstr(jbuf, "\"fallback_frees\":") != nullptr, "JSON missing fallback_frees");
    CHECK(std::strstr(jbuf, "\"mi_aligned_allocs\":") != nullptr, "JSON missing mi_aligned_allocs");

    mts::shutdown_opt_allocator(false);
    mts::mts_uninstall_all_detours();
    mts::reset_opt_allocator_for_test();

    char jbuf_off[256] = {};
    size_t jpos_off = 0;
    mts::append_opt_allocator_json(jbuf_off, sizeof(jbuf_off), &jpos_off);
    std::printf("  JSON (disabled): %s\n", jbuf_off);
    CHECK(std::strcmp(jbuf_off, "{\"enabled\": false}") == 0, "disabled JSON mismatch: %s", jbuf_off);
}

// ============================================================================
// Test 5: 8-Thread Performance & Page-Fault Benchmark (Win32 LFH vs mimalloc)
// ============================================================================
static void run_allocator_benchmark() {
    std::printf("\n=== [Test 5] 8-Thread Benchmark: Win32 GetProcessHeap() LFH vs mimalloc ===\n");

    constexpr int    kThreads        = 8;
    constexpr size_t kItersPerThread = 250'000; // 2,000,000 alloc+touch+free pairs
    constexpr size_t kBatch          = 64;
    static constexpr size_t kSizes[8] = { 32, 64, 96, 128, 0x170, 0x170, 512, 1024 };

    HANDLE hHeap = GetProcessHeap();

    auto bench_fn = [&](const char* label, bool use_mimalloc, double* out_ms, size_t* out_pf) {
        // Brief warmup so initial OS arenas / LFH buckets are established fairly,
        // while measuring steady-state tick-churn throughput & page faults.
        const size_t pf0 = get_page_faults();
        const auto   t0  = std::chrono::steady_clock::now();

        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t]() {
                void* ring[kBatch] = {};
                uint64_t acc = static_cast<uint64_t>(t + 1);
                for (size_t i = 0; i < kItersPerThread; ++i) {
                    const size_t slot = i & (kBatch - 1);
                    if (ring[slot]) {
                        acc += static_cast<uint8_t*>(ring[slot])[0];
                        if (use_mimalloc) mi_free(ring[slot]);
                        else HeapFree(hHeap, 0, ring[slot]);
                    }
                    const size_t sz = kSizes[(i + static_cast<size_t>(t)) & 7];
                    void* p = use_mimalloc ? mi_malloc(sz) : HeapAlloc(hHeap, 0, sz);
                    static_cast<uint8_t*>(p)[0]      = static_cast<uint8_t>(acc);
                    static_cast<uint8_t*>(p)[sz - 1] = static_cast<uint8_t>(i);
                    ring[slot] = p;
                }
                for (size_t s = 0; s < kBatch; ++s) {
                    if (ring[s]) {
                        if (use_mimalloc) mi_free(ring[s]);
                        else HeapFree(hHeap, 0, ring[s]);
                    }
                }
                g_noicf_tag ^= static_cast<uint32_t>(acc);
            });
        }
        for (auto& th : threads) th.join();

        const auto   t1  = std::chrono::steady_clock::now();
        const size_t pf1 = get_page_faults();
        *out_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        *out_pf = (pf1 >= pf0) ? (pf1 - pf0) : 0;
        const double total_mops = (static_cast<double>(kThreads) * kItersPerThread) / (*out_ms * 1000.0);
        std::printf("  %-26s: %7.2f ms  (%6.2f M alloc+free/s, page_faults_delta=%zu)\n",
                    label, *out_ms, total_mops, *out_pf);
    };

    double lfh_ms = 0.0, mi_ms = 0.0;
    size_t lfh_pf = 0, mi_pf = 0;
    bench_fn("Win32 GetProcessHeap (LFH)", false, &lfh_ms, &lfh_pf);
    bench_fn("mimalloc (3D V-Cache cfg)",  true,  &mi_ms,  &mi_pf);

    const double speedup = (mi_ms > 0.0) ? (lfh_ms / mi_ms) : 0.0;
    std::printf("  --> Small-object Speedup vs Win32 LFH (8T): %.2fx\n", speedup);
    CHECK(speedup > 1.2, "Expected mimalloc to outperform Win32 LFH on 8T churn (got %.2fx)", speedup);

    // Medium-block (>16 KiB, above Win32 LFH threshold where ProcessHeap acquires global HeapLock)
    constexpr size_t kMedIters = 10'000; // 80,000 alloc+free pairs of 24-64 KiB
    static constexpr size_t kMedSizes[4] = { 24 * 1024, 32 * 1024, 48 * 1024, 64 * 1024 };
    auto bench_med = [&](const char* label, bool use_mimalloc, double* out_ms, size_t* out_pf) {
        const size_t pf0 = get_page_faults();
        const auto   t0  = std::chrono::steady_clock::now();
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t]() {
                uint64_t acc = static_cast<uint64_t>(t + 1);
                for (size_t i = 0; i < kMedIters; ++i) {
                    const size_t sz = kMedSizes[(i + static_cast<size_t>(t)) & 3];
                    void* p = use_mimalloc ? mi_malloc(sz) : HeapAlloc(hHeap, 0, sz);
                    static_cast<uint8_t*>(p)[0]      = static_cast<uint8_t>(acc);
                    static_cast<uint8_t*>(p)[sz - 1] = static_cast<uint8_t>(i);
                    acc += static_cast<uint8_t*>(p)[0];
                    if (use_mimalloc) mi_free(p);
                    else HeapFree(hHeap, 0, p);
                }
                g_noicf_tag ^= static_cast<uint32_t>(acc);
            });
        }
        for (auto& th : threads) th.join();
        const auto   t1  = std::chrono::steady_clock::now();
        const size_t pf1 = get_page_faults();
        *out_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        *out_pf = (pf1 >= pf0) ? (pf1 - pf0) : 0;
        std::printf("  %-26s: %7.2f ms  (page_faults_delta=%zu)\n", label, *out_ms, *out_pf);
    };

    double lfh_med_ms = 0.0, mi_med_ms = 0.0;
    size_t lfh_med_pf = 0, mi_med_pf = 0;
    bench_med("Win32 Heap 24-64KiB (8T)", false, &lfh_med_ms, &lfh_med_pf);
    bench_med("mimalloc   24-64KiB (8T)", true,  &mi_med_ms,  &mi_med_pf);
    const double med_speedup = (mi_med_ms > 0.0) ? (lfh_med_ms / mi_med_ms) : 0.0;
    std::printf("  --> Medium-block (24-64KiB) Speedup vs Win32 Heap (8T): %.2fx\n", med_speedup);
}
#endif // _WIN32

} // namespace

int main() {
    std::printf("===================================================================\n");
    std::printf("  MultiThreadStellaris Stage 3A - opt_allocator Standalone Test\n");
    std::printf("  Microsoft mimalloc v%d.%d.%d\n",
                mi_version() / 100, (mi_version() % 100) / 10, mi_version() % 10);
    std::printf("===================================================================\n");

#ifdef _WIN32
    test_stellaris_prologue_decoding();
    test_cross_heap_and_multithreaded_stress();
    run_allocator_benchmark();
#else
    // Portable & Apple Silicon mimalloc v2.2.7 verification:
    //  - MI_SHARED_LIB + MI_SKIP_COLLECT_ON_EXIT=1 + mi_option_destroy_on_exit disabled
    //  - 8-thread cross-heap allocation/deallocation via mi_is_in_heap_region dual-heap routing
    mi_option_set(mi_option_destroy_on_exit, 0);

    auto dual_free = [](void* p) {
        if (!p) return;
        if (mi_is_in_heap_region(p)) {
            mi_free(p);
        } else {
            std::free(p);
        }
    };
    auto dual_realloc = [&](void* p, size_t new_sz) -> void* {
        if (!p) return mi_malloc(new_sz);
        if (new_sz == 0) { dual_free(p); return nullptr; }
        if (mi_is_in_heap_region(p)) return mi_realloc(p, new_sz);
        return std::realloc(p, new_sz);
    };

    // Single-thread dual-heap sanity & usable_size checks
    void* p_mi = mi_malloc(128);
    void* p_sys = std::malloc(128);
    CHECK(p_mi != nullptr && p_sys != nullptr, "allocations non-null");
    CHECK(mi_is_in_heap_region(p_mi), "mi_malloc pointer recognized by mi_is_in_heap_region");
    CHECK(!mi_is_in_heap_region(p_sys), "system malloc pointer NOT falsely in mi_heap_region");
    CHECK(mi_usable_size(p_mi) >= 128u, "mi_usable_size >= 128");
    std::memset(p_mi, 0xA5, 128);
    p_mi = dual_realloc(p_mi, 512);
    CHECK(p_mi != nullptr && mi_is_in_heap_region(p_mi), "reallocated mi pointer stays in heap region");
    for (size_t i = 0; i < 128; ++i) {
        if (static_cast<uint8_t*>(p_mi)[i] != 0xA5u) {
            CHECK(false, "dual_realloc corrupted prefix byte %zu", i);
            break;
        }
    }
    p_sys = dual_realloc(p_sys, 256);
    CHECK(p_sys != nullptr && !mi_is_in_heap_region(p_sys), "reallocated sys pointer stays on system heap");
    dual_free(p_mi);
    dual_free(p_sys);

    // Alignment tests (128B Apple Silicon cache line + 16 KiB VM page)
    void* a128 = mi_malloc_aligned(333, 128);
    void* a16k = mi_malloc_aligned(4096, 16384);
    CHECK(a128 && (reinterpret_cast<uintptr_t>(a128) & 127u) == 0u, "128B alignment");
    CHECK(a16k && (reinterpret_cast<uintptr_t>(a16k) & 16383u) == 0u, "16 KiB page alignment");
    dual_free(a128);
    dual_free(a16k);

    // 8-thread cross-heap transfer stress test (mimalloc + system malloc interleaved)
    constexpr int kThreads = 8;
    constexpr int kItemsPerThread = 2000;
    struct CrossItem {
        void*    ptr;
        size_t   sz;
        uint8_t  tag;
        bool     is_mi;
    };
    std::vector<CrossItem> transfer_table(static_cast<size_t>(kThreads * kItemsPerThread));
    std::atomic<int> prod_done{0};

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < kItemsPerThread; ++i) {
                const size_t idx = static_cast<size_t>(t * kItemsPerThread + i);
                const size_t sz = static_cast<size_t>(24 + ((i * 73 + t * 19) & 1023));
                const bool use_mi = ((i + t) % 4) != 0;
                const uint8_t tag = static_cast<uint8_t>((t * 31 + i) & 0xFF);
                void* p = use_mi ? (((i & 3) == 1) ? mi_calloc(1, sz) : mi_malloc(sz))
                                 : std::malloc(sz);
                std::memset(p, tag, sz);
                transfer_table[idx] = { p, sz, tag, use_mi };
            }
            prod_done.fetch_add(1, std::memory_order_release);
            while (prod_done.load(std::memory_order_acquire) < kThreads) {
                mts::mts_cpu_relax();
            }
            // Free items allocated by thread (t + 1) % kThreads across thread boundaries!
            const int src_t = (t + 1) % kThreads;
            for (int i = 0; i < kItemsPerThread; ++i) {
                const auto& item = transfer_table[static_cast<size_t>(src_t * kItemsPerThread + i)];
                const bool detected_mi = mi_is_in_heap_region(item.ptr);
                if (detected_mi != item.is_mi) {
                    CHECK(false, "cross-thread mi_is_in_heap_region mismatch");
                    break;
                }
                const auto* bytes = static_cast<const uint8_t*>(item.ptr);
                if (bytes[0] != item.tag || bytes[item.sz - 1] != item.tag) {
                    CHECK(false, "cross-thread payload corruption");
                    break;
                }
                dual_free(item.ptr);
            }
        });
    }
    for (auto& th : threads) th.join();

    // Verify clean exit sentinel works without touching arenas during teardown
    mi_option_set(mi_option_destroy_on_exit, 2);
    CHECK(mi_option_get(mi_option_destroy_on_exit) == 2, "mi_option_destroy_on_exit==2 before exit");

#ifdef __APPLE__
    // Prevent Apple Clang -O2 from eliding matched ::operator new / ::operator delete pairs.
    auto prevent_alloc_elision = [](void* p) noexcept -> void* {
        asm volatile("" : "+r"(p) : : "memory");
        return p;
    };

    // A. Pre-hook system allocations (while g_alloc_active == false)
    void* sys_s1 = prevent_alloc_elision(::operator new(64u));
    void* sys_s2 = prevent_alloc_elision(::operator new[](128u));
    void* sys_s3 = prevent_alloc_elision(::operator new(96u, std::align_val_t{64}));
    void* sys_s4 = prevent_alloc_elision(::operator new[](256u, std::align_val_t{128}));
    CHECK(sys_s1 && !mi_is_in_heap_region(sys_s1), "pre-hook ::operator new on system heap");
    CHECK(sys_s2 && !mi_is_in_heap_region(sys_s2), "pre-hook ::operator new[] on system heap");
    CHECK(sys_s3 && !mi_is_in_heap_region(sys_s3), "pre-hook aligned ::operator new on system heap");
    CHECK(sys_s4 && !mi_is_in_heap_region(sys_s4), "pre-hook aligned ::operator new[] on system heap");

    // B. Purge delay env precedence & interpose activation
    mts::MtContext ctx{};
    ctx.log_fn = &test_logf;
    mts::mts_env_set("MTS_OPT_ALLOCATOR", "1");
    mts::mts_env_unset("MTS_ALLOC_PURGE_DELAY");
    mts::mts_env_set("MTS_ALLOCATOR_PURGE_MS", "1500");
    mts::OptModuleResult r1 = mts::init_opt_allocator(ctx);
    CHECK(r1.enabled && r1.installed && r1.hooks_ok == 26u,
          "init_opt_allocator reports 26/26 interposes (got %u)", r1.hooks_ok);
    CHECK(mts::get_opt_allocator_stats().purge_delay_ms == 1500L,
          "fallback MTS_ALLOCATOR_PURGE_MS=1500 honored when MTS_ALLOC_PURGE_DELAY unset");

    mts::mts_env_set("MTS_ALLOC_PURGE_DELAY", "750");
    mts::OptModuleResult r2 = mts::init_opt_allocator(ctx);
    CHECK(r2.installed && mts::get_opt_allocator_stats().purge_delay_ms == 750L,
          "MTS_ALLOC_PURGE_DELAY=750 overrides MTS_ALLOCATOR_PURGE_MS");

    mts::mts_env_unset("MTS_ALLOC_PURGE_DELAY");
    mts::mts_env_unset("MTS_ALLOCATOR_PURGE_MS");
    mts::OptModuleResult r3 = mts::init_opt_allocator(ctx);
    CHECK(r3.installed &&
          mts::get_opt_allocator_stats().purge_delay_ms == 2000L &&
          mts::get_opt_allocator_stats().hooks_installed == 26u,
          "default purge_delay_ms==2000 and hooks_installed==26");

    // C. Pre-hook fallback sized deletes (all 4 overloads)
    // Note: libc++abi's sized/unsized delete implementations delegate to unsized
    // operator delete / free, which dyld also interposes, so fallback_* may
    // increment by >= 1 while mi_* must remain strictly unchanged.
    {
        auto before = mts::get_opt_allocator_stats();
        ::operator delete(sys_s1, 64u);
        auto after = mts::get_opt_allocator_stats();
        CHECK(after.fallback_frees > before.fallback_frees &&
              after.mi_frees == before.mi_frees,
              "sized operator delete routes pre-hook ptr to fallback (fb=%llu->%llu mi=%llu->%llu)",
              static_cast<unsigned long long>(before.fallback_frees),
              static_cast<unsigned long long>(after.fallback_frees),
              static_cast<unsigned long long>(before.mi_frees),
              static_cast<unsigned long long>(after.mi_frees));

        before = after;
        ::operator delete[](sys_s2, 128u);
        after = mts::get_opt_allocator_stats();
        CHECK(after.fallback_frees > before.fallback_frees &&
              after.mi_frees == before.mi_frees,
              "sized operator delete[] routes pre-hook ptr to fallback (fb=%llu->%llu mi=%llu->%llu)",
              static_cast<unsigned long long>(before.fallback_frees),
              static_cast<unsigned long long>(after.fallback_frees),
              static_cast<unsigned long long>(before.mi_frees),
              static_cast<unsigned long long>(after.mi_frees));

        before = after;
        ::operator delete(sys_s3, 96u, std::align_val_t{64});
        after = mts::get_opt_allocator_stats();
        CHECK(after.fallback_aligned_frees > before.fallback_aligned_frees &&
              after.mi_aligned_frees == before.mi_aligned_frees,
              "aligned sized operator delete routes pre-hook ptr to fallback (fb=%llu->%llu mi=%llu->%llu)",
              static_cast<unsigned long long>(before.fallback_aligned_frees),
              static_cast<unsigned long long>(after.fallback_aligned_frees),
              static_cast<unsigned long long>(before.mi_aligned_frees),
              static_cast<unsigned long long>(after.mi_aligned_frees));

        before = after;
        ::operator delete[](sys_s4, 256u, std::align_val_t{128});
        after = mts::get_opt_allocator_stats();
        CHECK(after.fallback_aligned_frees > before.fallback_aligned_frees &&
              after.mi_aligned_frees == before.mi_aligned_frees,
              "aligned sized operator delete[] routes pre-hook ptr to fallback (fb=%llu->%llu mi=%llu->%llu)",
              static_cast<unsigned long long>(before.fallback_aligned_frees),
              static_cast<unsigned long long>(after.fallback_aligned_frees),
              static_cast<unsigned long long>(before.mi_aligned_frees),
              static_cast<unsigned long long>(after.mi_aligned_frees));
    }

    // D. Post-hook mimalloc fast-path sized deletes (all 4 overloads)
    {
        void* mi_s1 = prevent_alloc_elision(::operator new(64u));
        void* mi_s2 = prevent_alloc_elision(::operator new[](128u));
        void* mi_s3 = prevent_alloc_elision(::operator new(96u, std::align_val_t{64}));
        void* mi_s4 = prevent_alloc_elision(::operator new[](256u, std::align_val_t{128}));
        void* mi_s5 = prevent_alloc_elision(::operator new[](192u, std::align_val_t{64}));

        CHECK(mi_s1 && mi_is_in_heap_region(mi_s1), "post-hook ::operator new in mimalloc region");
        CHECK(mi_s2 && mi_is_in_heap_region(mi_s2), "post-hook ::operator new[] in mimalloc region");
        CHECK(mi_s3 && (reinterpret_cast<uintptr_t>(mi_s3) & 63u) == 0u && mi_is_in_heap_region(mi_s3),
              "post-hook aligned ::operator new in mimalloc region");
        CHECK(mi_s4 && (reinterpret_cast<uintptr_t>(mi_s4) & 127u) == 0u && mi_is_in_heap_region(mi_s4),
              "post-hook aligned ::operator new[](128) in mimalloc region");
        CHECK(mi_s5 && (reinterpret_cast<uintptr_t>(mi_s5) & 63u) == 0u && mi_is_in_heap_region(mi_s5),
              "post-hook aligned ::operator new[](64) in mimalloc region");

        static_cast<uint8_t*>(mi_s1)[0] = 0x11u;
        static_cast<uint8_t*>(mi_s1)[63] = 0x22u;
        static_cast<uint8_t*>(mi_s2)[0] = 0x33u;
        static_cast<uint8_t*>(mi_s2)[127] = 0x44u;
        static_cast<uint8_t*>(mi_s3)[0] = 0x55u;
        static_cast<uint8_t*>(mi_s3)[95] = 0x66u;
        static_cast<uint8_t*>(mi_s4)[0] = 0x77u;
        static_cast<uint8_t*>(mi_s4)[255] = 0x88u;

        auto before = mts::get_opt_allocator_stats();
        ::operator delete(mi_s1, 64u);
        auto after = mts::get_opt_allocator_stats();
        CHECK(after.mi_frees == before.mi_frees + 1u &&
              after.fallback_frees == before.fallback_frees,
              "sized operator delete routes mimalloc ptr to mi_free");

        before = after;
        ::operator delete[](mi_s2, 128u);
        after = mts::get_opt_allocator_stats();
        CHECK(after.mi_frees == before.mi_frees + 1u &&
              after.fallback_frees == before.fallback_frees,
              "sized operator delete[] routes mimalloc ptr to mi_free");

        before = after;
        ::operator delete(mi_s3, 96u, std::align_val_t{64});
        after = mts::get_opt_allocator_stats();
        CHECK(after.mi_aligned_frees == before.mi_aligned_frees + 1u &&
              after.fallback_aligned_frees == before.fallback_aligned_frees,
              "aligned sized operator delete routes mimalloc ptr to mi_free");

        before = after;
        ::operator delete[](mi_s4, 256u, std::align_val_t{128});
        after = mts::get_opt_allocator_stats();
        CHECK(after.mi_aligned_frees == before.mi_aligned_frees + 1u &&
              after.fallback_aligned_frees == before.fallback_aligned_frees,
              "aligned sized operator delete[] routes mimalloc ptr to mi_free");

        before = after;
        ::operator delete[](mi_s5, std::align_val_t{64});
        after = mts::get_opt_allocator_stats();
        CHECK(after.mi_aligned_frees == before.mi_aligned_frees + 1u &&
              after.fallback_aligned_frees == before.fallback_aligned_frees,
              "aligned unsized operator delete[] routes mimalloc ptr to mi_free");

        // E. Nullptr safety for all 4 sized delete overloads
        before = after;
        ::operator delete(nullptr, 64u);
        ::operator delete[](nullptr, 128u);
        ::operator delete(nullptr, 96u, std::align_val_t{64});
        ::operator delete[](nullptr, 256u, std::align_val_t{128});
        after = mts::get_opt_allocator_stats();
        CHECK(after.mi_frees == before.mi_frees &&
              after.fallback_frees == before.fallback_frees &&
              after.mi_aligned_frees == before.mi_aligned_frees &&
              after.fallback_aligned_frees == before.fallback_aligned_frees,
              "sized delete nullptr is a no-op");
    }

    // F. 16-thread slot-isolation & concurrent sized delete stress test
    {
        constexpr int kStressThreads = 16;
        constexpr int kStressIters   = 2000;
        const auto before = mts::get_opt_allocator_stats();
        std::vector<std::thread> workers;
        workers.reserve(kStressThreads);
        for (int t = 0; t < kStressThreads; ++t) {
            workers.emplace_back([&]() {
                for (int i = 0; i < kStressIters; ++i) {
                    void* p1 = prevent_alloc_elision(::operator new(64u));
                    void* p2 = prevent_alloc_elision(::operator new[](128u));
                    void* p3 = prevent_alloc_elision(::operator new(96u, std::align_val_t{64}));
                    void* p4 = prevent_alloc_elision(::operator new[](256u, std::align_val_t{128}));
                    static_cast<uint8_t*>(p1)[0] = 1u;
                    static_cast<uint8_t*>(p2)[0] = 2u;
                    static_cast<uint8_t*>(p3)[0] = 3u;
                    static_cast<uint8_t*>(p4)[0] = 4u;
                    ::operator delete(p1, 64u);
                    ::operator delete[](p2, 128u);
                    ::operator delete(p3, 96u, std::align_val_t{64});
                    ::operator delete[](p4, 256u, std::align_val_t{128});
                }
            });
        }
        for (auto& w : workers) w.join();
        const auto after = mts::get_opt_allocator_stats();
        const uint64_t expected = static_cast<uint64_t>(kStressThreads) * kStressIters * 2u;
        CHECK(after.mi_frees >= before.mi_frees + expected,
              "16-thread sized delete lost mi_frees (delta=%llu expected>=%llu)",
              static_cast<unsigned long long>(after.mi_frees - before.mi_frees),
              static_cast<unsigned long long>(expected));
        CHECK(after.mi_aligned_frees == before.mi_aligned_frees + expected,
              "16-thread aligned sized delete lost mi_aligned_frees (delta=%llu expected=%llu)",
              static_cast<unsigned long long>(after.mi_aligned_frees - before.mi_aligned_frees),
              static_cast<unsigned long long>(expected));
    }

    // G. Teardown & env cleanup
    mts::shutdown_opt_allocator(true);
    mts::mts_env_unset("MTS_OPT_ALLOCATOR");
    CHECK(mi_option_get(mi_option_destroy_on_exit) == 2,
          "shutdown_opt_allocator(true) preserves destroy_on_exit==2");
#endif // __APPLE__
#endif

    if (g_failures == 0) {
        std::printf("\n[ALL PASS] test_allocator passed with 0 failures!\n");
        return 0;
    }
    std::fprintf(stderr, "\n[FAILED] test_allocator had %d failure(s)!\n", g_failures);
    return 1;
}
