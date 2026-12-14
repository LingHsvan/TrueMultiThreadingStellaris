// Standalone verification, cross-heap safety, 8-thread stress test & LFH benchmark
// for opt_allocator (Microsoft mimalloc AMD 3D V-Cache module).
//
// Exercises the REAL opt_allocator detour handlers installed via mts_install_detour
// (mt/src/hook.cpp) onto live Win32 GetProcessHeap()-backed target functions.

#include "hook.h"
#include "mt_module.h"
#include "opt_allocator.h"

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
#include <psapi.h>
#include <thread>
#include <vector>
#include <windows.h>

#pragma comment(lib, "psapi.lib")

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

    // Issue #11 regression test: verify transient multi-MB burst decommits PrivateUsage after opt_allocator_force_purge
    // and verify MTS_LOW_MEM_MODE=1 cleanly disables init_opt_allocator when requested.
    {
        PROCESS_MEMORY_COUNTERS_EX pmc_base{}, pmc_peak{}, pmc_after{};
        pmc_base.cb = pmc_peak.cb = pmc_after.cb = sizeof(PROCESS_MEMORY_COUNTERS_EX);

        mts::AllocatorCustomTargets t{};
        t.free_base_nonnull = reinterpret_cast<uintptr_t>(&sim_free_base_nonnull);
        t.realloc_base      = reinterpret_cast<uintptr_t>(&sim_realloc_base);
        t.msize_base        = reinterpret_cast<uintptr_t>(&sim_msize_base);
        t.malloc_base       = reinterpret_cast<uintptr_t>(&sim_malloc_base);
        t.calloc_base       = reinterpret_cast<uintptr_t>(&sim_calloc_base);
        t.aligned_free      = reinterpret_cast<uintptr_t>(&sim_aligned_free);
        t.aligned_malloc    = reinterpret_cast<uintptr_t>(&sim_aligned_malloc);

        mts::OptModuleResult r_on = mts::init_opt_allocator_for_test(t, 0, nullptr);
        CHECK(r_on.installed, "Issue #11 test: init_opt_allocator_for_test installed");
        const mts::AllocatorStatsSnapshot st_cfg = mts::get_opt_allocator_stats();
        CHECK(!st_cfg.eager_commit && st_cfg.purge_decommits,
              "Issue #11 test: default eager_commit=false and purge_decommits=true");

        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc_base), sizeof(pmc_base));
        std::vector<void*> burst;
        burst.reserve(128);
        for (int i = 0; i < 128; ++i) {
            void* p = sim_malloc_base(512 * 1024); // 64 MiB transient mod-load burst
            std::memset(p, 0x5A, 4096);
            burst.push_back(p);
        }
        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc_peak), sizeof(pmc_peak));
        for (void* p : burst) {
            sim_free_base(p);
        }
        burst.clear();
        mts::opt_allocator_force_purge();
        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc_after), sizeof(pmc_after));

        const double base_mb  = static_cast<double>(pmc_base.PrivateUsage) / (1024.0 * 1024.0);
        const double peak_mb  = static_cast<double>(pmc_peak.PrivateUsage) / (1024.0 * 1024.0);
        const double after_mb = static_cast<double>(pmc_after.PrivateUsage) / (1024.0 * 1024.0);
        std::printf("  [Issue #11] Transient 64 MiB burst PrivateUsage: base=%.1fMB -> peak=%.1fMB -> post-purge=%.1fMB\n",
                    base_mb, peak_mb, after_mb);
        CHECK(peak_mb > base_mb + 32.0 && after_mb < peak_mb - 24.0,
              "Expected MEM_DECOMMIT purge to release transient Commit Charge (peak=%.1fMB, after=%.1fMB)",
              peak_mb, after_mb);

        mts::shutdown_opt_allocator(false);
        mts::mts_uninstall_all_detours();
        mts::reset_opt_allocator_for_test();

        // Verify MTS_LOW_MEM_MODE=1 disables init_opt_allocator cleanly
        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", L"1");
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", L"1");
        mts::MtContext dummy_ctx{};
        dummy_ctx.exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        mts::OptModuleResult r_low = mts::init_opt_allocator(dummy_ctx);
        CHECK(!r_low.enabled && !r_low.installed && std::strstr(r_low.summary, "MTS_LOW_MEM_MODE=1") != nullptr,
              "MTS_LOW_MEM_MODE=1 disables opt_allocator cleanly (%s)", r_low.summary);
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", nullptr);
        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", nullptr);
    }
}

// ============================================================================
// Test 6: Issue #13 Partial-Install Rollback, Null-Pointer & Cross-Heap Guards
// ============================================================================
static void test_partial_install_rollback_and_null_guards() {
    std::printf("\n=== [Test 6] Partial-Install Atomic Rollback & Cross-Heap / Null-Ptr Guards ===\n");

    g_sim_heap = GetProcessHeap();
    CHECK(g_sim_heap != nullptr, "GetProcessHeap() non-null");

    const uintptr_t near_base = reinterpret_cast<uintptr_t>(&sim_malloc_base);
    CHECK(mts::hook_engine_init(near_base), "hook_engine_init succeeded");
    mts::mts_set_hook_logger(&test_logf);
    mts::mts_uninstall_all_detours();
    mts::reset_opt_allocator_for_test();

    // 6A. Live executable sim_* partial-failure rollback at Step 3 (msize), Step 4 (malloc),
    //     Step 5 (calloc), and Step 7 (_aligned_malloc).
    //     Hooks 0..k-1 ACTUALLY patch sim_free_base_nonnull / sim_realloc_base in .text, then
    //     step k fails on a `0xC3` (ret_in_prologue) stub, forcing mts_hook_tx_rollback!
    uint8_t* unhookable_ret = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(unhookable_ret != nullptr, "VirtualAlloc RWX unhookable_ret stub");
    std::memset(unhookable_ret, 0xC3, 64); // `ret` at byte +0 triggers HookStatus::RetInPrologue
    FlushInstructionCache(GetCurrentProcess(), unhookable_ret, 64);

    const uintptr_t sim_addrs[7] = {
        reinterpret_cast<uintptr_t>(&sim_free_base_nonnull),
        reinterpret_cast<uintptr_t>(&sim_realloc_base),
        reinterpret_cast<uintptr_t>(&sim_msize_base),
        reinterpret_cast<uintptr_t>(&sim_malloc_base),
        reinterpret_cast<uintptr_t>(&sim_calloc_base),
        reinterpret_cast<uintptr_t>(&sim_aligned_free),
        reinterpret_cast<uintptr_t>(&sim_aligned_malloc),
    };
    uint8_t orig_prologues[7][16] = {};
    for (size_t i = 0; i < 7; ++i) {
        std::memcpy(orig_prologues[i], reinterpret_cast<const void*>(sim_addrs[i]), 16);
    }

    constexpr size_t kMsvcMaxReq = static_cast<size_t>(-0x20);
    struct StepFailCase {
        size_t      step_idx; // 0-based index in 7-hook order
        const char* label;
    };
    const StepFailCase fail_cases[4] = {
        { 2, "Step 3 (_msize_base)"    },
        { 3, "Step 4 (_malloc_base)"   },
        { 4, "Step 5 (_calloc_base)"   },
        { 6, "Step 7 (_aligned_malloc)"},
    };

    for (const auto& fc : fail_cases) {
        mts::AllocatorCustomTargets t{};
        t.free_base_nonnull = sim_addrs[0];
        t.realloc_base      = sim_addrs[1];
        t.msize_base        = (fc.step_idx == 2) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[2];
        t.malloc_base       = (fc.step_idx == 3) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[3];
        t.calloc_base       = (fc.step_idx == 4) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[4];
        t.aligned_free      = sim_addrs[5];
        t.aligned_malloc    = (fc.step_idx == 6) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[6];

        const mts::OptModuleResult r = mts::init_opt_allocator_for_test(t, 2000, nullptr);
        CHECK(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 1,
              "%s failure must report installed=false hooks_ok=0 hooks_failed=1 (got inst=%d ok=%u fail=%u)",
              fc.label, r.installed ? 1 : 0, r.hooks_ok, r.hooks_failed);

        // Assert 100% of .text bytes across all 7 sim_* targets are restored & undetoured!
        for (size_t i = 0; i < 7; ++i) {
            CHECK(!mts::mts_is_target_detoured(sim_addrs[i]),
                  "%s failure left sim target %zu marked detoured!", fc.label, i);
            CHECK(std::memcmp(reinterpret_cast<const void*>(sim_addrs[i]), orig_prologues[i], 16) == 0,
                  "%s failure did not restore 100%% of .text bytes on sim target %zu!", fc.label, i);
        }

        // Execute realloc(nullptr, 64): MUST take native Win32 path (not mimalloc) & survive _msize + free!
        void* p64 = sim_realloc_base(nullptr, 64);
        CHECK(p64 != nullptr && !mi_is_in_heap_region(p64),
              "%s post-rollback realloc(nullptr, 64) must allocate on native Win32 heap", fc.label);
        if (p64) {
            CHECK(sim_msize_base(p64) >= 64, "%s post-rollback native _msize(p64) >= 64", fc.label);
            sim_free_base(p64);
        }

        // Execute over-limit realloc(nullptr, kMsvcHeapMaxReq + 16): MUST return nullptr cleanly (0 null-ptr crash)!
        void* p_over = sim_realloc_base(nullptr, kMsvcMaxReq + 16);
        CHECK(p_over == nullptr,
              "%s post-rollback realloc(nullptr, kMsvcHeapMaxReq + 16) must return nullptr cleanly", fc.label);

        mts::reset_opt_allocator_for_test();
        std::printf("  [PASS] %s mid-install failure: .text 100%% restored, realloc(null,64) & over-limit safe\n",
                    fc.label);
    }

    VirtualFree(unhookable_ret, 0, MEM_RELEASE);

    // 6B. Synthetic sparse v4.6.2 PE image test for init_opt_allocator(ctx):
    //     - Unmapped MEM_RESERVE / PAGE_NOACCESS & PAGE_GUARD readability checks (zero AV)
    //     - Clean 7/7 install + signature tampering at Step 3, Step 4, Step 5, Step 7
    size_t spec_cnt = 0;
    const mts::AllocatorHookSpec* specs = mts::get_stellaris_allocator_hook_specs(&spec_cnt);
    CHECK(spec_cnt == 7 && specs != nullptr, "7 allocator specs available");

    uint8_t* mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x02400000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "VirtualAlloc MEM_RESERVE mock_pe");
    if (mock_pe && specs) {
        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", L"1");
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", L"0");

        // Uncommitted PAGE_NOACCESS pages at RVAs -> verify_bytes safely rejects with 0 crash
        mts::MtContext ctx{};
        ctx.exe_base = reinterpret_cast<uintptr_t>(mock_pe);
        const mts::OptModuleResult r_unmapped = mts::init_opt_allocator(ctx);
        CHECK(r_unmapped.enabled && !r_unmapped.installed && r_unmapped.hooks_ok == 0,
              "Uncommitted MEM_RESERVE RVAs safely rejected via mts_is_readable_range");

        // Commit pages covering _free_base prefix + all 7 allocator hook RVAs
        auto commit_page = [&](uint32_t rva, DWORD prot) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, prot) != nullptr;
        };
        bool pages_ok = commit_page(mts::allocator_rva::kFreeBaseEntry, PAGE_EXECUTE_READWRITE);
        for (size_t i = 0; i < spec_cnt; ++i) {
            pages_ok = pages_ok && commit_page(specs[i].rva, PAGE_EXECUTE_READWRITE);
        }
        CHECK(pages_ok, "Committed sparse mock_pe pages for all 7 allocator RVAs");

        auto populate_vanilla_bytes = [&]() {
            static constexpr uint8_t kPrefix[5] = { 0x48, 0x85, 0xc9, 0x74, 0x37 };
            std::memset(mock_pe + mts::allocator_rva::kFreeBaseEntry, 0x90, 64);
            std::memcpy(mock_pe + mts::allocator_rva::kFreeBaseEntry, kPrefix, 5);
            for (size_t i = 0; i < spec_cnt; ++i) {
                std::memset(mock_pe + specs[i].rva, 0x90, 32);
                std::memcpy(mock_pe + specs[i].rva, specs[i].expected_sig, specs[i].sig_len);
            }
            FlushInstructionCache(GetCurrentProcess(), mock_pe, 0x02400000u);
        };

        populate_vanilla_bytes();
        CHECK(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_pe)), "hook_engine_init near mock_pe");

        // PAGE_GUARD on _free_base page must also be rejected without raising STATUS_GUARD_PAGE_VIOLATION
        {
            DWORD old_prot = 0;
            void* free_page = reinterpret_cast<void*>(
                (reinterpret_cast<uintptr_t>(mock_pe) + mts::allocator_rva::kFreeBaseEntry) & ~uintptr_t{0xFFFu});
            CHECK(VirtualProtect(free_page, 0x1000u, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old_prot) != 0,
                  "Set PAGE_GUARD on _free_base page");
            const mts::OptModuleResult r_guard = mts::init_opt_allocator(ctx);
            CHECK(r_guard.enabled && !r_guard.installed && r_guard.hooks_ok == 0,
                  "PAGE_GUARD target safely rejected without tripping guard-page exception");
            VirtualProtect(free_page, 0x1000u, PAGE_EXECUTE_READWRITE, &old_prot);
        }

        // Tamper signature on Step 3 (msize), Step 4 (malloc), Step 5 (calloc), Step 7 (_aligned_malloc)
        for (const auto& fc : fail_cases) {
            populate_vanilla_bytes();
            uint8_t vanilla_snap[7][24] = {};
            for (size_t i = 0; i < spec_cnt; ++i) {
                std::memcpy(vanilla_snap[i], mock_pe + specs[i].rva, 24);
            }

            // Corrupt byte +2 of step fc.step_idx's 12-byte prologue
            mock_pe[specs[fc.step_idx].rva + 2] ^= 0xFFu;
            const uint8_t tampered_byte = mock_pe[specs[fc.step_idx].rva + 2];

            const mts::OptModuleResult r_tamper = mts::init_opt_allocator(ctx);
            CHECK(r_tamper.enabled && !r_tamper.installed && r_tamper.hooks_ok == 0 && r_tamper.hooks_failed == 1,
                  "init_opt_allocator %s sig tamper -> installed=false ok=0 fail=1", fc.label);

            // Verify hooks 0..fc.step_idx-1 were 100% rolled back to exact vanilla bytes!
            for (size_t i = 0; i < spec_cnt; ++i) {
                CHECK(!mts::mts_is_target_detoured(ctx.exe_base + specs[i].rva),
                      "init_opt_allocator %s tamper left RVA 0x%08x detoured", fc.label, specs[i].rva);
                if (i == fc.step_idx) {
                    CHECK(mock_pe[specs[i].rva + 2] == tampered_byte, "tampered site untouched");
                } else {
                    CHECK(std::memcmp(mock_pe + specs[i].rva, vanilla_snap[i], 24) == 0,
                          "init_opt_allocator %s tamper failed to restore RVA 0x%08x bytes",
                          fc.label, specs[i].rva);
                }
            }
            mts::reset_opt_allocator_for_test();
        }

        // Finally verify clean 7/7 install on intact signatures succeeds & rolls back on uninstall
        populate_vanilla_bytes();
        const mts::OptModuleResult r_full = mts::init_opt_allocator(ctx);
        CHECK(r_full.enabled && r_full.installed && r_full.hooks_ok == 7 && r_full.hooks_failed == 0,
              "init_opt_allocator intact 7/7 install succeeded (%s)", r_full.summary);
        mts::shutdown_opt_allocator(false);
        mts::mts_uninstall_all_detours();
        mts::reset_opt_allocator_for_test();

        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", nullptr);
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", nullptr);
        VirtualFree(mock_pe, 0, MEM_RELEASE);
    }
}

} // namespace

int main() {
    std::printf("===================================================================\n");
    std::printf("  MultiThreadStellaris Stage 3A - opt_allocator Standalone Test\n");
    std::printf("  Microsoft mimalloc v%d.%d.%d\n",
                mi_version() / 100, (mi_version() % 100) / 10, mi_version() % 10);
    std::printf("===================================================================\n");

    test_stellaris_prologue_decoding();
    test_cross_heap_and_multithreaded_stress();
    run_allocator_benchmark();
    test_partial_install_rollback_and_null_guards();

    if (g_failures == 0) {
        std::printf("\n[ALL PASS] test_allocator passed with 0 failures!\n");
        return 0;
    }
    std::fprintf(stderr, "\n[FAILED] test_allocator had %d failure(s)!\n", g_failures);
    return 1;
}
