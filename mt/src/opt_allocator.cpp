#include "opt_allocator.h"

#include <mimalloc.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <windows.h>

namespace mts {

namespace {

// ============================================================================
// Audited Stellaris v4.6.2 (9281) Hook Specification Table (7 targets)
// ============================================================================
// Ordered strictly consumers-first, then producers, then aligned pair.
// Format matches mt/verify_all.py Pattern A for automatic static verification.
constexpr AllocatorHookSpec kAllocatorHooks[] = {
    { "_free_base_nonnull", 0x02220ce1, {0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0xc1,0x33,0xd2,0x48,0x8b}, 12 },
    { "_realloc_base",      0x02223790, {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b}, 12 },
    { "_msize_base",        0x02217530, {0x48,0x83,0xec,0x28,0x48,0x85,0xc9,0x75,0x19,0xe8,0x6e,0x58}, 12 },
    { "_malloc_base",       0x02220dfc, {0x40,0x53,0x48,0x83,0xec,0x20,0x48,0x8b,0xd9,0x48,0x83,0xf9}, 12 },
    { "_calloc_base",       0x02220d1c, {0x40,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0xc2,0x48,0x8b,0xd9}, 12 },
    { "_aligned_free",      0x02209fa8, {0x48,0x83,0xec,0x28,0x48,0x85,0xc9,0x74,0x0d,0x48,0x83,0xe1}, 12 },
    { "_aligned_malloc",    0x02209fc4, {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x33,0xdb}, 12 },
};

// Exact 5-byte null-check fast-return prefix immediately preceding _free_base+5 (0x02220cdc):
//   0x02220cdc: 48 85 c9   test rcx, rcx
//   0x02220cdf: 74 37      je   0x02220d18 (ret)
constexpr uint8_t kFreeBaseNullPrefix[5] = { 0x48, 0x85, 0xc9, 0x74, 0x37 };

// MSVC UCRT _HEAP_MAXREQ = (size_t)-0x20 (verified in _malloc_base 0x02220e05,
// _calloc_base 0x02220d2f, _realloc_base 0x022237bb).
constexpr size_t kMsvcHeapMaxReq = static_cast<size_t>(-0x20);

// ============================================================================
// Function Pointer Types for Original Relocated Trampolines
// ============================================================================
using FnMallocBase      = void*  (__cdecl*)(size_t size);
using FnCallocBase      = void*  (__cdecl*)(size_t count, size_t size);
using FnReallocBase     = void*  (__cdecl*)(void* ptr, size_t new_size);
using FnFreeBaseNonNull = void   (__cdecl*)(void* ptr);
using FnMsizeBase       = size_t (__cdecl*)(void* ptr);
using FnAlignedMalloc   = void*  (__cdecl*)(size_t size, size_t alignment);
using FnAlignedFree     = void   (__cdecl*)(void* ptr);

static FnMallocBase      g_orig_malloc_base       = nullptr;
static FnCallocBase      g_orig_calloc_base       = nullptr;
static FnReallocBase     g_orig_realloc_base      = nullptr;
static FnFreeBaseNonNull g_orig_free_base_nonnull = nullptr;
static FnMsizeBase       g_orig_msize_base        = nullptr;
static FnAlignedMalloc   g_orig_aligned_malloc    = nullptr;
static FnAlignedFree     g_orig_aligned_free      = nullptr;

// Gate ensuring the 5 core UCRT hooks (_free_base+5, _realloc_base, _msize_base,
// _malloc_base, _calloc_base) ONLY switch to mimalloc when ALL 5 succeed atomically.
static std::atomic<bool> g_core_hooks_active{false};

// Gate ensuring _aligned_malloc and _aligned_free ONLY switch to direct mimalloc
// when BOTH hooks are installed as a verified atomic pair.
static std::atomic<bool> g_aligned_hooks_active{false};

static void clear_orig_trampolines() noexcept {
    g_orig_malloc_base       = nullptr;
    g_orig_calloc_base       = nullptr;
    g_orig_realloc_base      = nullptr;
    g_orig_free_base_nonnull = nullptr;
    g_orig_msize_base        = nullptr;
    g_orig_aligned_malloc    = nullptr;
    g_orig_aligned_free      = nullptr;
}

// Module state
static bool     g_enabled          = false;
static bool     g_installed        = false;
static bool     g_eager_commit     = false;
static bool     g_purge_decommits  = true;
static bool     g_low_mem_host     = false;
static uint32_t g_hooks_ok         = 0;
static uint32_t g_hooks_failed     = 0;
static long     g_purge_delay_ms   = 2000;
static long     g_arena_reserve_mb = 512;
static MtLogFn  g_log_fn           = nullptr;

static void alloc_logf(const char* fmt, ...) {
    if (!g_log_fn || !fmt) return;
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    g_log_fn("%s", line);
}

// ============================================================================
// Zero-Contention Cache-Line-Padded Per-Thread Telemetry Counters
// ============================================================================
// NEVER use global atomics on malloc/free hot paths — a single shared cache line
// with `lock add` across 8-16 cores would destroy Zen L3 / Infinity Fabric scaling.
// Each thread claims a private 128-byte (2 cache-line) slot in static .bss once.
constexpr uint32_t kMaxStatSlots = 128;

struct alignas(64) AllocThreadStats {
    uint64_t mi_allocs              = 0;
    uint64_t mi_callocs             = 0;
    uint64_t mi_reallocs            = 0;
    uint64_t fallback_reallocs      = 0;
    uint64_t mi_frees               = 0;
    uint64_t fallback_frees         = 0;
    uint64_t mi_msizes              = 0;
    uint64_t mi_aligned_allocs      = 0;
    uint64_t mi_aligned_frees       = 0;
    uint64_t fallback_aligned_frees = 0;
    uint64_t _pad[6]                = {}; // Exact 128B (2 cache lines), silences MSVC C4324
};
static_assert(sizeof(AllocThreadStats) == 128, "AllocThreadStats must span exact cache lines");

static AllocThreadStats      g_thread_stats[kMaxStatSlots] = {};
static std::atomic<uint32_t> g_next_stat_slot{0};
static thread_local AllocThreadStats* tl_stats = nullptr;

static __forceinline AllocThreadStats* get_thread_stats() noexcept {
    AllocThreadStats* s = tl_stats;
    if (s == nullptr) {
        const uint32_t idx = g_next_stat_slot.fetch_add(1, std::memory_order_relaxed) & (kMaxStatSlots - 1);
        s = &g_thread_stats[idx];
        tl_stats = s;
    }
    return s;
}

// ============================================================================
// Bulletproof Cross-Heap Detour Implementations
// ============================================================================
// Rules enforced on every path:
//   1. Never touch GetLastError() on fast paths.
//   2. On every consumer (free / realloc / _msize / _aligned_free), check
//      mi_is_in_heap_region(ptr) (O(1) lock-free arena/segment-map check):
//      - true  -> handle exclusively via mimalloc (NEVER pass to Win32 Heap*).
//      - false -> forward to original UCRT trampoline (handles pre-hook Win32
//                 allocations and external DLL pointers cleanly).
//   3. Preserve exact MSVC UCRT overflow (> -0x20), size==0, invalid alignment,
//      and OOM / _callnewh / std::bad_alloc semantics.

static void* __cdecl hk_malloc_base(size_t size) noexcept {
    if (!g_core_hooks_active.load(std::memory_order_acquire)) {
        return g_orig_malloc_base ? g_orig_malloc_base(size) : nullptr;
    }
    if (size > kMsvcHeapMaxReq) {
        return g_orig_malloc_base ? g_orig_malloc_base(size) : nullptr;
    }
    void* p = mi_malloc(size ? size : 1);
    if (p != nullptr) {
        ++get_thread_stats()->mi_allocs;
        return p;
    }
    // Genuine OOM: forward to original _malloc_base so stellaris.exe's own
    // _query_new_mode / _callnewh / errno = ENOMEM path executes cleanly.
    return g_orig_malloc_base ? g_orig_malloc_base(size) : nullptr;
}

static void* __cdecl hk_calloc_base(size_t count, size_t size) noexcept {
    if (!g_core_hooks_active.load(std::memory_order_acquire)) {
        return g_orig_calloc_base ? g_orig_calloc_base(count, size) : nullptr;
    }
    if (count != 0 && (kMsvcHeapMaxReq / count) < size) {
        return g_orig_calloc_base ? g_orig_calloc_base(count, size) : nullptr;
    }
    const size_t total = count * size;
    void* p = (total == 0) ? mi_zalloc(1) : mi_calloc(count, size);
    if (p != nullptr) {
        AllocThreadStats* st = get_thread_stats();
        ++st->mi_allocs;
        ++st->mi_callocs;
        return p;
    }
    return g_orig_calloc_base ? g_orig_calloc_base(count, size) : nullptr;
}

static void __cdecl hk_free_base_nonnull(void* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (!g_core_hooks_active.load(std::memory_order_acquire)) {
        if (mi_is_in_heap_region(ptr)) {
            mi_free(ptr);
            ++get_thread_stats()->mi_frees;
            return;
        }
        if (g_orig_free_base_nonnull) {
            g_orig_free_base_nonnull(ptr);
        }
        return;
    }
    if (mi_is_in_heap_region(ptr)) {
        mi_free(ptr);
        ++get_thread_stats()->mi_frees;
        return;
    }
    ++get_thread_stats()->fallback_frees;
    if (g_orig_free_base_nonnull) {
        g_orig_free_base_nonnull(ptr);
    }
}

static void* __cdecl hk_realloc_base(void* ptr, size_t new_size) noexcept {
    if (!g_core_hooks_active.load(std::memory_order_acquire)) {
        if (ptr != nullptr && mi_is_in_heap_region(ptr)) {
            if (new_size == 0) {
                mi_free(ptr);
                ++get_thread_stats()->mi_frees;
                return nullptr;
            }
            if (new_size > kMsvcHeapMaxReq) {
                return g_orig_realloc_base ? g_orig_realloc_base(ptr, new_size) : nullptr;
            }
            void* p = mi_realloc(ptr, new_size);
            if (p != nullptr) {
                ++get_thread_stats()->mi_reallocs;
            }
            return p;
        }
        if (g_orig_realloc_base) {
            return g_orig_realloc_base(ptr, new_size);
        }
        if (ptr == nullptr && g_orig_malloc_base) {
            return g_orig_malloc_base(new_size);
        }
        return nullptr;
    }
    if (ptr == nullptr) {
        return hk_malloc_base(new_size);
    }
    if (new_size == 0) {
        if (mi_is_in_heap_region(ptr)) {
            mi_free(ptr);
            ++get_thread_stats()->mi_frees;
            return nullptr;
        }
        ++get_thread_stats()->fallback_frees;
        if (g_orig_free_base_nonnull) {
            g_orig_free_base_nonnull(ptr);
        }
        return nullptr;
    }
    if (new_size > kMsvcHeapMaxReq) {
        // MSVC _realloc_base checks > -0x20 BEFORE touching ptr; sets errno=ENOMEM,
        // leaves ptr intact, returns nullptr.
        return g_orig_realloc_base ? g_orig_realloc_base(ptr, new_size) : nullptr;
    }
    if (mi_is_in_heap_region(ptr)) {
        void* p = mi_realloc(ptr, new_size);
        if (p != nullptr) {
            ++get_thread_stats()->mi_reallocs;
            return p;
        }
        // OOM on mimalloc block: leave original ptr valid & untouched, return nullptr.
        // NEVER forward a mimalloc ptr to Win32 HeapReAlloc.
        return nullptr;
    }
    ++get_thread_stats()->fallback_reallocs;
    return g_orig_realloc_base ? g_orig_realloc_base(ptr, new_size) : nullptr;
}

static size_t __cdecl hk_msize_base(void* ptr) noexcept {
    if (!g_core_hooks_active.load(std::memory_order_acquire)) {
        if (ptr != nullptr && mi_is_in_heap_region(ptr)) {
            return mi_usable_size(ptr);
        }
        return g_orig_msize_base ? g_orig_msize_base(ptr) : static_cast<size_t>(-1);
    }
    if (ptr == nullptr) {
        return g_orig_msize_base ? g_orig_msize_base(nullptr) : static_cast<size_t>(-1);
    }
    if (mi_is_in_heap_region(ptr)) {
        ++get_thread_stats()->mi_msizes;
        return mi_usable_size(ptr);
    }
    return g_orig_msize_base ? g_orig_msize_base(ptr) : static_cast<size_t>(-1);
}

static void* __cdecl hk_aligned_malloc(size_t size, size_t alignment) noexcept {
    if (!g_core_hooks_active.load(std::memory_order_acquire) ||
        !g_aligned_hooks_active.load(std::memory_order_acquire)) {
        return g_orig_aligned_malloc ? g_orig_aligned_malloc(size, alignment) : nullptr;
    }
    // Validate alignment identically to MSVC _aligned_malloc (0x02209fd0..0x02209fdc):
    // must be non-zero power of 2; invalid alignment forwards to orig (sets EINVAL + invalid_param).
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
        return g_orig_aligned_malloc ? g_orig_aligned_malloc(size, alignment) : nullptr;
    }
    const size_t eff_align = (alignment < sizeof(void*)) ? sizeof(void*) : alignment;
    if (size > kMsvcHeapMaxReq - eff_align) {
        return g_orig_aligned_malloc ? g_orig_aligned_malloc(size, alignment) : nullptr;
    }
    void* p = mi_malloc_aligned(size ? size : 1, eff_align);
    if (p != nullptr) {
        AllocThreadStats* st = get_thread_stats();
        ++st->mi_allocs;
        ++st->mi_aligned_allocs;
        return p;
    }
    // On valid-argument OOM, return nullptr (do NOT call orig__aligned_malloc, which
    // would call hooked malloc and embed a [ptr-8] header incompatible with hk_aligned_free).
    return nullptr;
}

static void __cdecl hk_aligned_free(void* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if ((g_aligned_hooks_active.load(std::memory_order_acquire) || mi_is_in_heap_region(ptr)) &&
        mi_is_in_heap_region(ptr)) {
        mi_free(ptr);
        AllocThreadStats* st = get_thread_stats();
        ++st->mi_frees;
        ++st->mi_aligned_frees;
        return;
    }
    ++get_thread_stats()->fallback_aligned_frees;
    if (g_orig_aligned_free) {
        g_orig_aligned_free(ptr);
    }
}

// ============================================================================
// Mimalloc Commit-Safe & AMD 3D V-Cache Initialization & Warmup (Issue #11)
// ============================================================================
static bool configure_and_warmup_mimalloc(int purge_delay_ms) {
    g_low_mem_host    = mts_is_low_memory_host();
    g_eager_commit    = mts_env_bool(L"MTS_ALLOC_EAGER_COMMIT", false);
    g_purge_decommits = mts_env_bool(L"MTS_ALLOC_PURGE_DECOMMITS", true);
    g_purge_delay_ms  = static_cast<long>(purge_delay_ms);

    const int default_arena_mb = g_low_mem_host ? 256 : 512;
    int arena_mb = mts_env_int(L"MTS_ALLOC_ARENA_RESERVE_MB", default_arena_mb);
    if (arena_mb < 64)   arena_mb = 64;
    if (arena_mb > 2048) arena_mb = 2048;
    g_arena_reserve_mb = static_cast<long>(arena_mb);

    // Silence any stdout/stderr chatter from mimalloc inside the game process
    mi_option_set(mi_option_show_errors, 0);
    mi_option_set(mi_option_show_stats, 0);
    mi_option_set(mi_option_verbose, 0);

    // Commit-safe L3-preserving tuning (fixes GitHub Issue #11 +4.3..5.8 GB untouched MEM_COMMIT):
    //   - mimalloc v2.2.7 uses 32 MiB segments per thread (unlike v1's 4 MiB). Setting
    //     eager_commit=1 across 135+ game/helper/mod-loader threads pre-commits 4..8+ GB of
    //     untouched MEM_COMMIT pages while WorkingSet stays ~4.4 GB, triggering Windows Event 2004
    //     (0xE0D11001) on 16 GB RAM + 40-mod setups.
    //   - eager_commit = 0 (default): demand-commits 64 KiB pages inside 32 MiB segments only when
    //     actually touched, keeping hot thread-local pages resident while avoiding multi-GB ghost commit.
    //   - purge_decommits = 1 (default): use MEM_DECOMMIT instead of MEM_RESET so multi-GB transient
    //     PhysFS/DDS mod-loading allocations release Windows Commit Charge back to the OS after load.
    //   - abandoned_page_purge = 1: purge unused pages inside segments left behind by short-lived
    //     mod-loading / asset worker threads when they exit.
    //   - arena_purge_mult = 1: apply purge_delay_ms directly (not 10x = 20,000 ms) to arenas.
    mi_option_set(mi_option_eager_commit, g_eager_commit ? 1 : 0);
    mi_option_set(mi_option_arena_eager_commit, 0);
    mi_option_set(mi_option_eager_commit_delay, 1);
    mi_option_set(mi_option_purge_delay, g_purge_delay_ms);
    mi_option_set(mi_option_arena_purge_mult, 1);
    mi_option_set(mi_option_purge_decommits, g_purge_decommits ? 1 : 0);
    mi_option_set(mi_option_abandoned_page_purge, 1);
    mi_option_set(mi_option_arena_reserve, g_arena_reserve_mb * 1024L); // in KiB
    mi_option_set(mi_option_allow_large_os_pages, 0);
    mi_option_set(mi_option_destroy_on_exit, 0);

    // Force OS/arena initialization BEFORE installing any CRT hooks so no OS setup
    // executes inside a hooked allocation path.
    mi_process_init();

    void* probe_ptr = mi_malloc(64);
    if (!probe_ptr) {
        alloc_logf("ALLOCATOR ERROR: mimalloc warmup mi_malloc(64) returned nullptr");
        return false;
    }
    const bool in_region = mi_is_in_heap_region(probe_ptr);
    mi_free(probe_ptr);
    if (!in_region) {
        alloc_logf("ALLOCATOR ERROR: mi_is_in_heap_region(warmup_ptr) returned false");
        return false;
    }
    return true;
}

static bool verify_bytes(uintptr_t addr, const uint8_t* expected, size_t len) noexcept {
    if (!addr || !expected || len == 0) return false;
    if (!mts_is_readable_range(addr, len)) return false;
    return std::memcmp(reinterpret_cast<const void*>(addr), expected, len) == 0;
}

} // namespace

const AllocatorHookSpec* get_stellaris_allocator_hook_specs(size_t* out_count) {
    if (out_count) {
        *out_count = _countof(kAllocatorHooks);
    }
    return kAllocatorHooks;
}

AllocatorStatsSnapshot get_opt_allocator_stats() {
    AllocatorStatsSnapshot snap{};
    snap.enabled          = g_enabled;
    snap.installed        = g_installed;
    snap.eager_commit     = g_eager_commit;
    snap.purge_decommits  = g_purge_decommits;
    snap.low_mem_host     = g_low_mem_host;
    snap.hooks_installed  = g_hooks_ok;
    snap.hooks_failed     = g_hooks_failed;
    snap.mimalloc_version = mi_version();
    snap.purge_delay_ms   = g_purge_delay_ms;
    snap.arena_reserve_mb = g_arena_reserve_mb;

    for (uint32_t i = 0; i < kMaxStatSlots; ++i) {
        const AllocThreadStats& s = g_thread_stats[i];
        snap.mi_allocs              += s.mi_allocs;
        snap.mi_callocs             += s.mi_callocs;
        snap.mi_reallocs            += s.mi_reallocs;
        snap.fallback_reallocs      += s.fallback_reallocs;
        snap.mi_frees               += s.mi_frees;
        snap.fallback_frees         += s.fallback_frees;
        snap.mi_msizes              += s.mi_msizes;
        snap.mi_aligned_allocs      += s.mi_aligned_allocs;
        snap.mi_aligned_frees       += s.mi_aligned_frees;
        snap.fallback_aligned_frees += s.fallback_aligned_frees;
    }
    return snap;
}

OptModuleResult init_opt_allocator(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "allocator";

    g_log_fn       = ctx.log_fn;
    const bool low_mem_explicit = mts_is_low_mem_mode_explicit();
    const bool force_in_low_mem = mts_env_bool(L"MTS_ALLOC_FORCE_IN_LOW_MEM", false);
    g_enabled      = mts_env_bool(L"MTS_OPT_ALLOCATOR", false) && (!low_mem_explicit || force_in_low_mem);
    g_installed    = false;
    g_hooks_ok     = 0;
    g_hooks_failed = 0;
    g_core_hooks_active.store(false, std::memory_order_release);
    g_aligned_hooks_active.store(false, std::memory_order_release);
    clear_orig_trampolines();

    if (!g_enabled) {
        res.enabled   = false;
        res.installed = false;
        if (low_mem_explicit && mts_env_bool(L"MTS_OPT_ALLOCATOR", false)) {
            std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_LOW_MEM_MODE=1)");
        } else {
            std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_ALLOCATOR=0)");
        }
        return res;
    }

    res.enabled = true;

    if (!ctx.exe_base) {
        res.hooks_failed = static_cast<uint32_t>(_countof(kAllocatorHooks));
        g_hooks_failed   = res.hooks_failed;
        std::snprintf(res.summary, sizeof(res.summary), "failed: exe_base is null");
        return res;
    }

    const int default_purge_ms = mts_is_low_memory_host() ? 500 : 2000;
    const int purge_delay_ms   = mts_env_int(L"MTS_ALLOC_PURGE_DELAY", default_purge_ms);
    if (!configure_and_warmup_mimalloc(purge_delay_ms)) {
        res.hooks_failed = static_cast<uint32_t>(_countof(kAllocatorHooks));
        g_hooks_failed   = res.hooks_failed;
        std::snprintf(res.summary, sizeof(res.summary), "failed: mimalloc init/warmup failed");
        return res;
    }

    // Step 1: Verify _free_base's 5B null-check prefix BEFORE patching any byte.
    const uintptr_t base = ctx.exe_base;
    if (!verify_bytes(base + allocator_rva::kFreeBaseEntry, kFreeBaseNullPrefix, sizeof(kFreeBaseNullPrefix))) {
        alloc_logf("ALLOCATOR ABORT: _free_base null-check prefix mismatch at RVA 0x%08x",
                   allocator_rva::kFreeBaseEntry);
        res.hooks_failed = 1;
        g_hooks_failed   = 1;
        std::snprintf(res.summary, sizeof(res.summary), "aborted: _free_base prefix signature mismatch");
        return res;
    }

    auto install_spec = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const auto& h = kAllocatorHooks[idx];
        if (!verify_bytes(base + h.rva, h.expected_sig, h.sig_len)) {
            alloc_logf("ALLOCATOR ABORT: prologue signature mismatch for %s at RVA 0x%08x", h.name, h.rva);
            return false;
        }
        return mts_install_detour(h.name, base + h.rva, detour_fn, out_orig, h.expected_sig, h.sig_len);
    };

    // Step 2: Atomic transaction for all 5 core UCRT hooks (consumers first, then producers).
    // g_core_hooks_active stays FALSE during installation; if ANY of the 5 fails, roll back
    // core_tx immediately, zero g_orig_*, and restore .text to 100% vanilla state.
    const HookTxMark core_tx = mts_hook_tx_begin();
    const bool ok_free    = install_spec(0, reinterpret_cast<void*>(&hk_free_base_nonnull),
                                         reinterpret_cast<void**>(&g_orig_free_base_nonnull));
    const bool ok_realloc = ok_free && install_spec(1, reinterpret_cast<void*>(&hk_realloc_base),
                                                    reinterpret_cast<void**>(&g_orig_realloc_base));
    const bool ok_msize   = ok_realloc && install_spec(2, reinterpret_cast<void*>(&hk_msize_base),
                                                       reinterpret_cast<void**>(&g_orig_msize_base));
    const bool ok_malloc  = ok_msize && install_spec(3, reinterpret_cast<void*>(&hk_malloc_base),
                                                     reinterpret_cast<void**>(&g_orig_malloc_base));
    const bool ok_calloc  = ok_malloc && install_spec(4, reinterpret_cast<void*>(&hk_calloc_base),
                                                      reinterpret_cast<void**>(&g_orig_calloc_base));

    if (!ok_free || !ok_realloc || !ok_msize || !ok_malloc || !ok_calloc) {
        mts_hook_tx_rollback(core_tx);
        clear_orig_trampolines();
        g_hooks_ok       = 0;
        g_hooks_failed   = 1;
        res.hooks_ok     = 0;
        res.hooks_failed = 1;
        res.installed    = false;
        const char* failed_name =
            !ok_free ? kAllocatorHooks[0].name :
            (!ok_realloc ? kAllocatorHooks[1].name :
            (!ok_msize ? kAllocatorHooks[2].name :
            (!ok_malloc ? kAllocatorHooks[3].name : kAllocatorHooks[4].name)));
        alloc_logf("ALLOCATOR ABORT: core hook %s failed; rolled back all core detours to vanilla", failed_name);
        std::snprintf(res.summary, sizeof(res.summary), "aborted: %s failed (rolled back to vanilla)", failed_name);
        return res;
    }

    // Step 3: Atomic transaction for aligned pair (_aligned_free + _aligned_malloc).
    // Enforce strict 7/7 all-or-nothing contract: if either aligned hook fails, roll back BOTH
    // aligned_tx and core_tx so zero partial allocator hooks remain in .text.
    const HookTxMark aligned_tx = mts_hook_tx_begin();
    const bool ok_afree   = install_spec(5, reinterpret_cast<void*>(&hk_aligned_free),
                                         reinterpret_cast<void**>(&g_orig_aligned_free));
    const bool ok_amalloc = ok_afree && install_spec(6, reinterpret_cast<void*>(&hk_aligned_malloc),
                                                     reinterpret_cast<void**>(&g_orig_aligned_malloc));

    if (!ok_afree || !ok_amalloc) {
        mts_hook_tx_rollback(aligned_tx);
        mts_hook_tx_rollback(core_tx);
        clear_orig_trampolines();
        g_hooks_ok       = 0;
        g_hooks_failed   = 1;
        res.hooks_ok     = 0;
        res.hooks_failed = 1;
        res.installed    = false;
        const char* failed_name = !ok_afree ? kAllocatorHooks[5].name : kAllocatorHooks[6].name;
        alloc_logf("ALLOCATOR ABORT: aligned hook %s failed; rolled back all 7 allocator detours to vanilla",
                   failed_name);
        std::snprintf(res.summary, sizeof(res.summary), "aborted: %s failed (rolled back to vanilla)", failed_name);
        return res;
    }

    g_core_hooks_active.store(true, std::memory_order_release);
    g_aligned_hooks_active.store(true, std::memory_order_release);

    g_hooks_ok     = 7u;
    g_hooks_failed = 0u;
    g_installed    = true;

    res.hooks_ok     = g_hooks_ok;
    res.hooks_failed = g_hooks_failed;
    res.installed    = g_installed;

    std::snprintf(res.summary, sizeof(res.summary),
                  "mimalloc v%d.%d.%d eager_commit=%d purge_delay=%ldms purge_decommits=%d arena=%ldMB low_mem=%d hooks=%u/7 aligned=direct",
                  mi_version() / 100, (mi_version() % 100) / 10, mi_version() % 10,
                  g_eager_commit ? 1 : 0, g_purge_delay_ms, g_purge_decommits ? 1 : 0,
                  g_arena_reserve_mb, g_low_mem_host ? 1 : 0,
                  g_hooks_ok);

    alloc_logf("ALLOCATOR READY: %s", res.summary);
    return res;
}

void opt_allocator_force_purge() noexcept {
    if (!g_installed) return;
    mi_collect(true);
}

void shutdown_opt_allocator(bool process_terminating) {
    if (!g_enabled) return;

    const AllocatorStatsSnapshot st = get_opt_allocator_stats();
    alloc_logf("ALLOCATOR SHUTDOWN (terminating=%d): mi_allocs=%llu mi_frees=%llu fallback_frees=%llu "
               "mi_callocs=%llu mi_reallocs=%llu fallback_reallocs=%llu mi_msizes=%llu "
               "mi_aligned_allocs=%llu mi_aligned_frees=%llu fallback_aligned_frees=%llu",
               process_terminating ? 1 : 0,
               static_cast<unsigned long long>(st.mi_allocs),
               static_cast<unsigned long long>(st.mi_frees),
               static_cast<unsigned long long>(st.fallback_frees),
               static_cast<unsigned long long>(st.mi_callocs),
               static_cast<unsigned long long>(st.mi_reallocs),
               static_cast<unsigned long long>(st.fallback_reallocs),
               static_cast<unsigned long long>(st.mi_msizes),
               static_cast<unsigned long long>(st.mi_aligned_allocs),
               static_cast<unsigned long long>(st.mi_aligned_frees),
               static_cast<unsigned long long>(st.fallback_aligned_frees));

    g_core_hooks_active.store(false, std::memory_order_release);
    g_aligned_hooks_active.store(false, std::memory_order_release);
    g_installed = false;

    if (process_terminating) {
        // Prevent mimalloc's atexit(_mi_auto_process_done) from calling FlsFree or tearing down
        // arenas before stellaris.exe / other DLLs finish running late static destructors.
        // See mimalloc src/init.c:713 (`if (_mi_option_get_fast(mi_option_destroy_on_exit) > 1) return;`).
        mi_option_set(mi_option_destroy_on_exit, 2);
    }
}

void append_opt_allocator_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    const AllocatorStatsSnapshot st = get_opt_allocator_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_installed\": %u, "
        "\"hooks_failed\": %u, "
        "\"mimalloc_version\": %d, "
        "\"eager_commit\": %s, "
        "\"purge_decommits\": %s, "
        "\"low_mem_host\": %s, "
        "\"arena_reserve_mb\": %ld, "
        "\"purge_delay_ms\": %ld, "
        "\"mi_allocs\": %llu, "
        "\"mi_frees\": %llu, "
        "\"fallback_frees\": %llu, "
        "\"mi_aligned_allocs\": %llu, "
        "\"mi_aligned_frees\": %llu, "
        "\"fallback_aligned_frees\": %llu, "
        "\"mi_callocs\": %llu, "
        "\"mi_reallocs\": %llu, "
        "\"fallback_reallocs\": %llu, "
        "\"mi_msizes\": %llu"
        "}",
        st.installed ? "true" : "false",
        st.hooks_installed,
        st.hooks_failed,
        st.mimalloc_version,
        st.eager_commit ? "true" : "false",
        st.purge_decommits ? "true" : "false",
        st.low_mem_host ? "true" : "false",
        st.arena_reserve_mb,
        st.purge_delay_ms,
        static_cast<unsigned long long>(st.mi_allocs),
        static_cast<unsigned long long>(st.mi_frees),
        static_cast<unsigned long long>(st.fallback_frees),
        static_cast<unsigned long long>(st.mi_aligned_allocs),
        static_cast<unsigned long long>(st.mi_aligned_frees),
        static_cast<unsigned long long>(st.fallback_aligned_frees),
        static_cast<unsigned long long>(st.mi_callocs),
        static_cast<unsigned long long>(st.mi_reallocs),
        static_cast<unsigned long long>(st.fallback_reallocs),
        static_cast<unsigned long long>(st.mi_msizes));
}

// ============================================================================
// Standalone Test Entry Points (exercising the real detours & hook engine)
// ============================================================================
void reset_opt_allocator_for_test() {
    g_core_hooks_active.store(false, std::memory_order_release);
    g_aligned_hooks_active.store(false, std::memory_order_release);
    clear_orig_trampolines();
    g_enabled                = false;
    g_installed              = false;
    g_hooks_ok               = 0;
    g_hooks_failed           = 0;
    for (uint32_t i = 0; i < kMaxStatSlots; ++i) {
        g_thread_stats[i] = AllocThreadStats{};
    }
}

OptModuleResult init_opt_allocator_for_test(const AllocatorCustomTargets& targets,
                                            int purge_delay_ms,
                                            MtLogFn log_fn) {
    OptModuleResult res{};
    res.name = "allocator_test";
    g_log_fn = log_fn;
    g_enabled = true;
    res.enabled = true;
    g_installed = false;
    g_hooks_ok = 0;
    g_hooks_failed = 0;
    g_core_hooks_active.store(false, std::memory_order_release);
    g_aligned_hooks_active.store(false, std::memory_order_release);
    clear_orig_trampolines();

    if (!configure_and_warmup_mimalloc(purge_delay_ms)) {
        res.hooks_failed = 7;
        g_hooks_failed   = 7;
        std::snprintf(res.summary, sizeof(res.summary), "mimalloc warmup failed");
        return res;
    }

    auto install = [](const char* name, uintptr_t target, void* detour, void** orig) -> bool {
        if (!target) return false;
        return mts_install_detour(name, target, detour, orig, nullptr, 0);
    };

    const HookTxMark core_tx = mts_hook_tx_begin();
    const bool ok_free    = install("test_free_base_nonnull", targets.free_base_nonnull,
                                    reinterpret_cast<void*>(&hk_free_base_nonnull),
                                    reinterpret_cast<void**>(&g_orig_free_base_nonnull));
    const bool ok_realloc = ok_free && install("test_realloc_base", targets.realloc_base,
                                               reinterpret_cast<void*>(&hk_realloc_base),
                                               reinterpret_cast<void**>(&g_orig_realloc_base));
    const bool ok_msize   = ok_realloc && install("test_msize_base", targets.msize_base,
                                                  reinterpret_cast<void*>(&hk_msize_base),
                                                  reinterpret_cast<void**>(&g_orig_msize_base));
    const bool ok_malloc  = ok_msize && install("test_malloc_base", targets.malloc_base,
                                                reinterpret_cast<void*>(&hk_malloc_base),
                                                reinterpret_cast<void**>(&g_orig_malloc_base));
    const bool ok_calloc  = ok_malloc && install("test_calloc_base", targets.calloc_base,
                                                 reinterpret_cast<void*>(&hk_calloc_base),
                                                 reinterpret_cast<void**>(&g_orig_calloc_base));

    if (!ok_free || !ok_realloc || !ok_msize || !ok_malloc || !ok_calloc) {
        mts_hook_tx_rollback(core_tx);
        clear_orig_trampolines();
        g_hooks_ok       = 0;
        g_hooks_failed   = 1;
        res.hooks_ok     = 0;
        res.hooks_failed = 1;
        res.installed    = false;
        std::snprintf(res.summary, sizeof(res.summary), "aborted: test core hook failed (rolled back)");
        return res;
    }

    const HookTxMark aligned_tx = mts_hook_tx_begin();
    const bool ok_af = install("test_aligned_free", targets.aligned_free,
                               reinterpret_cast<void*>(&hk_aligned_free),
                               reinterpret_cast<void**>(&g_orig_aligned_free));
    const bool ok_am = ok_af && install("test_aligned_malloc", targets.aligned_malloc,
                                        reinterpret_cast<void*>(&hk_aligned_malloc),
                                        reinterpret_cast<void**>(&g_orig_aligned_malloc));
    if (!ok_af || !ok_am) {
        mts_hook_tx_rollback(aligned_tx);
        mts_hook_tx_rollback(core_tx);
        clear_orig_trampolines();
        g_hooks_ok       = 0;
        g_hooks_failed   = 1;
        res.hooks_ok     = 0;
        res.hooks_failed = 1;
        res.installed    = false;
        std::snprintf(res.summary, sizeof(res.summary), "aborted: test aligned hook failed (rolled back)");
        return res;
    }

    g_core_hooks_active.store(true, std::memory_order_release);
    g_aligned_hooks_active.store(true, std::memory_order_release);

    g_hooks_ok       = 7u;
    g_hooks_failed   = 0u;
    g_installed      = true;
    res.hooks_ok     = g_hooks_ok;
    res.hooks_failed = g_hooks_failed;
    res.installed    = g_installed;
    std::snprintf(res.summary, sizeof(res.summary), "test_hooks=7 failed=0");
    return res;
}

} // namespace mts
