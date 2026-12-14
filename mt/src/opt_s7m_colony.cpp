#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7m_colony.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <limits>
#include <new>
#include <vector>

namespace mts {
namespace s7m {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 / 9281, 0x6b12a621)
// ============================================================================
// All 7 sites are verified top-level .pdata BeginAddress entries with clean
// >=5B branch-free stolen prologues and zero overlap with all Stage 3A-7A hooks.
constexpr uint8_t kSigColonyMgrMonthly[12]    = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57 };
constexpr uint8_t kSigColonyMonthlySerial[12] = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48 };
constexpr uint8_t kSigColonyMigration[12]     = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57 };
constexpr uint8_t kSigColonyPopGrowth[12]     = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89 };
constexpr uint8_t kSigColonyPopAssembly[12]   = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89 };
constexpr uint8_t kSigColonyPopDecline[12]    = { 0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41 };
constexpr uint8_t kSigCalcPopEthicWeights[12] = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89 };

constexpr S7ColonyVerifyEntry kS7ColonyVerifyTable[] = {
    { "S7M5a_ColonyMgrMonthly",    colony_rva::kColonyMgrMonthly,    kSigColonyMgrMonthly,    sizeof(kSigColonyMgrMonthly),    false },
    { "S7M5b_ColonyMonthlySerial", colony_rva::kColonyMonthlySerial, kSigColonyMonthlySerial, sizeof(kSigColonyMonthlySerial), false },
    { "S7M5c_ColonyMigration",     colony_rva::kColonyMigration,     kSigColonyMigration,     sizeof(kSigColonyMigration),     false },
    { "S7M5d_ColonyPopGrowth",     colony_rva::kColonyPopGrowth,     kSigColonyPopGrowth,     sizeof(kSigColonyPopGrowth),     false },
    { "S7M5e_ColonyPopAssembly",   colony_rva::kColonyPopAssembly,   kSigColonyPopAssembly,   sizeof(kSigColonyPopAssembly),   false },
    { "S7M5f_ColonyPopDecline",    colony_rva::kColonyPopDecline,    kSigColonyPopDecline,    sizeof(kSigColonyPopDecline),    false },
    { "S7M5g_CalcPopEthicWeights", colony_rva::kCalcPopEthicWeights, kSigCalcPopEthicWeights, sizeof(kSigCalcPopEthicWeights), false },
};

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using ColonyMgrMonthlyFn     = S7ColonyTestEnv::ColonyMgrMonthlyFn;
using ColonyMonthlySerialFn  = S7ColonyTestEnv::ColonyMonthlySerialFn;
using ColonyMigrationFn      = S7ColonyTestEnv::ColonyMigrationFn;
using ColonyPopDemoFn        = S7ColonyTestEnv::ColonyPopDemoFn;
using CalcPopEthicWeightsFn  = S7ColonyTestEnv::CalcPopEthicWeightsFn;
using GetPgOwnerCountryFn    = S7ColonyTestEnv::GetPgOwnerCountryFn;
using EthicCalcPopAttrFn     = S7ColonyTestEnv::EthicCalcPopAttrFn;
using EthicCalcCountryAttrFn = S7ColonyTestEnv::EthicCalcCountryAttrFn;
using EthicApplyPopModsFn    = S7ColonyTestEnv::EthicApplyPopModsFn;
using PdxArrayI64PushBackFn  = S7ColonyTestEnv::PdxArrayI64PushBackFn;
using PlanetGetCoordObjFn    = S7ColonyTestEnv::PlanetGetCoordObjFn;
using GlobalRngDrawFn        = S7ColonyTestEnv::GlobalRngDrawFn;
using DebugTrackerGetterFn   = uint8_t* (__fastcall*)();
using DebugTrackerTlsSlotFn  = void*    (__fastcall*)(void* tracker);

using VtIsValidFn            = uint8_t  (__fastcall*)(const void* obj);
using PlanetGetHandleSretFn  = uint32_t*(__fastcall*)(void* planet, uint32_t* out_handle);
using PlanetGetLeaderObjFn   = const uint8_t* (__fastcall*)(void* planet);

// Exact 16-byte NativeOpinionCache read via PE TLS + 0x10628
struct S7NativeOpinionCache {
    uint32_t dim;
    uint32_t pad;
    int32_t* matrix;
};
static_assert(sizeof(S7NativeOpinionCache) == 16, "S7NativeOpinionCache must be 16 bytes");

struct PdxInt64ArrayRaw {
    void*    vtable;
    int64_t* data;
    int32_t  capacity;
    int32_t  size;
};
static_assert(sizeof(PdxInt64ArrayRaw) == 24, "CPdxArray<int64_t> must be 24 bytes");

// ============================================================================
// 64-Bit Mixing & Hashing Helpers
// ============================================================================
inline uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

inline uint64_t hash_combine64(uint64_t seed, uint64_t val) noexcept {
    return splitmix64(seed ^ (val + 0x9E3779B97F4A7C15ULL + (seed << 6) + (seed >> 2)));
}

inline uint32_t count_bits64(uint64_t v) noexcept {
    uint32_t c = 0;
    while (v) {
        v &= (v - 1u);
        ++c;
    }
    return c;
}

uint64_t parse_verify_limit_str(const wchar_t* s) noexcept {
    if (!s || !*s) return 0u;
    while (*s == L' ' || *s == L'\t') ++s;
    if (_wcsicmp(s, L"false") == 0 || _wcsicmp(s, L"no") == 0 || _wcsicmp(s, L"off") == 0 || std::wcscmp(s, L"0") == 0) {
        return 0u;
    }
    if (_wcsicmp(s, L"true") == 0 || _wcsicmp(s, L"yes") == 0 || _wcsicmp(s, L"on") == 0 || std::wcscmp(s, L"1") == 0) {
        return (std::numeric_limits<uint64_t>::max)();
    }
    wchar_t* endp = nullptr;
    const unsigned long long v = std::wcstoull(s, &endp, 10);
    return static_cast<uint64_t>(v);
}

// ============================================================================
// Zero-Contention Per-Thread Sharded Telemetry (ZERO LOCK XADD on hot paths)
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S7ColonyThreadStats {
    uint64_t monthly_batches                 = 0;
    uint64_t stage1_parallel_batches         = 0;
    uint64_t stage1_colonies_inspected       = 0;
    uint64_t stage1_ethic_prewarmed          = 0;
    uint64_t stage2_colonies_committed       = 0;
    uint64_t stage2_occ_valid_colonies       = 0;
    uint64_t stage2_occ_invalidated_colonies = 0;

    uint64_t ethic_calls                     = 0;
    uint64_t ethic_cache_hits                = 0;
    uint64_t ethic_cache_misses              = 0;
    uint64_t ethic_occ_invalidations         = 0;
    uint64_t ethic_fast_evals                = 0;
    uint64_t ethic_fallbacks                 = 0;

    uint64_t migration_fast_skips            = 0;
    uint64_t migration_active_runs           = 0;
    uint64_t growth_fast_skips               = 0;
    uint64_t growth_active_runs              = 0;
    uint64_t assembly_fast_skips             = 0;
    uint64_t assembly_active_runs            = 0;
    uint64_t decline_fast_skips              = 0;
    uint64_t decline_active_runs             = 0;
};
#pragma warning(pop)

constexpr size_t kMaxS7ColonyStatThreads = 256u;
S7ColonyThreadStats   g_tls_stats[kMaxS7ColonyStatThreads]{};
std::atomic<uint32_t> g_tls_stats_count{0};

inline S7ColonyThreadStats* get_tls_stats() noexcept {
    static thread_local S7ColonyThreadStats* t_slot = nullptr;
    if (!t_slot) {
        const uint32_t idx = g_tls_stats_count.fetch_add(1u, std::memory_order_relaxed);
        t_slot = &g_tls_stats[idx < kMaxS7ColonyStatThreads ? idx : (kMaxS7ColonyStatThreads - 1u)];
    }
    return t_slot;
}

// ============================================================================
// Persistent Lazy-Started CreateThread Dynamic Work-Stealing Pool
// ============================================================================
class S7mColonyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 16u ? 16u : total_threads);
        affinity_mask_ = affinity_mask;
        is_amd_        = is_amd;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    bool try_acquire_dispatch() noexcept {
        bool expected = false;
        return dispatch_busy_.compare_exchange_strong(
            expected, true, std::memory_order_acquire, std::memory_order_relaxed);
    }

    void release_dispatch() noexcept {
        dispatch_busy_.store(false, std::memory_order_release);
    }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{ this, i + 1u };
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 0, &S7mColonyWorkerPool::thread_proc, arg, 0, nullptr);
                if (!h) {
                    delete arg;
                    break;
                }
                if (affinity_mask_ != 0) {
                    SetThreadAffinityMask(h, static_cast<DWORD_PTR>(affinity_mask_));
                }
                workers_.push_back(h);
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&lock_);
    }

    void run_parallel_locked(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
        if (max_workers <= 1u || total_threads_ <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        ensure_started();
        const uint32_t n = (active_total_ < max_workers) ? active_total_ : max_workers;
        if (n <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }

        const uint32_t bg_all = active_total_ - 1u;
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg_all, std::memory_order_release);

        {
            AcquireSRWLockExclusive(&lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
                WakeAllConditionVariable(&cv_);
            }
            ReleaseSRWLockExclusive(&lock_);
        }

        // Main thread participates as worker 0
        fn(ctx, 0u, n);

        uint32_t spins = 0;
        while (remaining_.load(std::memory_order_acquire) != 0u) {
            if (spins < 4096u) {
                _mm_pause();
                ++spins;
            } else {
                SwitchToThread();
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (!started_.load(std::memory_order_acquire)) return;
        if (process_terminating) return;
        std::vector<HANDLE> to_join;
        {
            AcquireSRWLockExclusive(&lock_);
            stopping_.store(true, std::memory_order_release);
            gen_.fetch_add(1u, std::memory_order_release);
            WakeAllConditionVariable(&cv_);
            to_join.swap(workers_);
            ReleaseSRWLockExclusive(&lock_);
        }
        for (HANDLE h : to_join) {
            WaitForSingleObject(h, INFINITE);
            CloseHandle(h);
        }
        job_fn_          = nullptr;
        job_ctx_         = nullptr;
        job_num_workers_ = 1u;
        active_total_    = 1u;
        gen_.store(0u, std::memory_order_relaxed);
        remaining_.store(0u, std::memory_order_relaxed);
        sleeping_count_.store(0u, std::memory_order_relaxed);
        dispatch_busy_.store(false, std::memory_order_relaxed);
        stopping_.store(false, std::memory_order_release);
        started_.store(false, std::memory_order_release);
    }

private:
    struct WorkerArg {
        S7mColonyWorkerPool* pool;
        uint32_t             idx;
    };

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* arg = static_cast<WorkerArg*>(param);
        S7mColonyWorkerPool* const pool = arg->pool;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen_gen = 0;
        const uint32_t idle_spin_limit = pool->is_amd_ ? 2400u : 1200u;

        for (;;) {
            uint64_t cur_gen = pool->gen_.load(std::memory_order_acquire);
            if (cur_gen == seen_gen) {
                for (uint32_t s = 0; s < idle_spin_limit; ++s) {
                    _mm_pause();
                    cur_gen = pool->gen_.load(std::memory_order_acquire);
                    if (cur_gen != seen_gen) break;
                }
            }

            if (cur_gen == seen_gen) {
                AcquireSRWLockExclusive(&pool->lock_);
                pool->sleeping_count_.fetch_add(1u, std::memory_order_acq_rel);
                while ((cur_gen = pool->gen_.load(std::memory_order_acquire)) == seen_gen &&
                       !pool->stopping_.load(std::memory_order_acquire)) {
                    SleepConditionVariableSRW(&pool->cv_, &pool->lock_, INFINITE, 0);
                }
                pool->sleeping_count_.fetch_sub(1u, std::memory_order_acq_rel);
                const bool stop_now = pool->stopping_.load(std::memory_order_acquire);
                ReleaseSRWLockExclusive(&pool->lock_);
                if (stop_now) break;
            }

            if (pool->stopping_.load(std::memory_order_acquire)) break;
            seen_gen = cur_gen;

            const uint32_t n = pool->job_num_workers_;
            if (my_idx < n) {
                TaskFn fn = pool->job_fn_;
                void* ctx = pool->job_ctx_;
                if (fn) {
                    fn(ctx, my_idx, n);
                }
            }
            pool->remaining_.fetch_sub(1u, std::memory_order_release);
        }
        return 0;
    }

    SRWLOCK               lock_            = SRWLOCK_INIT;
    CONDITION_VARIABLE    cv_              = CONDITION_VARIABLE_INIT;
    std::atomic<bool>     started_{false};
    std::atomic<bool>     dispatch_busy_{false};
    std::atomic<bool>     stopping_{false};
    bool                  is_amd_          = false;
    uint32_t              total_threads_   = 1u;
    uint32_t              active_total_    = 1u;
    uint64_t              affinity_mask_   = 0;
    std::vector<HANDLE>   workers_;

    uint8_t               pad0_[64]        = {};
    std::atomic<uint64_t> gen_{0};
    uint8_t               pad1_[56]        = {};
    std::atomic<uint32_t> remaining_{0};
    uint8_t               pad2_[60]        = {};
    std::atomic<uint32_t> sleeping_count_{0};
    uint8_t               pad3_[60]        = {};
    TaskFn                job_fn_          = nullptr;
    void*                 job_ctx_         = nullptr;
    uint32_t              job_num_workers_ = 1u;
};

// ============================================================================
// Clausewitz PE TLS Worker Scope Guard (Opinion Cache + CPdxDebugTracker Slot)
// ============================================================================
struct S7ThreadOpinionCacheBuf {
    std::vector<int32_t> matrix;
    S7NativeOpinionCache hdr{ 0, 0, nullptr };

    bool prepare(uint32_t dim) {
        if (dim == 0u || dim > 512u) return false;
        const size_t total = static_cast<size_t>(dim) * static_cast<size_t>(dim);
        if (matrix.size() < total) {
            matrix.resize(total);
        }
        std::fill_n(matrix.data(), total, (std::numeric_limits<int32_t>::max)());
        hdr.dim    = dim;
        hdr.pad    = 0;
        hdr.matrix = matrix.data();
        return true;
    }
};

thread_local S7ThreadOpinionCacheBuf t_s7_opinion_cache;

class S7ScopedWorkerTlsGuard {
public:
    S7ScopedWorkerTlsGuard(
        uintptr_t             exe_base,
        uint32_t              country_dim,
        DebugTrackerGetterFn  fn_tracker,
        DebugTrackerTlsSlotFn fn_tls_slot) noexcept
    {
        if (exe_base == 0) return;

        // 1. Ensure CPdxDebugTracker thread-local slot (PE TLS + 0x10670) is bound
        if (fn_tracker && fn_tls_slot) {
            if (uint8_t* tracker = fn_tracker()) {
                fn_tls_slot(tracker);
            }
        }

        // 2. Bind thread-local NativeOpinionCache (PE TLS + 0x10628) if unset so any
        //    opinion_level trigger inside modded ethic attraction rules is 100% thread-safe.
        if (!t_s7_opinion_cache.prepare(country_dim)) return;
        const uint32_t tls_idx = *reinterpret_cast<const uint32_t*>(exe_base + colony_rva::kPeTlsIndex);
        auto** tls_arr = reinterpret_cast<uint8_t**>(__readgsqword(0x58));
        if (!tls_arr) return;
        uint8_t* exe_tls = tls_arr[tls_idx];
        if (!exe_tls) return;

        const uint32_t init_bits = *reinterpret_cast<const uint32_t*>(exe_tls + colony_rva::kPeTlsOpinionInitOff);
        const uint8_t  use_glob  = *reinterpret_cast<const uint8_t*>(exe_tls + colony_rva::kPeTlsOpinionUseGlobOff);
        void* const    cur_ptr   = *reinterpret_cast<void* const*>(exe_tls + colony_rva::kPeTlsOpinionCachePtrOff);
        if (cur_ptr != nullptr) return;
        if ((init_bits & 1u) != 0u && use_glob != 0u &&
            *reinterpret_cast<void* const*>(exe_base + colony_rva::kGlobalAiOpinionCache) != nullptr) {
            return;
        }

        exe_tls_  = exe_tls;
        old_init_ = init_bits;
        old_flag_ = use_glob;
        old_ptr_  = cur_ptr;
        active_   = true;

        *reinterpret_cast<uint32_t*>(exe_tls + colony_rva::kPeTlsOpinionInitOff)   = (init_bits | 1u);
        *reinterpret_cast<uint8_t*>(exe_tls + colony_rva::kPeTlsOpinionUseGlobOff) = 0u;
        *reinterpret_cast<void**>(exe_tls + colony_rva::kPeTlsOpinionCachePtrOff)  = &t_s7_opinion_cache.hdr;
    }

    ~S7ScopedWorkerTlsGuard() noexcept {
        if (active_ && exe_tls_) {
            *reinterpret_cast<void**>(exe_tls_ + colony_rva::kPeTlsOpinionCachePtrOff)  = old_ptr_;
            *reinterpret_cast<uint8_t*>(exe_tls_ + colony_rva::kPeTlsOpinionUseGlobOff) = old_flag_;
            *reinterpret_cast<uint32_t*>(exe_tls_ + colony_rva::kPeTlsOpinionInitOff)   = old_init_;
        }
    }

private:
    uint8_t* exe_tls_  = nullptr;
    uint32_t old_init_ = 0;
    uint8_t  old_flag_ = 0;
    void*    old_ptr_  = nullptr;
    bool     active_   = false;
};

// ============================================================================
// Stage-1 Per-Colony Precomputed Record
// ============================================================================
struct Stage1ColonyItem {
    uint8_t*               colony              = nullptr;
    uint8_t*               scratch             = nullptr;
    uint32_t               colony_handle       = 0;
    bool                   needs_ethic_prewarm = false;
    uint8_t                zero_gate_mask      = 0;
    bool                   fp_valid            = false;
    S7ColonyOccFingerprint stage1_fp{};
};

// ============================================================================
// Module Runtime State
// ============================================================================
struct S7ColonyRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      enable_stage1    = true;
    bool      enable_gates     = true;
    bool      enable_ethic     = true;
    bool      test_mode        = false;
    uintptr_t exe_base         = 0;
    MtLogFn   log_fn           = nullptr;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    S7mColonyWorkerPool pool;
    S7EthicWeightsCache ethic_cache;

    // Main-thread MonthlyUpdate 2-stage batch context
    bool                          in_colony_monthly = false;
    bool                          stage1_pending    = false;
    DWORD                         monthly_tid       = 0;
    void*                         cur_colony_mgr    = nullptr;
    std::vector<Stage1ColonyItem> stage1_items;
    std::vector<int32_t>          handle_to_stage1_idx;

    // Shadow verification (MTS_S7_MONTHLY_VERIFY)
    uint64_t              verify_limit      = 0;
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<uint32_t> verify_logs{0};

    // Original trampolines
    ColonyMgrMonthlyFn     orig_colony_mgr_monthly = nullptr;
    ColonyMonthlySerialFn  orig_colony_serial      = nullptr;
    ColonyMigrationFn      orig_migration          = nullptr;
    ColonyPopDemoFn        orig_pop_growth         = nullptr;
    ColonyPopDemoFn        orig_pop_assembly       = nullptr;
    ColonyPopDemoFn        orig_pop_decline        = nullptr;
    CalcPopEthicWeightsFn  orig_calc_ethic_weights = nullptr;

    // Internal Stellaris helpers
    GetPgOwnerCountryFn    fn_get_pg_owner_country = nullptr;
    EthicCalcPopAttrFn     fn_ethic_pop_attr       = nullptr;
    EthicCalcCountryAttrFn fn_ethic_country_attr   = nullptr;
    EthicApplyPopModsFn    fn_ethic_apply_pop_mods = nullptr;
    PdxArrayI64PushBackFn  fn_pdx_i64_push_back    = nullptr;
    PlanetGetCoordObjFn    fn_planet_get_coord     = nullptr;
    GlobalRngDrawFn        fn_global_rng           = nullptr;
    DebugTrackerGetterFn   fn_debug_tracker        = nullptr;
    DebugTrackerTlsSlotFn  fn_debug_tls_slot       = nullptr;

    // Hermetic test environment copy (only populated when test_mode == true)
    S7ColonyTestEnv        test_env{};
};

S7ColonyRuntimeState g_s7c{};
thread_local bool    t_in_s7_ethic_eval = false;

inline void s7c_logf(const char* fmt, ...) {
    if (!g_s7c.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s7c.log_fn("%s", buf);
}

// ============================================================================
// Unified Live / Hermetic Global Accessors
// ============================================================================
inline const uint8_t* get_game_state() noexcept {
    if (g_s7c.test_mode) return static_cast<const uint8_t*>(g_s7c.test_env.game_state_ptr);
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s7c.exe_base + colony_rva::kGameStatePtr);
}

inline const uint8_t* get_colony_pool() noexcept {
    if (g_s7c.test_mode) return static_cast<const uint8_t*>(g_s7c.test_env.colony_pool_ptr);
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s7c.exe_base + colony_rva::kColonyPoolPtr);
}

inline void* get_null_colony() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.null_colony_ptr;
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<void* const*>(g_s7c.exe_base + colony_rva::kNullColonyPtr);
}

inline const uint8_t* get_pop_group_pool() noexcept {
    if (g_s7c.test_mode) return static_cast<const uint8_t*>(g_s7c.test_env.pop_group_pool_ptr);
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s7c.exe_base + colony_rva::kPopGroupPoolPtr);
}

inline void* get_null_pop_group() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.null_pop_group_ptr;
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<void* const*>(g_s7c.exe_base + colony_rva::kNullPopGroupPtr);
}

inline const uint8_t* get_country_pool() noexcept {
    if (g_s7c.test_mode) return static_cast<const uint8_t*>(g_s7c.test_env.country_pool_ptr);
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s7c.exe_base + colony_rva::kCountryPoolPtr);
}

inline void* get_null_country() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.null_country_ptr;
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<void* const*>(g_s7c.exe_base + colony_rva::kNullCountryPtr);
}

inline const uint8_t* get_ethic_db() noexcept {
    if (g_s7c.test_mode) return static_cast<const uint8_t*>(g_s7c.test_env.ethic_db_ptr);
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s7c.exe_base + colony_rva::kEthicDatabasePtr);
}

inline int64_t get_ethic_min_threshold() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.ethic_min_threshold;
    if (!g_s7c.exe_base) return 0;
    return *reinterpret_cast<const int64_t*>(g_s7c.exe_base + colony_rva::kEthicMinWeightThreshold);
}

inline uint8_t* get_colony_scratch_base() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.colony_scratch_base;
    if (!g_s7c.exe_base) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_s7c.exe_base + colony_rva::kColonyMonthlyScratchPtr);
}

inline int32_t get_colony_scratch_count() noexcept {
    if (g_s7c.test_mode) {
        return g_s7c.test_env.colony_scratch_cnt_ptr ? *g_s7c.test_env.colony_scratch_cnt_ptr : 0;
    }
    if (!g_s7c.exe_base) return 0;
    return *reinterpret_cast<const int32_t*>(g_s7c.exe_base + colony_rva::kColonyMonthlyScratchCnt);
}

inline uint8_t* get_parallel_guard_flag_ptr() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.parallel_guard_flag_ptr;
    if (!g_s7c.exe_base) return nullptr;
    return reinterpret_cast<uint8_t*>(g_s7c.exe_base + colony_rva::kParallelForGuardFlag);
}

inline const uint32_t* get_global_rng_cnt_ptr() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.global_rng_cnt_ptr;
    if (!g_s7c.exe_base) return nullptr;
    return reinterpret_cast<const uint32_t*>(g_s7c.exe_base + colony_rva::kGlobalRngCount);
}

inline const char* get_colony_cpp_file_str() noexcept {
    if (g_s7c.test_mode || !g_s7c.exe_base) return "colony.cpp";
    return reinterpret_cast<const char*>(g_s7c.exe_base + colony_rva::kColonyCppFileStr);
}

inline bool is_script_profiler_active() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.script_profiler_on != 0u;
    if (!g_s7c.exe_base) return false;
    return *reinterpret_cast<const uint8_t*>(g_s7c.exe_base + colony_rva::kScriptProfilerFlag) != 0u;
}

inline bool is_global_ai_opinion_cache_active() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.global_ai_opinion_cache != nullptr;
    if (!g_s7c.exe_base) return false;
    return *reinterpret_cast<void* const*>(g_s7c.exe_base + colony_rva::kGlobalAiOpinionCache) != nullptr;
}

inline bool is_debug_tracker_verbose_log_on() noexcept {
    if (g_s7c.test_mode) return g_s7c.test_env.debug_log_flag_on != 0u;
    if (!g_s7c.fn_debug_tracker) return false;
    const uint8_t* tracker = g_s7c.fn_debug_tracker();
    return tracker && ((tracker[0x38u] & 1u) != 0u);
}

inline bool should_verify_now() noexcept {
    if (g_s7c.verify_limit == 0u) return false;
    return g_s7c.verify_checks.load(std::memory_order_relaxed) < g_s7c.verify_limit;
}

// ============================================================================
// Sparse CEntityPool Resolution (sized by pool->capacity, Lessons_Learned #4)
// ============================================================================
template <size_t HandleOffset>
inline uint8_t* resolve_pool_entity(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool && handle != 0xFFFFFFFFu) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + colony_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + colony_rva::kPoolSlotsOff);
            if (slots) {
                uint8_t* obj = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj && obj != static_cast<uint8_t*>(null_obj)) {
                    if (*reinterpret_cast<const uint32_t*>(obj + HandleOffset) == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return nullptr;
}

inline bool entity_subobj_is_valid(const uint8_t* entity, size_t subobj_off) noexcept {
    if (!entity) return false;
    const void* sub = entity + subobj_off;
    const auto* vt  = *reinterpret_cast<const uintptr_t* const*>(sub);
    if (!vt || !vt[1]) return false;
    return reinterpret_cast<VtIsValidFn>(vt[1])(sub) != 0u;
}

// ============================================================================
// PopGroup Ethic Key & Colony/Country OCC Fingerprint Extraction
// ============================================================================
inline uint64_t compute_cmodifier_hash(const int32_t* ids, const int64_t* vals, int32_t count) noexcept {
    if (count <= 0 || !ids || !vals) return 0ULL;
    uint64_t h = splitmix64(static_cast<uint64_t>(static_cast<uint32_t>(count)));
    const int32_t limit = (count > 512) ? 512 : count;
    for (int32_t i = 0; i < limit; ++i) {
        const uint64_t pair_mix = (static_cast<uint64_t>(static_cast<uint32_t>(ids[i])) << 32) ^
                                  static_cast<uint64_t>(vals[i]);
        h = hash_combine64(h, pair_mix);
    }
    return h;
}

inline S7PopGroupEthicKey extract_pop_group_ethic_key(const uint8_t* pg, uint8_t use_cached_country_attr) noexcept {
    S7PopGroupEthicKey k{};
    k.colony_handle           = *reinterpret_cast<const uint32_t*>(pg + colony_rva::kPopGroupColonyHandleOff);
    k.species_handle          = *reinterpret_cast<const uint32_t*>(pg + colony_rva::kPopGroupSpeciesHandleOff);
    k.category_ptr            = *reinterpret_cast<const uintptr_t*>(pg + colony_rva::kPopGroupCategoryPtrOff);
    k.happiness               = *reinterpret_cast<const int64_t*>(pg + colony_rva::kPopGroupHappinessOff);
    k.faction_ptr             = *reinterpret_cast<const uintptr_t*>(pg + colony_rva::kPopGroupFactionPtrOff);
    k.pop_flags               = *reinterpret_cast<const uint16_t*>(pg + colony_rva::kPopGroupFlagsOff);
    k.use_cached_country_attr = (use_cached_country_attr != 0u) ? 1u : 0u;

    const int32_t  mod_cnt   = *reinterpret_cast<const int32_t*>(pg + colony_rva::kPopGroupModIdsCountOff);
    const int32_t* mod_ids   = *reinterpret_cast<const int32_t* const*>(pg + colony_rva::kPopGroupModIdsDataOff);
    const int64_t* mod_vals  = *reinterpret_cast<const int64_t* const*>(pg + colony_rva::kPopGroupModValsDataOff);
    const uint8_t  mod_dirty = *reinterpret_cast<const uint8_t*>(pg + colony_rva::kPopGroupModNodeDirtyOff);
    k.pop_mod_hash = hash_combine64(compute_cmodifier_hash(mod_ids, mod_vals, mod_cnt), mod_dirty);
    return k;
}

bool compute_colony_occ_fingerprint(
    const uint8_t*          colony,
    S7ColonyOccFingerprint* out_fp,
    uint8_t**               out_owner_country = nullptr) noexcept
{
    if (!colony || !out_fp || !g_s7c.fn_planet_get_coord) return false;

    const uint8_t* gs          = get_game_state();
    const uint8_t* pg_pool     = get_pop_group_pool();
    void*          null_pg     = get_null_pop_group();
    const uint8_t* country_pool= get_country_pool();
    void*          null_country= get_null_country();
    if (!gs || !pg_pool || !country_pool) return false;

    void* coord_ptr = *reinterpret_cast<void* const*>(colony + colony_rva::kColonyCoordPtrOff);
    if (!coord_ptr) return false;
    void* planet = g_s7c.fn_planet_get_coord(coord_ptr);
    if (!planet) return false;

    const auto* planet_vt = *reinterpret_cast<const uintptr_t* const*>(planet);
    if (!planet_vt || !planet_vt[0x58u / 8u] || !planet_vt[0x60u / 8u]) return false;

    uint32_t owner_h = 0xFFFFFFFFu;
    uint32_t ctrl_h  = 0xFFFFFFFFu;
    const uint32_t* p_owner = reinterpret_cast<PlanetGetHandleSretFn>(planet_vt[0x58u / 8u])(planet, &owner_h);
    const uint32_t* p_ctrl  = reinterpret_cast<PlanetGetHandleSretFn>(planet_vt[0x60u / 8u])(planet, &ctrl_h);
    if (p_owner) owner_h = *p_owner;
    if (p_ctrl)  ctrl_h  = *p_ctrl;

    uint32_t governor_h = 0xFFFFFFFFu;
    if (planet_vt[0x80u / 8u]) {
        const uint8_t* leader_ref = reinterpret_cast<PlanetGetLeaderObjFn>(planet_vt[0x80u / 8u])(planet);
        if (leader_ref) {
            governor_h = *reinterpret_cast<const uint32_t*>(leader_ref + 0x08u);
        }
    }

    uint8_t* owner_country = resolve_pool_entity<colony_rva::kCountryHandleOff>(
        country_pool, null_country, owner_h);
    if (!owner_country || !entity_subobj_is_valid(owner_country, colony_rva::kCountryVtableSubObjOff)) {
        return false;
    }
    if (out_owner_country) {
        *out_owner_country = owner_country;
    }

    const uint32_t date_ticks = *reinterpret_cast<const uint32_t*>(gs + colony_rva::kGameStateDateTicksOff);
    const uint32_t rand_c4    = *reinterpret_cast<const uint32_t*>(gs + colony_rva::kGameStateRandSeedC4Off);
    const uint32_t col_h      = *reinterpret_cast<const uint32_t*>(colony + colony_rva::kColonyHandleOff);
    const int32_t  pg_cnt     = *reinterpret_cast<const int32_t*>(colony + colony_rva::kColonyPopGroupsCountOff);
    const uint32_t* pg_handles= *reinterpret_cast<const uint32_t* const*>(colony + colony_rva::kColonyPopGroupsDataOff);
    if (pg_cnt < 0 || (pg_cnt > 0 && !pg_handles)) return false;

    // 1. Colony state hash: controller, governor, flags, modifier node dirty/id, buildings, districts,
    //    and exact pop-group species/category/flags/non-empty composition on this colony.
    uint64_t col_hash = splitmix64((static_cast<uint64_t>(ctrl_h) << 32) | governor_h);
    const uint32_t col_flags     = *reinterpret_cast<const uint32_t*>(colony + colony_rva::kColonyFlagsOff);
    const uint8_t  col_mod_dirty = *reinterpret_cast<const uint8_t*>(colony + colony_rva::kColonyModNodeDirtyOff);
    const uint32_t col_mod_id    = *reinterpret_cast<const uint32_t*>(colony + colony_rva::kColonyModNodeIdOff);
    const uint32_t bld_cnt       = *reinterpret_cast<const uint32_t*>(colony + colony_rva::kColonyBuildingsCountOff);
    const uint32_t dst_cnt       = *reinterpret_cast<const uint32_t*>(colony + colony_rva::kColonyDistrictsCountOff);

    col_hash = hash_combine64(col_hash, (static_cast<uint64_t>(col_flags) << 32) | col_mod_id);
    col_hash = hash_combine64(col_hash, (static_cast<uint64_t>(bld_cnt) << 32) | (static_cast<uint64_t>(dst_cnt) << 8) | col_mod_dirty);

    const int32_t pg_scan = (pg_cnt > 512) ? 512 : pg_cnt;
    for (int32_t i = 0; i < pg_scan; ++i) {
        const uint32_t pgh = pg_handles[i];
        const uint8_t* pg  = resolve_pool_entity<colony_rva::kPopGroupHandleOff>(pg_pool, null_pg, pgh);
        if (!pg) {
            col_hash = hash_combine64(col_hash, pgh);
            continue;
        }
        const uint32_t sp_h   = *reinterpret_cast<const uint32_t*>(pg + colony_rva::kPopGroupSpeciesHandleOff);
        const uintptr_t cat_p = *reinterpret_cast<const uintptr_t*>(pg + colony_rva::kPopGroupCategoryPtrOff);
        const uint16_t flg    = static_cast<uint16_t>(*reinterpret_cast<const uint16_t*>(pg + colony_rva::kPopGroupFlagsOff) & 0x07FFu);
        const uint32_t has_p  = (*reinterpret_cast<const int32_t*>(pg + colony_rva::kPopGroupPopAmountOff) > 0) ? 1u : 0u;
        col_hash = hash_combine64(col_hash, (static_cast<uint64_t>(pgh) << 32) | sp_h);
        col_hash = hash_combine64(col_hash, static_cast<uint64_t>(cat_p) ^ (static_cast<uint64_t>(flg) << 1) ^ has_p);
    }

    // 2. Owner country state hash: rand_c4, colonies count, governing ethos, cached country ethic attractions,
    //    and country CModifier (ids + vals).
    const uint32_t c_col_cnt  = *reinterpret_cast<const uint32_t*>(owner_country + colony_rva::kCountryColoniesCountOff);
    const int32_t  ethos_cnt  = *reinterpret_cast<const int32_t*>(owner_country + colony_rva::kCountryEthosCountOff);
    const auto*    ethos_data = *reinterpret_cast<const uintptr_t* const*>(owner_country + colony_rva::kCountryEthosDataOff);
    uint64_t c_hash = splitmix64((static_cast<uint64_t>(rand_c4) << 32) | c_col_cnt);
    if (ethos_cnt > 0 && ethos_data) {
        const int32_t el = (ethos_cnt > 32) ? 32 : ethos_cnt;
        for (int32_t i = 0; i < el; ++i) {
            c_hash = hash_combine64(c_hash, static_cast<uint64_t>(ethos_data[i]));
        }
    }

    const int32_t  ca_cnt  = *reinterpret_cast<const int32_t*>(owner_country + colony_rva::kCountryCachedAttrCountOff);
    const int64_t* ca_data = *reinterpret_cast<const int64_t* const*>(owner_country + colony_rva::kCountryCachedAttrDataOff);
    c_hash = hash_combine64(c_hash, static_cast<uint64_t>(static_cast<uint32_t>(ca_cnt)));
    if (ca_cnt > 0 && ca_data) {
        const int32_t cl = (ca_cnt > 64) ? 64 : ca_cnt;
        for (int32_t i = 0; i < cl; ++i) {
            c_hash = hash_combine64(c_hash, static_cast<uint64_t>(ca_data[i]));
        }
    }

    const int32_t  cmod_cnt  = *reinterpret_cast<const int32_t*>(owner_country + colony_rva::kCountryModIdsCountOff);
    const int32_t* cmod_ids  = *reinterpret_cast<const int32_t* const*>(owner_country + colony_rva::kCountryModIdsDataOff);
    const int64_t* cmod_vals = *reinterpret_cast<const int64_t* const*>(owner_country + colony_rva::kCountryModValsDataOff);
    c_hash = hash_combine64(c_hash, compute_cmodifier_hash(cmod_ids, cmod_vals, cmod_cnt));

    out_fp->date_ticks           = date_ticks;
    out_fp->colony_handle        = col_h;
    out_fp->owner_country_handle = owner_h;
    out_fp->pop_groups_count     = static_cast<uint32_t>(pg_cnt);
    out_fp->colony_state_hash    = col_hash;
    out_fp->country_state_hash   = c_hash;
    return true;
}

// ============================================================================
// Exact Single-Pass Owner-Hoisted + Zero-Ethic-Skipped 0x007492a0 Evaluator
// ============================================================================
bool eval_pop_ethic_weights_fast_internal(
    uint8_t* pop_group,
    uint8_t* owner_country,
    uint8_t  use_cached_country_attr,
    int64_t* out_buf,
    int32_t  max_buf,
    int32_t* out_ethics_count,
    int64_t* out_total_weight) noexcept
{
    const uint8_t* ethic_db = get_ethic_db();
    const uint8_t* gs       = get_game_state();
    if (!ethic_db || !gs || !pop_group || !owner_country || !g_s7c.fn_ethic_pop_attr) {
        return false;
    }

    auto* const*  ethics_arr   = *reinterpret_cast<uint8_t* const* const*>(ethic_db + colony_rva::kEthicDbDataOff);
    const int32_t ethics_count = *reinterpret_cast<const int32_t*>(ethic_db + colony_rva::kEthicDbCountOff);
    if (ethics_count < 0 || ethics_count > max_buf || (ethics_count > 0 && !ethics_arr)) {
        return false;
    }

    const uint32_t colony_h     = *reinterpret_cast<const uint32_t*>(pop_group + colony_rva::kPopGroupColonyHandleOff);
    const int32_t  pg_mod_cnt   = *reinterpret_cast<const int32_t*>(pop_group + colony_rva::kPopGroupModIdsCountOff);
    const int32_t  ca_cnt       = *reinterpret_cast<const int32_t*>(owner_country + colony_rva::kCountryCachedAttrCountOff);
    const int64_t* ca_data      = *reinterpret_cast<const int64_t* const*>(owner_country + colony_rva::kCountryCachedAttrDataOff);
    const uint32_t gs_rand_c4   = *reinterpret_cast<const uint32_t*>(gs + colony_rva::kGameStateRandSeedC4Off);
    const int64_t  min_thresh   = get_ethic_min_threshold();

    if (pg_mod_cnt > 0 && !g_s7c.fn_ethic_apply_pop_mods) {
        return false;
    }
    if (use_cached_country_attr == 0u && !g_s7c.fn_ethic_country_attr) {
        return false;
    }

    for (int32_t i = 0; i < ethics_count; ++i) {
        uint8_t* ethic = ethics_arr[i];
        if (!ethic) return false;

        // 1. Planet / PopGroup attraction (0x00492290)
        int64_t planet_attr = 0;
        if (*reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicPopModsCountOff) == 0) {
            const int64_t base_p = *reinterpret_cast<const int64_t*>(ethic + colony_rva::kEthicPopBaseAttrOff);
            planet_attr = (base_p > 0) ? base_p : 0;
        } else {
            int64_t tmp_p = 0;
            const int64_t* p_res = g_s7c.fn_ethic_pop_attr(ethic, &tmp_p, pop_group, colony_h);
            planet_attr = p_res ? *p_res : tmp_p;
        }

        // 2. Country attraction (0x007491fa..0x0074924d)
        int64_t country_attr = 0;
        const int32_t ethic_idx = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicIndexOff);
        if (use_cached_country_attr != 0u) {
            const auto* evt = *reinterpret_cast<const uintptr_t* const*>(ethic);
            if (!evt || !evt[1]) return false;
            if (reinterpret_cast<VtIsValidFn>(evt[1])(ethic) != 0u) {
                if (ethic_idx > -1 && ethic_idx < ca_cnt && ca_data) {
                    country_attr = ca_data[ethic_idx];
                }
            }
        } else {
            if (*reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicCountryModsCountOff) == 0) {
                const int64_t base_c = *reinterpret_cast<const int64_t*>(ethic + colony_rva::kEthicCountryBaseAttrOff);
                country_attr = (base_c > 0) ? base_c : 0;
            } else {
                int64_t tmp_c = 0;
                const uint32_t seed = gs_rand_c4 + static_cast<uint32_t>(ethic_idx);
                const int64_t* c_res = g_s7c.fn_ethic_country_attr(ethic, &tmp_c, owner_country, seed);
                country_attr = c_res ? *c_res : tmp_c;
            }
        }

        // 3. PopGroup CModifier scaling (0x004936d0):
        //    Algebraically exact zero-skip when combined == 0 (0 * mult / 100000 == 0)
        //    and exact identity skip when pg_mod_cnt == 0 (val * 100000 / 100000 == val).
        int64_t combined = country_attr + planet_attr;
        if (combined != 0 && pg_mod_cnt > 0) {
            g_s7c.fn_ethic_apply_pop_mods(ethic, pop_group, owner_country, &combined, nullptr);
        }

        out_buf[i] = (combined > 0) ? combined : 0;
    }

    *out_ethics_count = ethics_count;
    *out_total_weight = s7m_finalize_ethic_weights_pure(out_buf, ethics_count, min_thresh);
    return true;
}

inline bool write_weights_to_pdx_array(PdxInt64ArrayRaw* arr, const int64_t* weights, int32_t count) noexcept {
    if (!arr || count < 0) return false;
    arr->size = 0;
    if (count == 0) return true;
    if (arr->data && arr->capacity >= count) {
        std::memcpy(arr->data, weights, static_cast<size_t>(count) * sizeof(int64_t));
        arr->size = count;
        return true;
    }
    if (!g_s7c.fn_pdx_i64_push_back) return false;
    for (int32_t i = 0; i < count; ++i) {
        g_s7c.fn_pdx_i64_push_back(arr, &weights[i]);
    }
    return (arr->size == count);
}

// ============================================================================
// Stage 1 Parallel Read-Only Precompute Batch (at 0x00f70545 loop entry)
// ============================================================================
struct Stage1BatchJobCtx {
    Stage1ColonyItem*    items;
    int32_t              count;
    uint32_t             country_dim;
    std::atomic<int32_t> next_idx{0};
};

void stage1_worker_fn(void* raw_ctx, uint32_t /*worker_idx*/, uint32_t /*num_workers*/) {
    auto* ctx = static_cast<Stage1BatchJobCtx*>(raw_ctx);
    S7ScopedWorkerTlsGuard tls_guard(
        g_s7c.exe_base, ctx->country_dim, g_s7c.fn_debug_tracker, g_s7c.fn_debug_tls_slot);

    const uint8_t* pg_pool = get_pop_group_pool();
    void*          null_pg = get_null_pop_group();

    constexpr int32_t kChunk = 4;
    uint64_t local_inspected = 0;
    uint64_t local_prewarmed = 0;
    int64_t  weights_buf[S7SparseEthicWeights::kMaxSupportedEthics];

    for (;;) {
        const int32_t start = ctx->next_idx.fetch_add(kChunk, std::memory_order_relaxed);
        if (start >= ctx->count) break;
        const int32_t end = (start + kChunk < ctx->count) ? (start + kChunk) : ctx->count;

        for (int32_t idx = start; idx < end; ++idx) {
            Stage1ColonyItem& item = ctx->items[idx];
            ++local_inspected;

            item.zero_gate_mask = s7m_inspect_zero_rate_gates_pure(item.colony, item.scratch);

            uint8_t* owner_country = nullptr;
            item.fp_valid = compute_colony_occ_fingerprint(item.colony, &item.stage1_fp, &owner_country);
            if (!item.fp_valid || !item.needs_ethic_prewarm || !owner_country || !pg_pool) {
                continue;
            }

            // Pre-warm unique uncached PopGroup equivalence classes on this active colony
            const int32_t   pg_cnt     = *reinterpret_cast<const int32_t*>(item.colony + colony_rva::kColonyPopGroupsCountOff);
            const uint32_t* pg_handles = *reinterpret_cast<const uint32_t* const*>(item.colony + colony_rva::kColonyPopGroupsDataOff);
            if (pg_cnt <= 0 || !pg_handles) continue;

            const int32_t scan_lim = (pg_cnt > 64) ? 64 : pg_cnt;
            for (int32_t p = 0; p < scan_lim; ++p) {
                uint8_t* pg = resolve_pool_entity<colony_rva::kPopGroupHandleOff>(pg_pool, null_pg, pg_handles[p]);
                if (!pg || !entity_subobj_is_valid(pg, colony_rva::kPopGroupVtableSubObjOff)) continue;

                const S7PopGroupEthicKey key = extract_pop_group_ethic_key(pg, 1u);
                S7SparseEthicWeights cached{};
                bool occ_inv = false;
                if (g_s7c.ethic_cache.lookup(key, item.stage1_fp, &cached, &occ_inv)) {
                    continue;
                }

                int32_t e_cnt = 0;
                int64_t total = 0;
                if (eval_pop_ethic_weights_fast_internal(
                        pg, owner_country, 1u,
                        weights_buf, static_cast<int32_t>(S7SparseEthicWeights::kMaxSupportedEthics),
                        &e_cnt, &total))
                {
                    const S7SparseEthicWeights packed = S7SparseEthicWeights::pack(weights_buf, e_cnt, total);
                    g_s7c.ethic_cache.publish(key, item.stage1_fp, packed);
                    ++local_prewarmed;
                }
            }
        }
    }

    S7ColonyThreadStats* const st = get_tls_stats();
    st->stage1_colonies_inspected += local_inspected;
    st->stage1_ethic_prewarmed    += local_prewarmed;
}

void run_stage1_parallel_precompute() noexcept {
    if (!g_s7c.enable_stage1 || !g_s7c.cur_colony_mgr) return;
    if (is_script_profiler_active() || is_global_ai_opinion_cache_active()) return;

    const auto*    mgr         = static_cast<const uint8_t*>(g_s7c.cur_colony_mgr);
    const uint32_t* handles    = *reinterpret_cast<const uint32_t* const*>(mgr + colony_rva::kColonyMgrDataOff);
    const int32_t   mgr_cnt    = *reinterpret_cast<const int32_t*>(mgr + colony_rva::kColonyMgrCountOff);
    const int32_t   scr_cnt    = get_colony_scratch_count();
    uint8_t*        scr_base   = get_colony_scratch_base();
    const uint8_t*  col_pool   = get_colony_pool();
    void*           null_col   = get_null_colony();
    const uint8_t*  cntry_pool = get_country_pool();

    if (!handles || !scr_base || !col_pool || mgr_cnt <= 0 || mgr_cnt != scr_cnt) {
        return;
    }

    const uint32_t col_cap = *reinterpret_cast<const uint32_t*>(col_pool + colony_rva::kPoolCapOff);
    if (col_cap == 0u || col_cap > (1u << 20)) return;

    g_s7c.stage1_items.clear();
    if (g_s7c.stage1_items.capacity() < static_cast<size_t>(mgr_cnt)) {
        g_s7c.stage1_items.reserve(static_cast<size_t>(mgr_cnt));
    }
    if (g_s7c.handle_to_stage1_idx.size() < col_cap) {
        g_s7c.handle_to_stage1_idx.assign(col_cap, -1);
    } else {
        std::fill_n(g_s7c.handle_to_stage1_idx.data(), col_cap, -1);
    }

    // Snapshot ordered active colonies [0..N-1] matching 0x00f70563..0x00f705ca 100% identically
    for (int32_t i = 0; i < mgr_cnt; ++i) {
        const uint32_t h   = handles[i];
        uint8_t*       col = resolve_pool_entity<colony_rva::kColonyHandleOff>(col_pool, null_col, h);
        if (!col || !entity_subobj_is_valid(col, colony_rva::kColonyVtableSubObjOff)) continue;

        const uint32_t flags = *reinterpret_cast<const uint32_t*>(col + colony_rva::kColonyFlagsOff);
        if (((flags >> 2) & 1u) != 0u) continue;

        uint8_t* scr = scr_base + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;
        const bool active_demo = !s7m_is_pop_growth_zero_pure(scr) || !s7m_is_pop_assembly_zero_pure(scr);

        const int32_t item_idx = static_cast<int32_t>(g_s7c.stage1_items.size());
        Stage1ColonyItem item{};
        item.colony              = col;
        item.scratch             = scr;
        item.colony_handle       = h;
        item.needs_ethic_prewarm = active_demo;
        g_s7c.stage1_items.push_back(item);

        const uint32_t slot = h & 0x00FFFFFFu;
        if (slot < col_cap) {
            g_s7c.handle_to_stage1_idx[slot] = item_idx;
        }
    }

    const int32_t n_active = static_cast<int32_t>(g_s7c.stage1_items.size());
    if (n_active <= 0) return;

    // Mark migration destination (and source) colonies for ethic pre-warming; on small
    // galaxies (<= 64 active colonies), pre-warm all active colonies across idle cores.
    const bool prewarm_all = (n_active <= 64);
    for (int32_t i = 0; i < n_active; ++i) {
        Stage1ColonyItem& it = g_s7c.stage1_items[static_cast<size_t>(i)];
        if (prewarm_all) {
            it.needs_ethic_prewarm = true;
        }
        const int32_t mig_cnt = *reinterpret_cast<const int32_t*>(it.colony + colony_rva::kColonyMigrationCountOff);
        const uint8_t* mig_p  = *reinterpret_cast<const uint8_t* const*>(it.colony + colony_rva::kColonyMigrationDataOff);
        if (mig_cnt > 0 && mig_p) {
            it.needs_ethic_prewarm = true;
            const int32_t ml = (mig_cnt > 256) ? 256 : mig_cnt;
            for (int32_t m = 0; m < ml; ++m) {
                const uint32_t dst_h = *reinterpret_cast<const uint32_t*>(
                    mig_p + static_cast<size_t>(m) * colony_rva::kColonyMigrationEntryStride);
                const uint32_t dst_slot = dst_h & 0x00FFFFFFu;
                if (dst_slot < col_cap) {
                    const int32_t dst_idx = g_s7c.handle_to_stage1_idx[dst_slot];
                    if (dst_idx >= 0 && dst_idx < n_active) {
                        g_s7c.stage1_items[static_cast<size_t>(dst_idx)].needs_ethic_prewarm = true;
                    }
                }
            }
        }
    }

    uint32_t country_dim = 128u;
    if (cntry_pool) {
        const int32_t max_cid = *reinterpret_cast<const int32_t*>(cntry_pool + colony_rva::kPoolMaxIdOff);
        if (max_cid >= 0 && max_cid < 511) {
            country_dim = static_cast<uint32_t>(max_cid + 1);
        }
    }

    Stage1BatchJobCtx job_ctx{ g_s7c.stage1_items.data(), n_active, country_dim };

    S7mParallelTrackerGuard par_guard(get_parallel_guard_flag_ptr());
    par_guard.enter();

    if (n_active >= 4 && g_s7c.pool.total_threads() > 1u && g_s7c.pool.try_acquire_dispatch()) {
        ++get_tls_stats()->stage1_parallel_batches;
        const uint32_t max_w = static_cast<uint32_t>((n_active + 3) / 4);
        g_s7c.pool.run_parallel_locked(&stage1_worker_fn, &job_ctx, max_w);
        g_s7c.pool.release_dispatch();
    } else {
        stage1_worker_fn(&job_ctx, 0u, 1u);
    }

    par_guard.exit_stage(true);
}

// ============================================================================
// Detour Implementations (S7M5a .. S7M5g)
// ============================================================================

// S7M5a (0x00f6f850): CColonyManager::MonthlyUpdate
void __fastcall detour_colony_mgr_monthly(
    void*           colony_mgr,
    const uint32_t* p_date_ticks,
    const uint32_t* rand_arr_1000)
{
    ++get_tls_stats()->monthly_batches;
    if (!g_s7c.enable_stage1) {
        g_s7c.orig_colony_mgr_monthly(colony_mgr, p_date_ticks, rand_arr_1000);
        return;
    }

    const bool prev_in      = g_s7c.in_colony_monthly;
    const bool prev_pending = g_s7c.stage1_pending;
    const DWORD prev_tid    = g_s7c.monthly_tid;
    void* const prev_mgr    = g_s7c.cur_colony_mgr;

    g_s7c.in_colony_monthly = true;
    g_s7c.stage1_pending    = true;
    g_s7c.monthly_tid       = GetCurrentThreadId();
    g_s7c.cur_colony_mgr    = colony_mgr;
    g_s7c.stage1_items.clear();

    g_s7c.orig_colony_mgr_monthly(colony_mgr, p_date_ticks, rand_arr_1000);

    g_s7c.stage1_items.clear();
    g_s7c.cur_colony_mgr    = prev_mgr;
    g_s7c.monthly_tid       = prev_tid;
    g_s7c.stage1_pending    = prev_pending;
    g_s7c.in_colony_monthly = prev_in;
}

// S7M5b (0x00eeb840): CColony::MonthlyUpdateSerial (Stage-1 trigger + Stage-2 OCC Commit)
void __fastcall detour_colony_monthly_serial(
    void*           colony,
    void*           colony_scratch,
    const uint32_t* rand_arr_1000)
{
    S7ColonyThreadStats* const st = get_tls_stats();
    if (!g_s7c.enable_stage1) {
        ++st->stage2_colonies_committed;
        g_s7c.orig_colony_serial(colony, colony_scratch, rand_arr_1000);
        return;
    }

    if (g_s7c.in_colony_monthly && GetCurrentThreadId() == g_s7c.monthly_tid) {
        if (g_s7c.stage1_pending) {
            g_s7c.stage1_pending = false;
            run_stage1_parallel_precompute();
        }

        // Stage-2 OCC Invalidation Guard check against Stage-1 snapshot
        if (colony && !g_s7c.stage1_items.empty()) {
            const auto* cb = static_cast<const uint8_t*>(colony);
            const uint32_t col_h = *reinterpret_cast<const uint32_t*>(cb + colony_rva::kColonyHandleOff);
            const uint32_t slot  = col_h & 0x00FFFFFFu;
            if (slot < g_s7c.handle_to_stage1_idx.size()) {
                const int32_t idx = g_s7c.handle_to_stage1_idx[slot];
                if (idx >= 0 && static_cast<size_t>(idx) < g_s7c.stage1_items.size()) {
                    const Stage1ColonyItem& item = g_s7c.stage1_items[static_cast<size_t>(idx)];
                    if (item.fp_valid && item.colony == cb) {
                        S7ColonyOccFingerprint live_fp{};
                        if (compute_colony_occ_fingerprint(cb, &live_fp, nullptr) && live_fp == item.stage1_fp) {
                            ++st->stage2_occ_valid_colonies;
                        } else {
                            ++st->stage2_occ_invalidated_colonies;
                        }
                    }
                }
            }
        }
    }

    ++st->stage2_colonies_committed;
    g_s7c.orig_colony_serial(colony, colony_scratch, rand_arr_1000);
}

// S7M5c (0x00ee38e0): CColony::UpdateMigration (Zero-Rate Fast Gate, 0 GlobalRNG draws)
void __fastcall detour_colony_migration(void* colony) {
    S7ColonyThreadStats* const st = get_tls_stats();
    const auto* cb = static_cast<const uint8_t*>(colony);

    if (g_s7c.enable_gates && s7m_is_migration_zero_pure(cb)) {
        ++st->migration_fast_skips;
        if (should_verify_now()) {
            const uint32_t* rng_p = get_global_rng_cnt_ptr();
            const uint32_t rng_before = rng_p ? *rng_p : 0u;
            g_s7c.orig_migration(colony);
            const uint32_t rng_after = rng_p ? *rng_p : 0u;
            g_s7c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            const int32_t post_cnt = *reinterpret_cast<const int32_t*>(cb + colony_rva::kColonyMigrationCountOff);
            if (post_cnt != 0 || (rng_p && (rng_after - rng_before) != 0u)) {
                g_s7c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s7c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s7c_logf("S7M5 VERIFY MISMATCH [Migration zero-gate]: post_cnt=%d rng_delta=%u",
                             post_cnt, rng_after - rng_before);
                }
            }
        }
        return;
    }

    ++st->migration_active_runs;
    g_s7c.orig_migration(colony);
}

// S7M5d (0x00ee8070): CColony::UpdatePopGrowth (PRNG-Exact Zero-Rate Fast Gate, +1 GlobalRNG draw)
uint8_t __fastcall detour_colony_pop_growth(void* colony, void* colony_scratch) {
    S7ColonyThreadStats* const st = get_tls_stats();
    const auto* sb = static_cast<const uint8_t*>(colony_scratch);

    if (g_s7c.enable_gates && colony && g_s7c.fn_global_rng &&
        !is_debug_tracker_verbose_log_on() && s7m_is_pop_growth_zero_pure(sb))
    {
        ++st->growth_fast_skips;
        if (should_verify_now()) {
            const uint32_t* rng_p = get_global_rng_cnt_ptr();
            const uint32_t rng_before = rng_p ? *rng_p : 0u;
            const uint8_t orig_ret = g_s7c.orig_pop_growth(colony, colony_scratch);
            const uint32_t rng_after = rng_p ? *rng_p : 0u;
            g_s7c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (orig_ret != 0u || (rng_p && (rng_after - rng_before) != 1u)) {
                g_s7c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s7c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s7c_logf("S7M5 VERIFY MISMATCH [PopGrowth zero-gate]: orig_ret=%u rng_delta=%u",
                             static_cast<unsigned>(orig_ret), rng_after - rng_before);
                }
            }
            return orig_ret;
        }

        // Exact unconditional GlobalRNG draw @ 0x00ee8109 (file=colony.cpp, line=0x18d0)
        g_s7c.fn_global_rng(get_colony_cpp_file_str(), colony_rva::kPopGrowthRngLine);
        return 0u;
    }

    ++st->growth_active_runs;
    return g_s7c.orig_pop_growth(colony, colony_scratch);
}

// S7M5e (0x00ee8ac0): CColony::UpdatePopAssembly (Zero-Rate Fast Gate, 0 GlobalRNG draws)
uint8_t __fastcall detour_colony_pop_assembly(void* colony, void* colony_scratch) {
    S7ColonyThreadStats* const st = get_tls_stats();
    const auto* sb = static_cast<const uint8_t*>(colony_scratch);

    if (g_s7c.enable_gates && colony && s7m_is_pop_assembly_zero_pure(sb)) {
        ++st->assembly_fast_skips;
        if (should_verify_now()) {
            const uint32_t* rng_p = get_global_rng_cnt_ptr();
            const uint32_t rng_before = rng_p ? *rng_p : 0u;
            const uint8_t orig_ret = g_s7c.orig_pop_assembly(colony, colony_scratch);
            const uint32_t rng_after = rng_p ? *rng_p : 0u;
            g_s7c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (orig_ret != 0u || (rng_p && (rng_after - rng_before) != 0u)) {
                g_s7c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s7c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s7c_logf("S7M5 VERIFY MISMATCH [PopAssembly zero-gate]: orig_ret=%u rng_delta=%u",
                             static_cast<unsigned>(orig_ret), rng_after - rng_before);
                }
            }
            return orig_ret;
        }
        return 0u;
    }

    ++st->assembly_active_runs;
    return g_s7c.orig_pop_assembly(colony, colony_scratch);
}

// S7M5f (0x00ee8f40): CColony::UpdatePopDecline (PRNG-Exact Zero-Rate Fast Gate, +1 GlobalRNG draw)
uint8_t __fastcall detour_colony_pop_decline(void* colony, void* colony_scratch) {
    S7ColonyThreadStats* const st = get_tls_stats();
    const auto* sb = static_cast<const uint8_t*>(colony_scratch);

    if (g_s7c.enable_gates && colony && g_s7c.fn_global_rng && s7m_is_pop_decline_zero_pure(sb)) {
        ++st->decline_fast_skips;
        if (should_verify_now()) {
            const uint32_t* rng_p = get_global_rng_cnt_ptr();
            const uint32_t rng_before = rng_p ? *rng_p : 0u;
            const uint8_t orig_ret = g_s7c.orig_pop_decline(colony, colony_scratch);
            const uint32_t rng_after = rng_p ? *rng_p : 0u;
            g_s7c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (orig_ret != 0u || (rng_p && (rng_after - rng_before) != 1u)) {
                g_s7c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s7c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s7c_logf("S7M5 VERIFY MISMATCH [PopDecline zero-gate]: orig_ret=%u rng_delta=%u",
                             static_cast<unsigned>(orig_ret), rng_after - rng_before);
                }
            }
            return orig_ret;
        }

        // Exact unconditional GlobalRNG draw @ 0x00ee8f71 (file=colony.cpp, line=0x191e)
        g_s7c.fn_global_rng(get_colony_cpp_file_str(), colony_rva::kPopDeclineRngLine);
        return 0u;
    }

    ++st->decline_active_runs;
    return g_s7c.orig_pop_decline(colony, colony_scratch);
}

// S7M5g (0x007492a0): CPopGroup::CalcEthicAttractionWeights (OCC Cache + Fast Single-Pass Eval)
void __fastcall detour_calc_pop_ethic_weights(
    void*    pop_group,
    void*    out_weights_raw,
    int64_t* out_total_weight,
    uint8_t  use_cached_country_attr)
{
    S7ColonyThreadStats* const st = get_tls_stats();
    ++st->ethic_calls;

    if (!g_s7c.enable_ethic || !pop_group || !out_weights_raw || !out_total_weight || t_in_s7_ethic_eval) {
        ++st->ethic_fallbacks;
        g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
        return;
    }

    auto* const pg        = static_cast<uint8_t*>(pop_group);
    auto* const out_arr   = static_cast<PdxInt64ArrayRaw*>(out_weights_raw);
    const uint8_t* c_pool = get_colony_pool();
    void* null_col        = get_null_colony();

    const uint32_t col_h  = *reinterpret_cast<const uint32_t*>(pg + colony_rva::kPopGroupColonyHandleOff);
    const uint8_t* colony = resolve_pool_entity<colony_rva::kColonyHandleOff>(c_pool, null_col, col_h);
    if (!colony) {
        ++st->ethic_fallbacks;
        g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
        return;
    }

    int64_t fast_buf[S7SparseEthicWeights::kMaxSupportedEthics];
    int32_t fast_cnt   = 0;
    int64_t fast_total = 0;
    bool    got_fast   = false;

    const int32_t pg_cnt = *reinterpret_cast<const int32_t*>(colony + colony_rva::kColonyPopGroupsCountOff);
    const bool use_occ_cache = g_s7c.test_mode || g_s7c.enable_stage1 ||
                               (use_cached_country_attr != 0u && pg_cnt >= 12);

    S7ColonyOccFingerprint live_fp{};
    S7PopGroupEthicKey     key{};
    uint8_t*               owner_country = nullptr;

    if (!use_occ_cache) {
        // Direct lock-free single-pass evaluator without scanning up to 512 pop groups for OCC hash
        if (g_s7c.fn_planet_get_coord) {
            void* coord_ptr = *reinterpret_cast<void* const*>(colony + colony_rva::kColonyCoordPtrOff);
            void* planet    = coord_ptr ? g_s7c.fn_planet_get_coord(coord_ptr) : nullptr;
            const auto* pvt = planet ? *reinterpret_cast<const uintptr_t* const*>(planet) : nullptr;
            if (pvt && pvt[0x58u / 8u]) {
                uint32_t owner_h = 0xFFFFFFFFu;
                const uint32_t* p_owner = reinterpret_cast<PlanetGetHandleSretFn>(pvt[0x58u / 8u])(planet, &owner_h);
                if (p_owner) owner_h = *p_owner;
                owner_country = resolve_pool_entity<colony_rva::kCountryHandleOff>(
                    get_country_pool(), get_null_country(), owner_h);
                if (owner_country && !entity_subobj_is_valid(owner_country, colony_rva::kCountryVtableSubObjOff)) {
                    owner_country = nullptr;
                }
            }
        }
        if (!owner_country) {
            ++st->ethic_fallbacks;
            g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
            return;
        }
        const bool prev_reent = t_in_s7_ethic_eval;
        t_in_s7_ethic_eval = true;
        got_fast = eval_pop_ethic_weights_fast_internal(
            pg, owner_country, (use_cached_country_attr != 0u) ? 1u : 0u,
            fast_buf, static_cast<int32_t>(S7SparseEthicWeights::kMaxSupportedEthics),
            &fast_cnt, &fast_total);
        t_in_s7_ethic_eval = prev_reent;
        if (got_fast) {
            ++st->ethic_fast_evals;
        }
    } else {
        if (!compute_colony_occ_fingerprint(colony, &live_fp, &owner_country) || !owner_country) {
            ++st->ethic_fallbacks;
            g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
            return;
        }

        key = extract_pop_group_ethic_key(pg, use_cached_country_attr);

        S7SparseEthicWeights cached{};
        bool occ_invalidated = false;
        if (g_s7c.ethic_cache.lookup(key, live_fp, &cached, &occ_invalidated)) {
            ++st->ethic_cache_hits;
            fast_cnt   = static_cast<int32_t>(cached.ethics_count);
            fast_total = cached.total_weight;
            cached.unpack_to(fast_buf);
            got_fast = true;
        } else {
            ++st->ethic_cache_misses;
            if (occ_invalidated) {
                ++st->ethic_occ_invalidations;
            }

            const bool prev_reent = t_in_s7_ethic_eval;
            t_in_s7_ethic_eval = true;
            got_fast = eval_pop_ethic_weights_fast_internal(
                pg, owner_country, key.use_cached_country_attr,
                fast_buf, static_cast<int32_t>(S7SparseEthicWeights::kMaxSupportedEthics),
                &fast_cnt, &fast_total);
            t_in_s7_ethic_eval = prev_reent;

            if (got_fast) {
                ++st->ethic_fast_evals;
                const S7SparseEthicWeights packed = S7SparseEthicWeights::pack(fast_buf, fast_cnt, fast_total);
                g_s7c.ethic_cache.publish(key, live_fp, packed);
            }
        }
    }

    if (!got_fast || !write_weights_to_pdx_array(out_arr, fast_buf, fast_cnt)) {
        ++st->ethic_fallbacks;
        g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
        return;
    }
    *out_total_weight = fast_total;

    // Live / hermetic bit-exact shadow verification against orig_0x007492a0
    if (should_verify_now() && g_s7c.orig_calc_ethic_weights) {
        const bool prev_reent = t_in_s7_ethic_eval;
        t_in_s7_ethic_eval = true;
        g_s7c.orig_calc_ethic_weights(pop_group, out_weights_raw, out_total_weight, use_cached_country_attr);
        t_in_s7_ethic_eval = prev_reent;

        g_s7c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        bool mismatch = (*out_total_weight != fast_total) || (out_arr->size != fast_cnt);
        if (!mismatch && fast_cnt > 0 &&
            (!out_arr->data || std::memcmp(out_arr->data, fast_buf, static_cast<size_t>(fast_cnt) * sizeof(int64_t)) != 0))
        {
            mismatch = true;
        }
        if (mismatch) {
            g_s7c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_s7c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s7c_logf("S7M5 VERIFY MISMATCH [0x007492a0]: col_h=0x%x sp_h=0x%x fast_tot=%lld orig_tot=%lld sz=%d/%d",
                         col_h, key.species_handle,
                         static_cast<long long>(fast_total), static_cast<long long>(*out_total_weight),
                         fast_cnt, out_arr->size);
            }
            // Self-heal the OCC cache entry with orig_0x007492a0's authoritative output
            if (use_occ_cache && out_arr->data && out_arr->size >= 0 &&
                static_cast<uint32_t>(out_arr->size) <= S7SparseEthicWeights::kMaxSupportedEthics)
            {
                const S7SparseEthicWeights healed = S7SparseEthicWeights::pack(
                    out_arr->data, out_arr->size, *out_total_weight);
                g_s7c.ethic_cache.publish(key, live_fp, healed);
            }
        }
    }
}

} // namespace

// ============================================================================
// Public Pure Algorithms & Cache Implementation
// ============================================================================

size_t get_s7m_colony_verify_table(const S7ColonyVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kS7ColonyVerifyTable;
    }
    return sizeof(kS7ColonyVerifyTable) / sizeof(kS7ColonyVerifyTable[0]);
}

S7SparseEthicWeights S7SparseEthicWeights::pack(
    const int64_t* weights,
    int32_t        count,
    int64_t        total) noexcept
{
    S7SparseEthicWeights out{};
    if (count < 0 || static_cast<uint32_t>(count) > kMaxSupportedEthics || (count > 0 && !weights)) {
        out.overflow = 1u;
        return out;
    }
    out.ethics_count = static_cast<uint16_t>(count);
    out.total_weight = total;

    uint32_t nz = 0;
    for (int32_t i = 0; i < count; ++i) {
        if (weights[i] != 0) {
            if (nz >= kMaxInlineNonZero) {
                out.overflow = 1u;
                return out;
            }
            out.nz_idx[nz] = static_cast<uint8_t>(i);
            out.nz_val[nz] = weights[i];
            ++nz;
        }
    }
    out.nz_count = static_cast<uint8_t>(nz);
    return out;
}

void S7SparseEthicWeights::unpack_to(int64_t* out_weights) const noexcept {
    if (!out_weights || ethics_count == 0u) return;
    std::memset(out_weights, 0, static_cast<size_t>(ethics_count) * sizeof(int64_t));
    for (uint32_t k = 0; k < nz_count; ++k) {
        const uint8_t idx = nz_idx[k];
        if (idx < ethics_count) {
            out_weights[idx] = nz_val[k];
        }
    }
}

uint32_t S7EthicWeightsCache::shard_index(const S7PopGroupEthicKey& key) noexcept {
    const uint64_t h = splitmix64(
        (static_cast<uint64_t>(key.colony_handle) << 32) ^
        static_cast<uint64_t>(key.species_handle) ^
        static_cast<uint64_t>(key.category_ptr) ^
        (static_cast<uint64_t>(key.use_cached_country_attr) * 0x9E3779B97F4A7C15ULL));
    return static_cast<uint32_t>(h & (kNumShards - 1u));
}

void S7EthicWeightsCache::reset() noexcept {
    for (uint32_t s = 0; s < kNumShards; ++s) {
        Shard& sh = shards_[s];
        AcquireSRWLockExclusive(&sh.lock);
        sh.hand = 0u;
        for (uint32_t w = 0; w < kWaysPerShard; ++w) {
            sh.ways[w].occupied = false;
        }
        ReleaseSRWLockExclusive(&sh.lock);
    }
}

bool S7EthicWeightsCache::lookup(
    const S7PopGroupEthicKey&     key,
    const S7ColonyOccFingerprint& live_fp,
    S7SparseEthicWeights*         out_weights,
    bool*                         out_occ_invalidated) const noexcept
{
    if (out_occ_invalidated) *out_occ_invalidated = false;
    const Shard& sh = shards_[shard_index(key)];

    AcquireSRWLockShared(&sh.lock);
    for (uint32_t w = 0; w < kWaysPerShard; ++w) {
        const WaySlot& slot = sh.ways[w];
        if (!slot.occupied) continue;
        if (slot.key == key) {
            if (slot.occ_fp == live_fp) {
                if (out_weights) *out_weights = slot.weights;
                ReleaseSRWLockShared(&sh.lock);
                return true;
            }
            if (out_occ_invalidated) *out_occ_invalidated = true;
            ReleaseSRWLockShared(&sh.lock);
            return false;
        }
    }
    ReleaseSRWLockShared(&sh.lock);
    return false;
}

void S7EthicWeightsCache::publish(
    const S7PopGroupEthicKey&     key,
    const S7ColonyOccFingerprint& live_fp,
    const S7SparseEthicWeights&   weights) noexcept
{
    if (weights.overflow != 0u) return;
    Shard& sh = shards_[shard_index(key)];

    AcquireSRWLockExclusive(&sh.lock);
    uint32_t free_way = kWaysPerShard;
    for (uint32_t w = 0; w < kWaysPerShard; ++w) {
        WaySlot& slot = sh.ways[w];
        if (slot.occupied) {
            if (slot.key == key) {
                slot.occ_fp  = live_fp;
                slot.weights = weights;
                ReleaseSRWLockExclusive(&sh.lock);
                return;
            }
        } else if (free_way == kWaysPerShard) {
            free_way = w;
        }
    }

    const uint32_t target = (free_way < kWaysPerShard) ? free_way : (sh.hand++ & (kWaysPerShard - 1u));
    WaySlot& dst = sh.ways[target];
    dst.occupied = true;
    dst.key      = key;
    dst.occ_fp   = live_fp;
    dst.weights  = weights;
    ReleaseSRWLockExclusive(&sh.lock);
}

bool s7m_is_migration_zero_pure(const uint8_t* colony) noexcept {
    if (!colony) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(colony + colony_rva::kColonyMigrationCountOff);
    return (cnt == 0);
}

bool s7m_is_pop_growth_zero_pure(const uint8_t* colony_scratch) noexcept {
    if (!colony_scratch) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(colony_scratch + colony_rva::kScratchSpeciesArrCountOff);
    if (cnt < 0) return false;
    if (cnt == 0) return true;
    const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(colony_scratch + colony_rva::kScratchSpeciesArrDataOff);
    if (!entries) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        const int64_t grown_fp = *reinterpret_cast<const int64_t*>(
            entries + static_cast<size_t>(i) * colony_rva::kScratchSpeciesEntryStride + colony_rva::kScratchGrownFpOff);
        // Exact match to 0x00ee8754: test rcx, rcx; jle 0x140ee898a
        if (grown_fp > 0) {
            return false;
        }
    }
    return true;
}

bool s7m_is_pop_assembly_zero_pure(const uint8_t* colony_scratch) noexcept {
    if (!colony_scratch) return false;
    // Exact match to 0x00ee8aed..0x00ee8b04: [rdx + 0x30] == -1 || [rdx + 0x34] == 0
    const int32_t species_h = *reinterpret_cast<const int32_t*>(colony_scratch + colony_rva::kScratchAssemblySpeciesOff);
    if (species_h == -1) return true;
    const int32_t assembled = *reinterpret_cast<const int32_t*>(colony_scratch + colony_rva::kScratchAssemblyCountOff);
    return (assembled == 0);
}

bool s7m_is_pop_decline_zero_pure(const uint8_t* colony_scratch) noexcept {
    if (!colony_scratch) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(colony_scratch + colony_rva::kScratchSpeciesArrCountOff);
    if (cnt < 0) return false;
    if (cnt == 0) return true;
    const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(colony_scratch + colony_rva::kScratchSpeciesArrDataOff);
    if (!entries) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        const int64_t decline_fp = *reinterpret_cast<const int64_t*>(
            entries + static_cast<size_t>(i) * colony_rva::kScratchSpeciesEntryStride + colony_rva::kScratchDeclineFpOff);
        // Exact match to 0x00ee95c4..0x00ee95e7:
        //   if (decline_fp <= 0) skip;
        //   int64_t q = decline_fp / 100000;
        //   if (static_cast<int32_t>(q) <= 0) skip;
        if (decline_fp > 0) {
            const int64_t q = decline_fp / colony_rva::kFixedPointOne;
            if (static_cast<int32_t>(q) > 0) {
                return false;
            }
        }
    }
    return true;
}

uint8_t s7m_inspect_zero_rate_gates_pure(const uint8_t* colony, const uint8_t* colony_scratch) noexcept {
    uint8_t mask = 0u;
    if (s7m_is_migration_zero_pure(colony))        mask |= kS7GateMigrationZero;
    if (s7m_is_pop_growth_zero_pure(colony_scratch))   mask |= kS7GateGrowthZero;
    if (s7m_is_pop_assembly_zero_pure(colony_scratch)) mask |= kS7GateAssemblyZero;
    if (s7m_is_pop_decline_zero_pure(colony_scratch))  mask |= kS7GateDeclineZero;
    return mask;
}

int64_t s7m_finalize_ethic_weights_pure(
    int64_t* weights,
    int32_t  ethics_count,
    int64_t  min_threshold) noexcept
{
    if (!weights || ethics_count <= 0) return 0;
    int64_t raw_sum        = 0;
    int64_t filtered_total = 0;
    for (int32_t i = 0; i < ethics_count; ++i) {
        const int64_t w = weights[i];
        raw_sum += w;
        if (w >= min_threshold) {
            filtered_total += w;
        }
    }
    // Exact match to 0x0074933d..0x00749371:
    //   if (*out_total <= 0) *out_total = raw_sum (leaving sub-threshold weights intact);
    //   else zero out every weight < min_threshold.
    if (filtered_total <= 0) {
        return raw_sum;
    }
    for (int32_t i = 0; i < ethics_count; ++i) {
        if (weights[i] < min_threshold) {
            weights[i] = 0;
        }
    }
    return filtered_total;
}

void s7m_compute_pool_topology(
    const MtContext& ctx,
    int              requested_threads,
    uint32_t*        out_threads,
    uint64_t*        out_affinity_mask) noexcept
{
    uint32_t threads = 4u;
    uint64_t mask    = 0ULL;

    if (ctx.is_asymmetric_vcache && ctx.vcache_ccd_mask != 0ULL) {
        // Asymmetric 3D V-Cache Dual-CCD (7950X3D / 9950X3D): pin Stage-1 short
        // simulation workers to the 96 MB V-Cache CCD0 to eliminate cross-CCD IF latency.
        mask = ctx.vcache_ccd_mask;
        const uint32_t ccd0_lp = count_bits64(ctx.vcache_ccd_mask);
        threads = (ccd0_lp > 8u) ? 8u : (ccd0_lp > 0u ? ccd0_lp : 4u);
    } else {
        // Single-CCD (7800X3D / 9800X3D) or Symmetric Non-X3D Dual-CCD (9900X / 9950X):
        // Never artificially starve symmetric dual-CCD CPUs to a single CCD!
        mask = 0ULL;
        const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
        threads = (phys > 8u) ? 8u : phys;
    }

    if (requested_threads > 0) {
        threads = static_cast<uint32_t>(requested_threads > 16 ? 16 : requested_threads);
    }
    if (out_threads)       *out_threads       = threads;
    if (out_affinity_mask) *out_affinity_mask = mask;
}

bool run_s7m_colony_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    if (items_per_batch == 0u) return true;
    S7mColonyWorkerPool test_pool;
    test_pool.configure(num_threads, 0ULL, true);

    struct SelfTestCtx {
        std::atomic<int32_t>  next_idx{0};
        int32_t               total = 0;
        std::vector<uint32_t> counts;
    };

    auto worker_cb = [](void* raw, uint32_t /*widx*/, uint32_t /*nw*/) {
        auto* c = static_cast<SelfTestCtx*>(raw);
        for (;;) {
            const int32_t base = c->next_idx.fetch_add(3, std::memory_order_relaxed);
            if (base >= c->total) break;
            const int32_t end = (base + 3 < c->total) ? (base + 3) : c->total;
            for (int32_t i = base; i < end; ++i) {
                ++c->counts[static_cast<size_t>(i)];
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        SelfTestCtx ctx{};
        ctx.total = static_cast<int32_t>(items_per_batch);
        ctx.counts.assign(items_per_batch, 0u);
        const uint32_t width = ((b & 1u) == 0u) ? num_threads : ((num_threads > 2u) ? (num_threads / 2u) : 1u);
        if (!test_pool.try_acquire_dispatch()) {
            ok = false;
            break;
        }
        test_pool.run_parallel_locked(worker_cb, &ctx, width);
        test_pool.release_dispatch();

        for (uint32_t i = 0; i < items_per_batch; ++i) {
            if (ctx.counts[i] != 1u) {
                ok = false;
                break;
            }
        }
        if (!ok) break;

        // Exercise clean shutdown -> lazy restart on the same pool instance
        if (b + 1u == (num_batches / 2u)) {
            test_pool.shutdown(false);
        }
    }

    test_pool.shutdown(false);
    return ok;
}

// ============================================================================
// Telemetry & Hermetic Test Entry Points
// ============================================================================

S7ColonyStatsSnapshot get_s7m_colony_stats() noexcept {
    S7ColonyStatsSnapshot s{};
    s.enabled         = g_s7c.enabled;
    s.installed       = g_s7c.installed;
    s.hooks_ok        = g_s7c.hooks_ok;
    s.hooks_failed    = g_s7c.hooks_failed;
    s.worker_threads  = g_s7c.pool.total_threads();
    s.verify_limit    = g_s7c.verify_limit;
    s.verify_checks   = g_s7c.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches = g_s7c.verify_mismatches.load(std::memory_order_relaxed);

    uint32_t n = g_tls_stats_count.load(std::memory_order_relaxed);
    if (n > kMaxS7ColonyStatThreads) n = static_cast<uint32_t>(kMaxS7ColonyStatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        const S7ColonyThreadStats& t = g_tls_stats[i];
        s.monthly_batches                 += t.monthly_batches;
        s.stage1_parallel_batches         += t.stage1_parallel_batches;
        s.stage1_colonies_inspected       += t.stage1_colonies_inspected;
        s.stage1_ethic_prewarmed          += t.stage1_ethic_prewarmed;
        s.stage2_colonies_committed       += t.stage2_colonies_committed;
        s.stage2_occ_valid_colonies       += t.stage2_occ_valid_colonies;
        s.stage2_occ_invalidated_colonies += t.stage2_occ_invalidated_colonies;
        s.ethic_calls                     += t.ethic_calls;
        s.ethic_cache_hits                += t.ethic_cache_hits;
        s.ethic_cache_misses              += t.ethic_cache_misses;
        s.ethic_occ_invalidations         += t.ethic_occ_invalidations;
        s.ethic_fast_evals                += t.ethic_fast_evals;
        s.ethic_fallbacks                 += t.ethic_fallbacks;
        s.migration_fast_skips            += t.migration_fast_skips;
        s.migration_active_runs           += t.migration_active_runs;
        s.growth_fast_skips               += t.growth_fast_skips;
        s.growth_active_runs              += t.growth_active_runs;
        s.assembly_fast_skips             += t.assembly_fast_skips;
        s.assembly_active_runs            += t.assembly_active_runs;
        s.decline_fast_skips              += t.decline_fast_skips;
        s.decline_active_runs             += t.decline_active_runs;
    }
    return s;
}

void reset_s7m_colony_state_for_test() noexcept {
    g_s7c.ethic_cache.reset();
    g_s7c.stage1_items.clear();
    g_s7c.handle_to_stage1_idx.clear();
    g_s7c.in_colony_monthly = false;
    g_s7c.stage1_pending    = false;
    g_s7c.cur_colony_mgr    = nullptr;
    g_s7c.verify_checks.store(0u, std::memory_order_relaxed);
    g_s7c.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s7c.verify_logs.store(0u, std::memory_order_relaxed);

    uint32_t n = g_tls_stats_count.load(std::memory_order_relaxed);
    if (n > kMaxS7ColonyStatThreads) n = static_cast<uint32_t>(kMaxS7ColonyStatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        g_tls_stats[i] = S7ColonyThreadStats{};
    }
}

void configure_s7m_colony_test_env(const S7ColonyTestEnv* env) noexcept {
    g_s7c.pool.shutdown(false);
    reset_s7m_colony_state_for_test();

    if (!env) {
        g_s7c.test_mode = false;
        g_s7c.enabled   = false;
        g_s7c.test_env  = S7ColonyTestEnv{};
        return;
    }

    g_s7c.test_mode     = true;
    g_s7c.enabled       = true;
    g_s7c.installed     = true;
    g_s7c.enable_stage1 = true;
    g_s7c.enable_gates  = true;
    g_s7c.enable_ethic  = true;
    g_s7c.exe_base      = 0;
    g_s7c.test_env      = *env;
    g_s7c.verify_limit  = env->verify_limit;

    g_s7c.orig_colony_mgr_monthly = env->orig_colony_mgr_monthly;
    g_s7c.orig_colony_serial      = env->orig_colony_serial;
    g_s7c.orig_migration          = env->orig_migration;
    g_s7c.orig_pop_growth         = env->orig_pop_growth;
    g_s7c.orig_pop_assembly       = env->orig_pop_assembly;
    g_s7c.orig_pop_decline        = env->orig_pop_decline;
    g_s7c.orig_calc_ethic_weights = env->orig_calc_ethic_weights;

    g_s7c.fn_get_pg_owner_country = env->fn_get_pg_owner_country;
    g_s7c.fn_ethic_pop_attr       = env->fn_ethic_pop_attr;
    g_s7c.fn_ethic_country_attr   = env->fn_ethic_country_attr;
    g_s7c.fn_ethic_apply_pop_mods = env->fn_ethic_apply_pop_mods;
    g_s7c.fn_pdx_i64_push_back    = env->fn_pdx_i64_push_back;
    g_s7c.fn_planet_get_coord     = env->fn_planet_get_coord;
    g_s7c.fn_global_rng           = env->fn_global_rng;
    g_s7c.fn_debug_tracker        = nullptr;
    g_s7c.fn_debug_tls_slot       = nullptr;

    g_s7c.pool.configure(env->worker_threads > 0u ? env->worker_threads : 4u, 0ULL, true);
}

void test_invoke_colony_mgr_monthly(void* mgr, const uint32_t* p_date, const uint32_t* rand_arr) noexcept {
    detour_colony_mgr_monthly(mgr, p_date, rand_arr);
}

void test_invoke_colony_monthly_serial(void* colony, void* scratch, const uint32_t* rand_arr) noexcept {
    detour_colony_monthly_serial(colony, scratch, rand_arr);
}

void test_invoke_colony_migration(void* colony) noexcept {
    detour_colony_migration(colony);
}

uint8_t test_invoke_colony_pop_growth(void* colony, void* scratch) noexcept {
    return detour_colony_pop_growth(colony, scratch);
}

uint8_t test_invoke_colony_pop_assembly(void* colony, void* scratch) noexcept {
    return detour_colony_pop_assembly(colony, scratch);
}

uint8_t test_invoke_colony_pop_decline(void* colony, void* scratch) noexcept {
    return detour_colony_pop_decline(colony, scratch);
}

void test_invoke_calc_pop_ethic_weights(void* pop_group, void* out_weights, int64_t* out_total, uint8_t use_cached) noexcept {
    detour_calc_pop_ethic_weights(pop_group, out_weights, out_total, use_cached);
}

bool test_corrupt_cached_ethic_entry(const void* pop_group, uint8_t use_cached, int64_t bad_total) noexcept {
    if (!pop_group) return false;
    const S7PopGroupEthicKey key = extract_pop_group_ethic_key(
        static_cast<const uint8_t*>(pop_group), use_cached);
    const uint8_t* c_pool = get_colony_pool();
    void* null_col        = get_null_colony();
    const uint8_t* colony = resolve_pool_entity<colony_rva::kColonyHandleOff>(c_pool, null_col, key.colony_handle);
    S7ColonyOccFingerprint fp{};
    if (!colony || !compute_colony_occ_fingerprint(colony, &fp, nullptr)) {
        return false;
    }
    S7SparseEthicWeights existing{};
    bool occ_inv = false;
    if (!g_s7c.ethic_cache.lookup(key, fp, &existing, &occ_inv)) {
        return false;
    }
    existing.total_weight = bad_total;
    g_s7c.ethic_cache.publish(key, fp, existing);
    return true;
}

// ============================================================================
// Stage 7A Slice 3 Module Lifecycle Entry Points
// ============================================================================

OptModuleResult init_s7m_colony(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s7m_colony";

    const bool master = mts_env_bool(L"MTS_OPT_S7_MONTHLY", false);
    const bool sub_alias = mts_env_bool(L"MTS_OPT_S7M_COLONY", master);
    const bool colony_on = mts_env_bool(L"MTS_OPT_S7_MONTHLY_COLONY", sub_alias);
    if (!colony_on) {
        g_s7c.enabled   = false;
        g_s7c.installed = false;
        res.enabled     = false;
        res.installed   = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S7_MONTHLY=0)");
        return res;
    }

    g_s7c.test_mode     = false;
    g_s7c.enabled       = true;
    g_s7c.installed     = false;
    g_s7c.exe_base      = ctx.exe_base;
    g_s7c.log_fn        = ctx.log_fn;
    g_s7c.hooks_ok      = 0u;
    g_s7c.hooks_failed  = 0u;
    g_s7c.enable_stage1 = mts_env_bool(L"MTS_OPT_S7M_COLONY_STAGE1", false);
    g_s7c.enable_gates  = mts_env_bool(L"MTS_OPT_S7M_COLONY_GATES",  true);
    g_s7c.enable_ethic  = mts_env_bool(L"MTS_OPT_S7M_COLONY_ETHIC",  true);

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S7_MONTHLY_VERIFY", vbuf, _countof(vbuf));
    g_s7c.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_verify_limit_str(vbuf) : 0u;
    g_s7c.verify_checks.store(0u, std::memory_order_relaxed);
    g_s7c.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s7c.verify_logs.store(0u, std::memory_order_relaxed);

    const int req_threads = mts_env_int(L"MTS_OPT_S7M_COLONY_THREADS", 0);
    uint32_t pool_threads = 4u;
    uint64_t pool_mask    = 0ULL;
    s7m_compute_pool_topology(ctx, req_threads, &pool_threads, &pool_mask);
    g_s7c.pool.configure(pool_threads, pool_mask, ctx.is_amd_cpu);
    g_s7c.ethic_cache.reset();

    const uintptr_t base = ctx.exe_base;
    g_s7c.fn_get_pg_owner_country = reinterpret_cast<GetPgOwnerCountryFn>(base + colony_rva::kGetPopGroupOwnerCountry);
    g_s7c.fn_ethic_pop_attr       = reinterpret_cast<EthicCalcPopAttrFn>(base + colony_rva::kEthicCalcPopAttraction);
    g_s7c.fn_ethic_country_attr   = reinterpret_cast<EthicCalcCountryAttrFn>(base + colony_rva::kEthicCalcCountryAttraction);
    g_s7c.fn_ethic_apply_pop_mods = reinterpret_cast<EthicApplyPopModsFn>(base + colony_rva::kEthicApplyPopModifiers);
    g_s7c.fn_pdx_i64_push_back    = reinterpret_cast<PdxArrayI64PushBackFn>(base + colony_rva::kPdxArrayI64PushBack);
    g_s7c.fn_planet_get_coord     = reinterpret_cast<PlanetGetCoordObjFn>(base + colony_rva::kPlanetGetCoordObj);
    g_s7c.fn_global_rng           = reinterpret_cast<GlobalRngDrawFn>(base + colony_rva::kGlobalRngDraw);
    g_s7c.fn_debug_tracker        = reinterpret_cast<DebugTrackerGetterFn>(base + colony_rva::kDebugTrackerGetter);
    g_s7c.fn_debug_tls_slot       = reinterpret_cast<DebugTrackerTlsSlotFn>(base + colony_rva::kDebugTrackerTlsSlotGetter);

    const HookTxMark tx = mts_hook_tx_begin();

    auto install_hook = [&](const char* name, uint32_t rva, void* detour_fn, void** out_orig, const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, base + rva, detour_fn, out_orig, sig, sig_len)) {
            ++g_s7c.hooks_ok;
        } else {
            ++g_s7c.hooks_failed;
        }
    };

    install_hook("S7M5a_ColonyMgrMonthly", colony_rva::kColonyMgrMonthly,
                 reinterpret_cast<void*>(&detour_colony_mgr_monthly),
                 reinterpret_cast<void**>(&g_s7c.orig_colony_mgr_monthly),
                 kSigColonyMgrMonthly, sizeof(kSigColonyMgrMonthly));

    install_hook("S7M5b_ColonyMonthlySerial", colony_rva::kColonyMonthlySerial,
                 reinterpret_cast<void*>(&detour_colony_monthly_serial),
                 reinterpret_cast<void**>(&g_s7c.orig_colony_serial),
                 kSigColonyMonthlySerial, sizeof(kSigColonyMonthlySerial));

    if (g_s7c.enable_gates) {
        install_hook("S7M5c_ColonyMigration", colony_rva::kColonyMigration,
                     reinterpret_cast<void*>(&detour_colony_migration),
                     reinterpret_cast<void**>(&g_s7c.orig_migration),
                     kSigColonyMigration, sizeof(kSigColonyMigration));

        install_hook("S7M5d_ColonyPopGrowth", colony_rva::kColonyPopGrowth,
                     reinterpret_cast<void*>(&detour_colony_pop_growth),
                     reinterpret_cast<void**>(&g_s7c.orig_pop_growth),
                     kSigColonyPopGrowth, sizeof(kSigColonyPopGrowth));

        install_hook("S7M5e_ColonyPopAssembly", colony_rva::kColonyPopAssembly,
                     reinterpret_cast<void*>(&detour_colony_pop_assembly),
                     reinterpret_cast<void**>(&g_s7c.orig_pop_assembly),
                     kSigColonyPopAssembly, sizeof(kSigColonyPopAssembly));

        install_hook("S7M5f_ColonyPopDecline", colony_rva::kColonyPopDecline,
                     reinterpret_cast<void*>(&detour_colony_pop_decline),
                     reinterpret_cast<void**>(&g_s7c.orig_pop_decline),
                     kSigColonyPopDecline, sizeof(kSigColonyPopDecline));
    }

    if (g_s7c.enable_ethic) {
        install_hook("S7M5g_CalcPopEthicWeights", colony_rva::kCalcPopEthicWeights,
                     reinterpret_cast<void*>(&detour_calc_pop_ethic_weights),
                     reinterpret_cast<void**>(&g_s7c.orig_calc_ethic_weights),
                     kSigCalcPopEthicWeights, sizeof(kSigCalcPopEthicWeights));
    }

    if (g_s7c.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s7c.orig_colony_mgr_monthly = nullptr;
        g_s7c.orig_colony_serial      = nullptr;
        g_s7c.orig_migration          = nullptr;
        g_s7c.orig_pop_growth         = nullptr;
        g_s7c.orig_pop_assembly       = nullptr;
        g_s7c.orig_pop_decline        = nullptr;
        g_s7c.orig_calc_ethic_weights = nullptr;
        g_s7c.enable_stage1           = false;
        g_s7c.enable_gates            = false;
        g_s7c.enable_ethic            = false;
        g_s7c.hooks_ok                = 0u;
    }

    g_s7c.installed  = (g_s7c.hooks_ok > 0u && g_s7c.hooks_failed == 0u);
    res.enabled      = true;
    res.installed    = g_s7c.installed;
    res.hooks_ok     = g_s7c.hooks_ok;
    res.hooks_failed = g_s7c.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "threads=%u stage1=%d gates=%d ethic_occ=%d verify=%llu",
        g_s7c.pool.total_threads(),
        g_s7c.enable_stage1 ? 1 : 0,
        g_s7c.enable_gates ? 1 : 0,
        g_s7c.enable_ethic ? 1 : 0,
        static_cast<unsigned long long>(g_s7c.verify_limit));
    return res;
}

void shutdown_s7m_colony(bool process_terminating) {
    if (!g_s7c.enabled && !g_s7c.test_mode) return;
    g_s7c.pool.shutdown(process_terminating);
    if (!process_terminating) {
        g_s7c.ethic_cache.reset();
        g_s7c.stage1_items.clear();
        g_s7c.stage1_items.shrink_to_fit();
        g_s7c.handle_to_stage1_idx.clear();
        g_s7c.handle_to_stage1_idx.shrink_to_fit();
    }
    g_s7c.installed = false;
    g_s7c.test_mode = false;
}

void append_s7m_colony_json(char* buf, size_t buf_cap, size_t* pos) {
    const S7ColonyStatsSnapshot s = get_s7m_colony_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"worker_threads\": %u, \"monthly_batches\": %llu, "
        "\"stage1_parallel_batches\": %llu, \"stage1_colonies_inspected\": %llu, "
        "\"stage1_ethic_prewarmed\": %llu, \"stage2_colonies_committed\": %llu, "
        "\"stage2_occ_valid_colonies\": %llu, \"stage2_occ_invalidated_colonies\": %llu, "
        "\"ethic_calls\": %llu, \"ethic_cache_hits\": %llu, \"ethic_cache_misses\": %llu, "
        "\"ethic_occ_invalidations\": %llu, \"ethic_fast_evals\": %llu, \"ethic_fallbacks\": %llu, "
        "\"migration_fast_skips\": %llu, \"migration_active_runs\": %llu, "
        "\"growth_fast_skips\": %llu, \"growth_active_runs\": %llu, "
        "\"assembly_fast_skips\": %llu, \"assembly_active_runs\": %llu, "
        "\"decline_fast_skips\": %llu, \"decline_active_runs\": %llu, "
        "\"verify_limit\": %llu, \"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        static_cast<unsigned long long>(s.monthly_batches),
        static_cast<unsigned long long>(s.stage1_parallel_batches),
        static_cast<unsigned long long>(s.stage1_colonies_inspected),
        static_cast<unsigned long long>(s.stage1_ethic_prewarmed),
        static_cast<unsigned long long>(s.stage2_colonies_committed),
        static_cast<unsigned long long>(s.stage2_occ_valid_colonies),
        static_cast<unsigned long long>(s.stage2_occ_invalidated_colonies),
        static_cast<unsigned long long>(s.ethic_calls),
        static_cast<unsigned long long>(s.ethic_cache_hits),
        static_cast<unsigned long long>(s.ethic_cache_misses),
        static_cast<unsigned long long>(s.ethic_occ_invalidations),
        static_cast<unsigned long long>(s.ethic_fast_evals),
        static_cast<unsigned long long>(s.ethic_fallbacks),
        static_cast<unsigned long long>(s.migration_fast_skips),
        static_cast<unsigned long long>(s.migration_active_runs),
        static_cast<unsigned long long>(s.growth_fast_skips),
        static_cast<unsigned long long>(s.growth_active_runs),
        static_cast<unsigned long long>(s.assembly_fast_skips),
        static_cast<unsigned long long>(s.assembly_active_runs),
        static_cast<unsigned long long>(s.decline_fast_skips),
        static_cast<unsigned long long>(s.decline_active_runs),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace s7m
} // namespace mts
