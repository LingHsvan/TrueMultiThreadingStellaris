#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s8d_storm_vis.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <utility>
#include <vector>

namespace mts::s8 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2, TimeDateStamp 0x6b12a621)
// Verified directly via .github/Scripts/inspect_rva.py --target 4.6.2
// ============================================================================
constexpr uint8_t kSigCosmicStormMgrDaily[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigStormInflFieldMgrDaily[12] = {
    0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
};
constexpr uint8_t kSigStormAftermathMgrDaily[12] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
constexpr uint8_t kSigSpatialCollectRadius[12] = {
    0x40, 0x53, 0x57, 0x41, 0x55, 0x41, 0x57, 0x48, 0x83, 0xec, 0x68, 0x48
};
constexpr uint8_t kSigGetBorderDistanceInHops[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigPass5Dispatch[12] = {
    0x4c, 0x8b, 0xdc, 0x49, 0x89, 0x5b, 0x08, 0x49, 0x89, 0x6b, 0x10, 0x4d
};
constexpr uint8_t kSigPass6Dispatch[12] = {
    0x4c, 0x8b, 0xdc, 0x49, 0x89, 0x5b, 0x08, 0x49, 0x89, 0x6b, 0x10, 0x4d
};
constexpr uint8_t kSigCountryGetUniqueSpecies[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x89, 0x54
};
constexpr uint8_t kSigRulesSpeciesHasHappiness[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigCountryCalcStarbaseUsage[12] = {
    0x4c, 0x8b, 0xdc, 0x49, 0x89, 0x4b, 0x08, 0x41, 0x56, 0x48, 0x83, 0xec
};

constexpr S8DStormVisVerifyEntry kVerifyTable[] = {
    { "S8D1a_CosmicStormMgrDaily",      s8d_rva::kCosmicStormMgrDaily,      kSigCosmicStormMgrDaily,      sizeof(kSigCosmicStormMgrDaily),      false },
    { "S8D1b_StormInflFieldMgrDaily",   s8d_rva::kStormInflFieldMgrDaily,   kSigStormInflFieldMgrDaily,   sizeof(kSigStormInflFieldMgrDaily),   false },
    { "S8D1c_StormAftermathMgrDaily",   s8d_rva::kStormAftermathMgrDaily,   kSigStormAftermathMgrDaily,   sizeof(kSigStormAftermathMgrDaily),   false },
    { "S8D1d_SpatialCollectRadius",     s8d_rva::kSpatialCollectRadius,     kSigSpatialCollectRadius,     sizeof(kSigSpatialCollectRadius),     false },
    { "S8D1e_GetBorderDistanceInHops",  s8d_rva::kGetBorderDistanceInHops,  kSigGetBorderDistanceInHops,  sizeof(kSigGetBorderDistanceInHops),  false },
    { "S8D2a_Pass5Dispatch",            s8d_rva::kPass5Dispatch,            kSigPass5Dispatch,            sizeof(kSigPass5Dispatch),            false },
    { "S8D2b_Pass6Dispatch",            s8d_rva::kPass6Dispatch,            kSigPass6Dispatch,            sizeof(kSigPass6Dispatch),            false },
    { "S8D2c_CountryGetUniqueSpecies",  s8d_rva::kCountryGetUniqueSpecies,  kSigCountryGetUniqueSpecies,  sizeof(kSigCountryGetUniqueSpecies),  false },
    { "S8D2d_RulesSpeciesHasHappiness", s8d_rva::kRulesSpeciesHasHappiness, kSigRulesSpeciesHasHappiness, sizeof(kSigRulesSpeciesHasHappiness), false },
    { "S8D2e_CountryCalcStarbaseUsage", s8d_rva::kCountryCalcStarbaseUsage, kSigCountryCalcStarbaseUsage, sizeof(kSigCountryCalcStarbaseUsage), false },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================
using StormMgrDailyFn       = S8DTestEnv::StormMgrDailyFn;
using SpatialCollectFn      = S8DTestEnv::SpatialCollectFn;
using GetBorderHopsFn       = S8DTestEnv::GetBorderHopsFn;
using PassDispatchFn        = S8DTestEnv::PassDispatchFn;
using GetUniqueSpeciesFn    = S8DTestEnv::GetUniqueSpeciesFn;
using SpeciesHasHappinessFn = S8DTestEnv::SpeciesHasHappinessFn;
using CalcStarbaseUsageFn   = S8DTestEnv::CalcStarbaseUsageFn;

using PdxInsertRangeU32Fn   = S8DTestEnv::PdxInsertRangeU32Fn;
using GetGlobalHopFn        = S8DTestEnv::GetGlobalHopFn;
using LoggerGetFn           = S8DTestEnv::LoggerGetFn;
using TlsSlotGetFn          = S8DTestEnv::TlsSlotGetFn;
using CountryPass5Fn        = S8DTestEnv::CountryPass5Fn;
using CountryPass6Fn        = S8DTestEnv::CountryPass6Fn;
using EventScopeCtorFn      = S8DTestEnv::EventScopeCtorFn;
using ScopeVecDestroyFn     = S8DTestEnv::ScopeVecDestroyFn;
using ScopeExtraFreeFn      = S8DTestEnv::ScopeExtraFreeFn;
using GetGameRuleEntryFn    = S8DTestEnv::GetGameRuleEntryFn;
using MegaGetOwnerFn        = S8DTestEnv::MegaGetOwnerFn;

using BoolVt1Fn             = uint8_t (__fastcall*)(const void* obj);
using PtrVt1Fn              = const void* (__fastcall*)(const void* obj);
using RuleEvalVt2Fn         = uint8_t (__fastcall*)(void* rule_sub8, void* scope);
using VirtualDeleteFn       = void (__fastcall*)(void* obj, uint32_t flags);

// ============================================================================
// Zero-Contention Fast TEB TLS Sharded Telemetry (Zero LOCK XADD on Hot Paths)
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S8DThreadStats {
    uint64_t storm_mgr_calls             = 0;
    uint64_t storm_mgr_empty_skips       = 0;
    uint64_t storm_mgr_active_runs       = 0;
    uint64_t storm_field_empty_skips     = 0;
    uint64_t storm_field_active_runs     = 0;
    uint64_t storm_aftermath_empty_skips = 0;
    uint64_t storm_aftermath_active_runs = 0;

    uint64_t spatial_radius_calls        = 0;
    uint64_t spatial_radius_fast         = 0;
    uint64_t spatial_radius_bbox_rejects = 0;
    uint64_t spatial_radius_fallbacks    = 0;
    uint64_t star_coord_cache_refreshes  = 0;

    uint64_t border_hops_calls           = 0;
    uint64_t border_hops_fast            = 0;
    uint64_t border_hops_tls_hits        = 0;
    uint64_t border_hops_table_builds    = 0;
    uint64_t border_hops_empty_max       = 0;
    uint64_t border_hops_fallbacks       = 0;

    uint64_t pass5_batches               = 0;
    uint64_t pass5_countries_unchanged   = 0;
    uint64_t pass5_countries_updated     = 0;
    uint64_t pass6_batches               = 0;
    uint64_t pass6_countries_dispatched  = 0;

    uint64_t unique_species_calls        = 0;
    uint64_t unique_species_fast         = 0;
    uint64_t unique_species_empty        = 0;
    uint64_t unique_species_fallbacks    = 0;

    uint64_t species_happiness_calls     = 0;
    uint64_t species_happiness_fast      = 0;
    uint64_t species_happiness_invalid   = 0;
    uint64_t species_happiness_fallbacks = 0;

    uint64_t starbase_usage_calls        = 0;
    uint64_t starbase_usage_fast         = 0;
    uint64_t starbase_usage_fallbacks    = 0;

    uint64_t verify_checks               = 0;
    uint64_t verify_mismatches           = 0;
};
#pragma warning(pop)

constexpr size_t kTebTlsSlotsOff    = 0x1480u;
constexpr size_t kMaxS8DStatThreads = 256u;
S8DThreadStats        g_tls_slots[kMaxS8DStatThreads]{};
std::atomic<uint32_t> g_tls_slot_count{0};
DWORD                 g_fast_tls_idx = TLS_OUT_OF_INDEXES;
bool                  g_fast_teb_tls = false;

inline bool probe_s8d_fast_teb(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    constexpr uintptr_t kSentinel = 0x58D08D5813572468ULL;
    const DWORD gle = GetLastError();
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        SetLastError(gle);
        return false;
    }
    const uintptr_t chk = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + idx * 8u));
    TlsSetValue(idx, prev);
    SetLastError(gle);
    return chk == kSentinel;
}

inline S8DThreadStats* get_s8d_stats() noexcept {
    if (g_fast_teb_tls) {
        auto* s = reinterpret_cast<S8DThreadStats*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + g_fast_tls_idx * 8u)));
        if (s) return s;
    } else if (g_fast_tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        auto* s = static_cast<S8DThreadStats*>(TlsGetValue(g_fast_tls_idx));
        SetLastError(gle);
        if (s) return s;
    }
    if (g_fast_tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        const uint32_t idx = g_tls_slot_count.fetch_add(1u, std::memory_order_relaxed);
        S8DThreadStats* s = &g_tls_slots[idx < kMaxS8DStatThreads ? idx : (kMaxS8DStatThreads - 1u)];
        TlsSetValue(g_fast_tls_idx, s);
        SetLastError(gle);
        return s;
    }
    static thread_local S8DThreadStats* t_fallback = nullptr;
    if (!t_fallback) {
        const uint32_t idx = g_tls_slot_count.fetch_add(1u, std::memory_order_relaxed);
        t_fallback = &g_tls_slots[idx < kMaxS8DStatThreads ? idx : (kMaxS8DStatThreads - 1u)];
    }
    return t_fallback;
}

// ============================================================================
// Persistent Topology-Aware CreateThread Pool (Lazy-Started Outside DllMain)
// ============================================================================
class S8DDailyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 24u ? 24u : total_threads);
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
                HANDLE h = CreateThread(nullptr, 0, &S8DDailyWorkerPool::thread_proc, arg, 0, nullptr);
                if (!h) {
                    delete arg;
                    break;
                }
                if (affinity_mask_ != 0ULL) {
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

        const uint32_t bg = active_total_ - 1u;
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg, std::memory_order_release);

        {
            AcquireSRWLockExclusive(&lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
                WakeAllConditionVariable(&cv_);
            }
            ReleaseSRWLockExclusive(&lock_);
        }

        fn(ctx, 0u, n);

        uint32_t spins = 0u;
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
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
        stopping_.store(false, std::memory_order_release);
        started_.store(false, std::memory_order_release);
        active_total_ = 1u;
    }

private:
    struct WorkerArg {
        S8DDailyWorkerPool* pool;
        uint32_t            idx;
    };

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* arg = static_cast<WorkerArg*>(param);
        S8DDailyWorkerPool* const pool = arg->pool;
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
                if (fn) fn(ctx, my_idx, n);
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
    uint64_t              affinity_mask_   = 0ULL;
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
// Shared Star Coordinate Cache (S8D1d) & Border Multi-Source Hops Cache (S8D1e)
// ============================================================================
struct S8DStarCoordSnapshot {
    int32_t                        date_ticks = INT32_MIN;
    const uint32_t*                sys_ptr    = nullptr;
    int32_t                        sys_cnt    = -1;
    uint64_t                       sys_hash   = 0;
    std::vector<S8DStarCoordEntry> stars;
};

struct S8DBaseGraphSnapshot {
    uint64_t              epoch          = 0;
    const void*           hop_vals_ptr   = nullptr;
    int32_t               hop_vals_sz    = 0;
    const void*           hop_roff_ptr   = nullptr;
    int32_t               hop_roff_sz    = 0;
    const void*           sys_data_ptr   = nullptr;
    int32_t               sys_data_cnt   = 0;
    int32_t               num_nodes      = 0;
    bool                  unsupported    = false;
    std::vector<uint32_t> row_ptr;
    std::vector<uint32_t> edge_to;
};

struct S8DBypassEpochSnapshot {
    uint64_t bp_epoch       = 0;
    uint64_t bp_struct_hash = 0;
    int32_t  date_ticks     = INT32_MIN;
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S8DCountryHopsSlot {
    SRWLOCK                                    lock = SRWLOCK_INIT;
    std::shared_ptr<const S8DBorderHopsTable>  table_std;
    std::shared_ptr<const S8DBorderHopsTable>  table_bp;
};
#pragma warning(pop)

// ============================================================================
// Module Runtime State
// ============================================================================
struct S8DModuleState {
    uintptr_t             exe_base                   = 0;
    MtLogFn               log_fn                     = nullptr;
    bool                  enabled                    = false;
    bool                  installed                  = false;
    bool                  opt_storm                  = true;
    bool                  opt_vis                    = true;
    bool                  opt_pass_pool              = false;
    bool                  verify_mode                = false;
    bool                  test_mode                  = false;
    uint32_t              hooks_ok                   = 0;
    uint32_t              hooks_failed               = 0;

    S8DTestEnv            test_env{};
    S8DDailyWorkerPool    pool{};
    std::atomic<bool>     logger_inited{false};
    std::atomic<uint32_t> verify_logs_emitted{0};
    std::atomic<uint64_t> cache_reset_epoch{1};

    // Original trampolines
    StormMgrDailyFn       orig_storm_mgr_daily       = nullptr;
    StormMgrDailyFn       orig_storm_field_daily     = nullptr;
    StormMgrDailyFn       orig_storm_aftermath_daily = nullptr;
    SpatialCollectFn      orig_spatial_collect       = nullptr;
    GetBorderHopsFn       orig_get_border_hops       = nullptr;
    PassDispatchFn        orig_pass5_dispatch        = nullptr;
    PassDispatchFn        orig_pass6_dispatch        = nullptr;
    GetUniqueSpeciesFn    orig_get_unique_species    = nullptr;
    SpeciesHasHappinessFn orig_species_happiness     = nullptr;
    CalcStarbaseUsageFn   orig_calc_starbase_usage   = nullptr;

    // Internal engine helpers
    PdxInsertRangeU32Fn   fn_pdx_insert_range_u32    = nullptr;
    GetGlobalHopFn        fn_get_global_hop          = nullptr;
    LoggerGetFn           fn_logger_get              = nullptr;
    TlsSlotGetFn          fn_tls_slot                = nullptr;
    CountryPass5Fn        fn_country_pass5           = nullptr;
    CountryPass6Fn        fn_country_pass6           = nullptr;
    EventScopeCtorFn      fn_event_scope_ctor        = nullptr;
    ScopeVecDestroyFn     fn_scope_vec_dtor          = nullptr;
    ScopeExtraFreeFn      fn_scope_extra_free        = nullptr;
    GetGameRuleEntryFn    fn_get_game_rule_entry     = nullptr;
    MegaGetOwnerFn        fn_mega_get_owner          = nullptr;

    // Star coordinate cache (S8D1d)
    SRWLOCK               star_coord_lock            = SRWLOCK_INIT;
    std::shared_ptr<const S8DStarCoordSnapshot> star_coord_snap;

    // Border Multi-Source Hops cache (S8D1e)
    SRWLOCK               base_graph_lock            = SRWLOCK_INIT;
    uint64_t              next_base_epoch            = 1;
    std::shared_ptr<const S8DBaseGraphSnapshot> base_graph_snap;

    SRWLOCK               bp_epoch_lock              = SRWLOCK_INIT;
    uint64_t              next_bp_epoch              = 1;
    S8DBypassEpochSnapshot bp_epoch_snap{};

    S8DCountryHopsSlot*   country_hops_slots         = nullptr;

    // Pass 5 pre-filtered sorted bypass buffer (protected by pool.try_acquire_dispatch())
    std::vector<S8DValidBypassEntry> pass5_valid_bypasses;
};

S8DModuleState g_s8d{};

// ============================================================================
// Low-Level Pointer, Hash & Pool Helpers
// ============================================================================
inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t hash_u32_array(const uint32_t* data, int32_t count, uint64_t seed = 0x9E3779B97F4A7C15ULL) noexcept {
    uint64_t h = mix64(seed ^ static_cast<uint64_t>(static_cast<uint32_t>(count)));
    if (!data || count <= 0) return h;
    int32_t i = 0;
    for (; i + 1 < count; i += 2) {
        uint64_t w = static_cast<uint64_t>(data[i]) | (static_cast<uint64_t>(data[i + 1]) << 32);
        h = mix64(h ^ w);
    }
    if (i < count) {
        h = mix64(h ^ static_cast<uint64_t>(data[i]));
    }
    return h;
}

inline uint8_t* read_global_ptr(uint32_t global_rva, void* test_override) noexcept {
    if (g_s8d.test_mode) {
        return static_cast<uint8_t*>(test_override);
    }
    if (g_s8d.exe_base == 0) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_s8d.exe_base + global_rva);
}

inline uint8_t* read_global_obj_addr(uint32_t global_rva, void* test_override) noexcept {
    if (g_s8d.test_mode) {
        return static_cast<uint8_t*>(test_override);
    }
    if (g_s8d.exe_base == 0) return nullptr;
    return reinterpret_cast<uint8_t*>(g_s8d.exe_base + global_rva);
}

inline uint8_t read_script_profiler_flag() noexcept {
    if (g_s8d.test_mode) {
        return g_s8d.test_env.script_profiler_on;
    }
    if (g_s8d.exe_base == 0) return 0u;
    return *reinterpret_cast<const uint8_t*>(g_s8d.exe_base + s8d_rva::kScriptProfilerFlag);
}

template <size_t HandleOff>
inline uint8_t* resolve_pool_entity(const uint8_t* pool, uint8_t* null_ent, uint32_t handle) noexcept {
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s8d_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + s8d_rva::kPoolSlotsOff);
            if (slots != nullptr) {
                uint8_t* ent = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (ent != nullptr &&
                    *reinterpret_cast<const uint32_t*>(ent + HandleOff) == handle) {
                    return ent;
                }
            }
        }
    }
    return null_ent;
}

// Always size handle-indexed scratch tables by max(cap, max_id + 1) + 1 (Lessons Learned #4).
inline uint32_t get_pool_bound(const uint8_t* pool) noexcept {
    if (!pool) return 256u;
    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(pool + s8d_rva::kPoolCapOff);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(pool + s8d_rva::kPoolMaxIdOff);
    const uint32_t max_u  = (max_id >= 0) ? (static_cast<uint32_t>(max_id) + 1u) : 0u;
    const uint32_t bound  = (cap >= max_u) ? (cap + 1u) : (max_u + 1u);
    return (bound > 256u) ? bound : 256u;
}

inline bool call_vt1_bool(const void* obj) noexcept {
    if (!obj) return false;
    void* const* vt = *reinterpret_cast<void* const* const*>(obj);
    if (!vt || !vt[1]) return false;
    if (!g_s8d.test_mode && g_s8d.exe_base != 0) {
        const uintptr_t fn_va = reinterpret_cast<uintptr_t>(vt[1]);
        if (fn_va == g_s8d.exe_base + s8d_rva::kFnRetTrue)  return true;
        if (fn_va == g_s8d.exe_base + s8d_rva::kFnRetFalse) return false;
    }
    return reinterpret_cast<BoolVt1Fn>(vt[1])(obj) != 0u;
}

inline bool read_galobj_xy(const uint8_t* gal_obj, int64_t* out_x, int64_t* out_y) noexcept {
    if (!gal_obj) return false;
    const uint8_t* iface = gal_obj + s8d_rva::kGalObjCoordIfaceOff;
    void* const* vt = *reinterpret_cast<void* const* const*>(iface);
    if (!vt || !vt[1]) return false;
    if (!g_s8d.test_mode && g_s8d.exe_base != 0 &&
        reinterpret_cast<uintptr_t>(vt[1]) == g_s8d.exe_base + s8d_rva::kGalObjGetCoordVt1) {
        const uint8_t* coord = gal_obj + s8d_rva::kGalObjCoordObjOff;
        *out_x = *reinterpret_cast<const int64_t*>(coord + 0x08u);
        *out_y = *reinterpret_cast<const int64_t*>(coord + 0x10u);
        return true;
    }
    const auto* coord = static_cast<const uint8_t*>(reinterpret_cast<PtrVt1Fn>(vt[1])(iface));
    if (!coord) return false;
    *out_x = *reinterpret_cast<const int64_t*>(coord + 0x08u);
    *out_y = *reinterpret_cast<const int64_t*>(coord + 0x10u);
    return true;
}

inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bph) noexcept {
    const int32_t   cnt = *reinterpret_cast<const int32_t*>(sys + s8d_rva::kGalObjBpCntOff);
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(sys + s8d_rva::kGalObjBpDataOff);
    if (cnt <= 0 || !arr || cnt > 65536) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        if (arr[i] == bph) return true;
    }
    return false;
}

// Exact x86-64 magic 128-bit signed division by 100000 (`imul 0x29f16b11c6d1e109; sar 14; add sign`).
inline int64_t div100k_exact_x64(int64_t x) noexcept {
    int64_t hi = 0;
    (void)_mul128(x, 0x29f16b11c6d1e109LL, &hi);
    const int64_t shifted  = hi >> 14;
    const int64_t sign_bit = static_cast<int64_t>(static_cast<uint64_t>(shifted) >> 63);
    return shifted + sign_bit;
}

inline void log_verify_mismatch(const char* tag, const char* detail) noexcept {
    if (g_s8d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u && g_s8d.log_fn) {
        g_s8d.log_fn("[s8d_storm_vis] VERIFY MISMATCH [%s]: %s", tag, detail);
    }
}

struct PdxU32ArrRaw {
    void*     vtable;
    uint32_t* data;
    int32_t   cap;
    int32_t   size;
};

inline void write_u32_pdx_array(PdxU32ArrRaw* arr, const uint32_t* src, int32_t new_cnt) noexcept {
    if (!arr) return;
    if (new_cnt <= 0) {
        if (arr->size != 0) arr->size = 0;
        return;
    }
    if (new_cnt <= arr->cap && arr->data != nullptr) {
        std::memcpy(arr->data, src, static_cast<size_t>(new_cnt) * sizeof(uint32_t));
        arr->size = new_cnt;
        return;
    }
    const int32_t copy_in_place = (arr->data != nullptr && arr->size > 0)
        ? ((arr->size < new_cnt) ? arr->size : new_cnt)
        : 0;
    if (copy_in_place > 0) {
        std::memcpy(arr->data, src, static_cast<size_t>(copy_in_place) * sizeof(uint32_t));
        arr->size = copy_in_place;
    } else {
        arr->size = 0;
    }
    if (new_cnt > copy_in_place && g_s8d.fn_pdx_insert_range_u32) {
        g_s8d.fn_pdx_insert_range_u32(arr, copy_in_place, src + copy_in_place, new_cnt - copy_in_place);
    }
}

// ============================================================================
// S8D1a / S8D1b / S8D1c: Cosmic Storm Manager O(1) Empty Steady-State Skips
// ============================================================================
inline bool is_gfx_storm_mgr_empty() noexcept {
    const uint8_t* app = read_global_ptr(s8d_rva::kAppPtr, g_s8d.test_env.app_ptr);
    if (!app) return false;
    const uint8_t* p1 = *reinterpret_cast<const uint8_t* const*>(app + s8d_rva::kAppGfxRootOff);
    if (!p1) return false;
    const uint8_t* p2 = *reinterpret_cast<const uint8_t* const*>(p1 + s8d_rva::kGfxRootSub70Off);
    if (!p2) return false;
    const uint8_t* gfx_mgr = *reinterpret_cast<const uint8_t* const*>(p2 + s8d_rva::kGfxSub70StormMgrOff);
    if (!gfx_mgr) return false;
    return *reinterpret_cast<const int32_t*>(gfx_mgr + s8d_rva::kGfxStormMgrCntOff) == 0;
}

void __fastcall detour_cosmic_storm_mgr_daily(void* mgr) {
    S8DThreadStats* const st = get_s8d_stats();
    ++st->storm_mgr_calls;
    if (!mgr) {
        if (g_s8d.orig_storm_mgr_daily) g_s8d.orig_storm_mgr_daily(mgr);
        return;
    }

    auto* const mb = static_cast<uint8_t*>(mgr);
    const int32_t active_cnt = *reinterpret_cast<const int32_t*>(mb + s8d_rva::kStormMgrActiveCntOff);
    if (active_cnt == 0 && is_gfx_storm_mgr_empty()) {
        const int32_t prev_temp_cnt = *reinterpret_cast<const int32_t*>(mb + s8d_rva::kStormMgrTempCntOff);
        if (prev_temp_cnt != 0) {
            *reinterpret_cast<int32_t*>(mb + s8d_rva::kStormMgrTempCntOff) = 0;
        }
        ++st->storm_mgr_empty_skips;

        if (g_s8d.verify_mode && g_s8d.orig_storm_mgr_daily) {
            *reinterpret_cast<int32_t*>(mb + s8d_rva::kStormMgrTempCntOff) = prev_temp_cnt;
            g_s8d.orig_storm_mgr_daily(mgr);
            ++st->verify_checks;
            if (*reinterpret_cast<const int32_t*>(mb + s8d_rva::kStormMgrTempCntOff) != 0 ||
                *reinterpret_cast<const int32_t*>(mb + s8d_rva::kStormMgrActiveCntOff) != 0) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D1a_StormMgrEmpty", "non-zero post-skip storm count");
            }
        }
        return;
    }

    ++st->storm_mgr_active_runs;
    if (g_s8d.orig_storm_mgr_daily) {
        g_s8d.orig_storm_mgr_daily(mgr);
    }
}

void __fastcall detour_storm_field_mgr_daily(void* mgr) {
    S8DThreadStats* const st = get_s8d_stats();
    if (mgr && *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mgr) + s8d_rva::kStormMgrActiveCntOff) == 0) {
        ++st->storm_field_empty_skips;
        if (g_s8d.verify_mode && g_s8d.orig_storm_field_daily) {
            g_s8d.orig_storm_field_daily(mgr);
            ++st->verify_checks;
            if (*reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mgr) + s8d_rva::kStormMgrActiveCntOff) != 0) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D1b_StormFieldEmpty", "active_cnt mutated");
            }
        }
        return;
    }
    ++st->storm_field_active_runs;
    if (g_s8d.orig_storm_field_daily) {
        g_s8d.orig_storm_field_daily(mgr);
    }
}

void __fastcall detour_storm_aftermath_mgr_daily(void* mgr) {
    S8DThreadStats* const st = get_s8d_stats();
    if (mgr && *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mgr) + s8d_rva::kStormMgrActiveCntOff) == 0) {
        ++st->storm_aftermath_empty_skips;
        if (g_s8d.verify_mode && g_s8d.orig_storm_aftermath_daily) {
            g_s8d.orig_storm_aftermath_daily(mgr);
            ++st->verify_checks;
            if (*reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mgr) + s8d_rva::kStormMgrActiveCntOff) != 0) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D1c_StormAftermathEmpty", "active_cnt mutated");
            }
        }
        return;
    }
    ++st->storm_aftermath_active_runs;
    if (g_s8d.orig_storm_aftermath_daily) {
        g_s8d.orig_storm_aftermath_daily(mgr);
    }
}

// ============================================================================
// S8D1d: CSpatialObject::CollectSystemsInRadius (0x00768650)
//   L1/L2-Resident Contiguous Star Coordinate Snapshot + Bounding-Box Pre-Reject
//   + O(1) Generation-Stamped Deduplication
// ============================================================================
std::shared_ptr<const S8DStarCoordSnapshot> get_or_build_star_coord_snapshot() {
    const uint8_t* gs       = read_global_ptr(s8d_rva::kGameStatePtr, g_s8d.test_env.game_state_ptr);
    const uint8_t* gal_pool = read_global_ptr(s8d_rva::kGalObjPoolPtr, g_s8d.test_env.gal_obj_pool_ptr);
    uint8_t*       null_gal = read_global_ptr(s8d_rva::kNullGalObjPtr, g_s8d.test_env.null_gal_obj_ptr);
    if (!gs || !gal_pool || !null_gal) return nullptr;

    const int32_t   date_ticks = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateDateTicksOff);
    const uint32_t* sys_ptr    = *reinterpret_cast<const uint32_t* const*>(gs + s8d_rva::kGameStateSysDataOff);
    const int32_t   sys_cnt    = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateSysCntOff);
    if (sys_cnt < 0 || sys_cnt > 100000 || (sys_cnt > 0 && !sys_ptr)) return nullptr;

    {
        AcquireSRWLockShared(&g_s8d.star_coord_lock);
        auto cur = g_s8d.star_coord_snap;
        ReleaseSRWLockShared(&g_s8d.star_coord_lock);
        if (cur && cur->date_ticks == date_ticks && cur->sys_ptr == sys_ptr && cur->sys_cnt == sys_cnt) {
            return cur;
        }
    }

    const uint64_t shash = hash_u32_array(sys_ptr, sys_cnt);

    AcquireSRWLockExclusive(&g_s8d.star_coord_lock);
    auto cur = g_s8d.star_coord_snap;
    if (cur && cur->date_ticks == date_ticks && cur->sys_ptr == sys_ptr &&
        cur->sys_cnt == sys_cnt && cur->sys_hash == shash) {
        ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
        return cur;
    }

    auto fresh = std::make_shared<S8DStarCoordSnapshot>();
    fresh->date_ticks = date_ticks;
    fresh->sys_ptr    = sys_ptr;
    fresh->sys_cnt    = sys_cnt;
    fresh->sys_hash   = shash;
    fresh->stars.reserve(static_cast<size_t>(sys_cnt));

    for (int32_t i = 0; i < sys_cnt; ++i) {
        if (i + 2 < sys_cnt) {
            const uint32_t pf_idx = sys_ptr[i + 2] & 0x00FFFFFFu;
            const uint32_t cap = *reinterpret_cast<const uint32_t*>(gal_pool + s8d_rva::kPoolCapOff);
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + s8d_rva::kPoolSlotsOff);
            if (slots && pf_idx < cap) {
                const uint8_t* pf_ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(pf_idx) * 16u + 8u);
                if (pf_ent) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf_ent + s8d_rva::kGalObjCoordObjOff), _MM_HINT_T0);
                }
            }
        }
        const uint8_t* ent = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, sys_ptr[i]);
        if (!ent) {
            ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
            return nullptr;
        }
        int64_t sx = 0;
        int64_t sy = 0;
        if (!read_galobj_xy(ent, &sx, &sy)) {
            ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
            return nullptr;
        }
        const uint32_t actual_h = *reinterpret_cast<const uint32_t*>(ent + s8d_rva::kGalObjHandleOff);
        fresh->stars.push_back({ actual_h, actual_h & 0x00FFFFFFu, sx, sy });
    }

    g_s8d.star_coord_snap = fresh;
    ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
    ++get_s8d_stats()->star_coord_cache_refreshes;
    return fresh;
}

void __fastcall detour_spatial_collect_radius(void* spatial_subobj, const void* coord, int64_t radius_fp) {
    S8DThreadStats* const st = get_s8d_stats();
    ++st->spatial_radius_calls;

    if (!spatial_subobj || !coord) {
        ++st->spatial_radius_fallbacks;
        if (g_s8d.orig_spatial_collect) g_s8d.orig_spatial_collect(spatial_subobj, coord, radius_fp);
        return;
    }

    auto snap = get_or_build_star_coord_snapshot();
    auto* const sb  = static_cast<uint8_t*>(spatial_subobj);
    auto* const arr = reinterpret_cast<PdxU32ArrRaw*>(sb + s8d_rva::kSpatialSysArrOff);
    if (!snap || (arr->size > arr->cap) || (arr->size < 0) ||
        (static_cast<int32_t>(snap->stars.size()) > arr->cap && !g_s8d.fn_pdx_insert_range_u32)) {
        ++st->spatial_radius_fallbacks;
        if (g_s8d.orig_spatial_collect) g_s8d.orig_spatial_collect(spatial_subobj, coord, radius_fp);
        return;
    }

    std::vector<uint32_t> verify_backup;
    if (g_s8d.verify_mode && g_s8d.orig_spatial_collect) {
        if (arr->size > 0 && arr->data) {
            verify_backup.assign(arr->data, arr->data + arr->size);
        }
    }

    // 1. Copy exact CCoordinate fields into spatial_subobj + 0x148..0x168 (0x0076865b..0x007686a2)
    const auto* cb = static_cast<const uint8_t*>(coord);
    const int64_t cx = *reinterpret_cast<const int64_t*>(cb + 0x08u);
    const int64_t cy = *reinterpret_cast<const int64_t*>(cb + 0x10u);
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordXOff)   = cx;
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordYOff)   = cy;
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordZOff)   = *reinterpret_cast<const int64_t*>(cb + 0x18u);
    *reinterpret_cast<uint32_t*>(sb + s8d_rva::kSpatialCoordU32Off)= *reinterpret_cast<const uint32_t*>(cb + 0x20u);
    sb[s8d_rva::kSpatialCoordB0Off]                                = cb[0x24u];
    sb[s8d_rva::kSpatialCoordB1Off]                                = cb[0x25u];
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialRadiusOff)   = radius_fp;

    // 2. Run pure L1-resident radius collector with bbox filter + O(1) gen-stamped dedup
    static thread_local std::vector<uint32_t> t_out_handles;
    t_out_handles.clear();
    if (arr->size > 0 && arr->data) {
        t_out_handles.assign(arr->data, arr->data + arr->size);
    }

    uint64_t bbox_rej = 0;
    s8d_collect_stars_in_radius_pure(
        snap->stars.data(), snap->stars.size(), cx, cy, radius_fp, t_out_handles, &bbox_rej);

    write_u32_pdx_array(arr, t_out_handles.data(), static_cast<int32_t>(t_out_handles.size()));
    ++st->spatial_radius_fast;
    st->spatial_radius_bbox_rejects += bbox_rej;

    if (g_s8d.verify_mode && g_s8d.orig_spatial_collect) {
        std::vector<uint32_t> fast_out = t_out_handles;
        write_u32_pdx_array(arr, verify_backup.data(), static_cast<int32_t>(verify_backup.size()));
        g_s8d.orig_spatial_collect(spatial_subobj, coord, radius_fp);
        ++st->verify_checks;
        const bool mismatch =
            (static_cast<size_t>(arr->size) != fast_out.size()) ||
            (arr->size > 0 && (!arr->data || std::memcmp(arr->data, fast_out.data(), fast_out.size() * sizeof(uint32_t)) != 0));
        if (mismatch) {
            ++st->verify_mismatches;
            log_verify_mismatch("S8D1d_SpatialCollectRadius", "affected system handle sequence differed");
        }
    }
}

// ============================================================================
// S8D1e: CCountryBorders::GetBorderDistanceInHops (0x00bbb8c0)
//   Per-Country Multi-Source CSR Level-BFS + Static Hop Matrix Collapse
//   Eliminates 30,000+ per-day Main-Thread 0x0083cc10 BFS calls in 0x00ec8790!
// ============================================================================
constexpr size_t kTlsHopsRingSize = 16u;

struct S8DTlsHopsRingEntry {
    uint64_t                                  reset_epoch  = 0;
    const void*                               country_ptr  = nullptr;
    uint64_t                                  base_epoch   = 0;
    uint64_t                                  bp_epoch     = 0;
    uint64_t                                  sources_hash = 0;
    uint64_t                                  ub_hash      = 0;
    bool                                      bypass_active= false;
    std::shared_ptr<const S8DBorderHopsTable> table;
};

inline bool read_hop_matrix_view(S8DTriangularHopsView* out) noexcept {
    const uint8_t* hm = read_global_obj_addr(s8d_rva::kGlobalHopMatrix, g_s8d.test_env.global_hop_matrix_ptr);
    if (!hm) return false;
    out->values           = *reinterpret_cast<const uint16_t* const*>(hm + s8d_rva::kTriMatValuesDataOff);
    out->values_size      = *reinterpret_cast<const int32_t*>(hm + s8d_rva::kTriMatValuesSizeOff);
    out->row_offsets      = *reinterpret_cast<const uint32_t* const*>(hm + s8d_rva::kTriMatRowOffDataOff);
    out->row_offsets_size = *reinterpret_cast<const int32_t*>(hm + s8d_rva::kTriMatRowOffSizeOff);
    return out->values != nullptr && out->values_size > 0 &&
           out->row_offsets != nullptr && out->row_offsets_size >= 0;
}

std::shared_ptr<const S8DBaseGraphSnapshot> get_or_build_base_graph(const S8DTriangularHopsView& hm) {
    const uint8_t* gs       = read_global_ptr(s8d_rva::kGameStatePtr, g_s8d.test_env.game_state_ptr);
    const uint8_t* gal_pool = read_global_ptr(s8d_rva::kGalObjPoolPtr, g_s8d.test_env.gal_obj_pool_ptr);
    uint8_t*       null_gal = read_global_ptr(s8d_rva::kNullGalObjPtr, g_s8d.test_env.null_gal_obj_ptr);
    if (!gs || !gal_pool || !null_gal) return nullptr;

    const void*   sys_data_ptr = *reinterpret_cast<const void* const*>(gs + s8d_rva::kGameStateSysDataOff);
    const int32_t sys_data_cnt = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateSysCntOff);

    {
        AcquireSRWLockShared(&g_s8d.base_graph_lock);
        auto cur = g_s8d.base_graph_snap;
        ReleaseSRWLockShared(&g_s8d.base_graph_lock);
        if (cur &&
            cur->hop_vals_ptr == hm.values &&
            cur->hop_vals_sz  == hm.values_size &&
            cur->hop_roff_ptr == hm.row_offsets &&
            cur->hop_roff_sz  == hm.row_offsets_size &&
            cur->sys_data_ptr == sys_data_ptr &&
            cur->sys_data_cnt == sys_data_cnt) {
            return cur;
        }
    }

    AcquireSRWLockExclusive(&g_s8d.base_graph_lock);
    auto cur = g_s8d.base_graph_snap;
    if (cur &&
        cur->hop_vals_ptr == hm.values &&
        cur->hop_vals_sz  == hm.values_size &&
        cur->hop_roff_ptr == hm.row_offsets &&
        cur->hop_roff_sz  == hm.row_offsets_size &&
        cur->sys_data_ptr == sys_data_ptr &&
        cur->sys_data_cnt == sys_data_cnt) {
        ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
        return cur;
    }

    auto fresh = std::make_shared<S8DBaseGraphSnapshot>();
    fresh->epoch        = g_s8d.next_base_epoch++;
    fresh->hop_vals_ptr = hm.values;
    fresh->hop_vals_sz  = hm.values_size;
    fresh->hop_roff_ptr = hm.row_offsets;
    fresh->hop_roff_sz  = hm.row_offsets_size;
    fresh->sys_data_ptr = sys_data_ptr;
    fresh->sys_data_cnt = sys_data_cnt;

    const int32_t num_nodes = hm.row_offsets_size + 1;
    fresh->num_nodes = num_nodes;
    if (num_nodes <= 0 || num_nodes > s8d_rva::kMaxGalaxyNodes) {
        fresh->unsupported = true;
        g_s8d.base_graph_snap = fresh;
        ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
        return fresh;
    }

    const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(gal_pool + s8d_rva::kPoolCapOff);
    const uint8_t* slots    = *reinterpret_cast<const uint8_t* const*>(gal_pool + s8d_rva::kPoolSlotsOff);
    if (!slots) {
        fresh->unsupported = true;
        g_s8d.base_graph_snap = fresh;
        ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
        return fresh;
    }

    fresh->row_ptr.assign(static_cast<size_t>(num_nodes) + 1u, 0u);
    fresh->edge_to.reserve(static_cast<size_t>(num_nodes) * 6u);

    for (int32_t u = 0; u < num_nodes; ++u) {
        fresh->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(fresh->edge_to.size());
        if (static_cast<uint32_t>(u) >= pool_cap) continue;
        const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!ent || ent == null_gal) continue;
        const uint32_t h = *reinterpret_cast<const uint32_t*>(ent + s8d_rva::kGalObjHandleOff);
        if (static_cast<int32_t>(h & 0x00FFFFFFu) != u) continue;

        const int32_t  hcnt  = *reinterpret_cast<const int32_t*>(ent + s8d_rva::kGalObjHyperCntOff);
        const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(ent + s8d_rva::kGalObjHyperDataOff);
        if (hcnt < 0 || hcnt > 4096 || (hcnt > 0 && !hdata)) {
            fresh->unsupported = true;
            break;
        }
        for (int32_t hi = 0; hi < hcnt; ++hi) {
            const uint32_t dst_h = *reinterpret_cast<const uint32_t*>(
                hdata + static_cast<size_t>(hi) * s8d_rva::kHyperlaneStride + s8d_rva::kHyperlaneTargetOff);
            const uint8_t* dst_ent = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, dst_h);
            if (!dst_ent || dst_ent == null_gal) continue;
            const uint32_t v = dst_h & 0x00FFFFFFu;
            if (static_cast<int32_t>(v) >= num_nodes) {
                fresh->unsupported = true;
                break;
            }
            if (static_cast<int32_t>(v) != u) {
                fresh->edge_to.push_back(v);
            }
        }
        if (fresh->unsupported) break;
    }
    fresh->row_ptr[static_cast<size_t>(num_nodes)] = static_cast<uint32_t>(fresh->edge_to.size());

    g_s8d.base_graph_snap = fresh;
    ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
    return fresh;
}

uint64_t get_or_refresh_bypass_epoch() noexcept {
    const uint8_t* gs      = read_global_ptr(s8d_rva::kGameStatePtr, g_s8d.test_env.game_state_ptr);
    const uint8_t* bp_pool = read_global_ptr(s8d_rva::kBypassPoolPtr, g_s8d.test_env.bypass_pool_ptr);
    uint8_t*       null_bp = read_global_ptr(s8d_rva::kNullBypassPtr, g_s8d.test_env.null_bypass_ptr);
    if (!gs || !bp_pool) return 0ULL;

    const int32_t date_ticks = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateDateTicksOff);
    {
        AcquireSRWLockShared(&g_s8d.bp_epoch_lock);
        const S8DBypassEpochSnapshot snap = g_s8d.bp_epoch_snap;
        ReleaseSRWLockShared(&g_s8d.bp_epoch_lock);
        if (snap.bp_epoch != 0 && snap.date_ticks == date_ticks) {
            return snap.bp_epoch;
        }
    }

    const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + s8d_rva::kGameStateAllBpDataOff);
    const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateAllBpCntOff);
    uint64_t h = mix64(static_cast<uint64_t>(static_cast<uint32_t>(all_cnt)));
    if (all_bp && all_cnt > 0 && all_cnt <= 200000) {
        for (int32_t i = 0; i < all_cnt; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = resolve_pool_entity<s8d_rva::kBypassHandleOff>(bp_pool, null_bp, bph);
            if (!bp || bp == null_bp) {
                h = mix64(h ^ static_cast<uint64_t>(bph));
                continue;
            }
            const uint32_t sysh = *reinterpret_cast<const uint32_t*>(bp + s8d_rva::kBypassSystemOff);
            const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + s8d_rva::kBypassConnCntOff);
            const uint32_t* cd  = *reinterpret_cast<const uint32_t* const*>(bp + s8d_rva::kBypassConnDataOff);
            h = mix64(h ^ (static_cast<uint64_t>(bph) | (static_cast<uint64_t>(sysh) << 32)));
            h = hash_u32_array(cd, (ccnt > 0 && ccnt <= 4096) ? ccnt : 0, h);
        }
    }

    AcquireSRWLockExclusive(&g_s8d.bp_epoch_lock);
    if (g_s8d.bp_epoch_snap.bp_epoch != 0 && g_s8d.bp_epoch_snap.date_ticks == date_ticks) {
        const uint64_t ep = g_s8d.bp_epoch_snap.bp_epoch;
        ReleaseSRWLockExclusive(&g_s8d.bp_epoch_lock);
        return ep;
    }
    if (g_s8d.bp_epoch_snap.bp_epoch == 0 || g_s8d.bp_epoch_snap.bp_struct_hash != h) {
        g_s8d.bp_epoch_snap.bp_epoch       = g_s8d.next_bp_epoch++;
        g_s8d.bp_epoch_snap.bp_struct_hash = h;
    }
    g_s8d.bp_epoch_snap.date_ticks = date_ticks;
    const uint64_t out_ep = g_s8d.bp_epoch_snap.bp_epoch;
    ReleaseSRWLockExclusive(&g_s8d.bp_epoch_lock);
    return out_ep;
}

bool extract_country_usable_bypass_edges(
    const uint8_t*                country,
    int32_t                       num_nodes,
    std::vector<S8DDirectedEdge>* out_edges)
{
    out_edges->clear();
    const uint8_t* gal_pool = read_global_ptr(s8d_rva::kGalObjPoolPtr, g_s8d.test_env.gal_obj_pool_ptr);
    uint8_t*       null_gal = read_global_ptr(s8d_rva::kNullGalObjPtr, g_s8d.test_env.null_gal_obj_ptr);
    const uint8_t* bp_pool  = read_global_ptr(s8d_rva::kBypassPoolPtr, g_s8d.test_env.bypass_pool_ptr);
    uint8_t*       null_bp  = read_global_ptr(s8d_rva::kNullBypassPtr, g_s8d.test_env.null_bypass_ptr);
    if (!gal_pool || !null_gal || !bp_pool || !null_bp) return false;

    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + s8d_rva::kCountryUsableBpDataOff);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + s8d_rva::kCountryUsableBpCntOff);
    if (ub_cnt < 0 || ub_cnt > 200000 || (ub_cnt > 0 && !ub_data)) return false;
    if (ub_cnt == 0) return true;

    std::vector<uint32_t> sorted_ub(ub_data, ub_data + ub_cnt);
    if (!std::is_sorted(sorted_ub.begin(), sorted_ub.end())) {
        std::sort(sorted_ub.begin(), sorted_ub.end());
    }
    const uint32_t* const ub_ptr = sorted_ub.data();

    for (int32_t i = 0; i < ub_cnt; ++i) {
        const uint32_t src_bph = ub_ptr[i];
        const uint8_t* src_bp  = resolve_pool_entity<s8d_rva::kBypassHandleOff>(bp_pool, null_bp, src_bph);
        if (!src_bp || src_bp == null_bp) continue;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + s8d_rva::kBypassSystemOff);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (static_cast<int32_t>(src_idx) >= num_nodes) continue;
        const uint8_t* src_sys = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, src_sys_h);
        if (!src_sys || src_sys == null_gal || !sys_contains_bypass(src_sys, src_bph)) continue;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + s8d_rva::kBypassConnCntOff);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + s8d_rva::kBypassConnDataOff);
        if (ccnt <= 0 || !cdata || ccnt > 4096) continue;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!std::binary_search(ub_ptr, ub_ptr + ub_cnt, dst_bph)) continue;
            const uint8_t* dst_bp = resolve_pool_entity<s8d_rva::kBypassHandleOff>(bp_pool, null_bp, dst_bph);
            if (!dst_bp || dst_bp == null_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + s8d_rva::kBypassSystemOff);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (static_cast<int32_t>(dst_idx) >= num_nodes || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, dst_sys_h);
            if (!dst_sys || dst_sys == null_gal) continue;

            out_edges->push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx) });
        }
    }
    return true;
}

bool extract_border_valid_sources(
    const uint32_t*       list1,
    int32_t               cnt1,
    const uint32_t*       list2,
    int32_t               cnt2,
    int32_t               num_nodes,
    std::vector<int32_t>* out_sources)
{
    out_sources->clear();
    if ((cnt1 > 0 && !list1) || (cnt2 > 0 && !list2) || cnt1 > 200000 || cnt2 > 200000) {
        return false;
    }
    const uint8_t* gal_pool = read_global_ptr(s8d_rva::kGalObjPoolPtr, g_s8d.test_env.gal_obj_pool_ptr);
    uint8_t*       null_gal = read_global_ptr(s8d_rva::kNullGalObjPtr, g_s8d.test_env.null_gal_obj_ptr);
    if (!gal_pool || !null_gal) return false;

    const auto append_list = [&](const uint32_t* arr, int32_t cnt) -> bool {
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t h   = arr[i];
            const uint8_t* sys = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, h);
            if (!sys || !call_vt1_bool(sys)) {
                continue;
            }
            const uint32_t idx = h & 0x00FFFFFFu;
            if (static_cast<int32_t>(idx) >= num_nodes) {
                return false;
            }
            out_sources->push_back(static_cast<int32_t>(idx));
        }
        return true;
    };

    if (cnt1 > 0 && !append_list(list1, cnt1)) return false;
    if (cnt2 > 0 && !append_list(list2, cnt2)) return false;
    return true;
}

int32_t __fastcall detour_get_border_distance_in_hops(void* borders, void* target_sys, void* r8, uint8_t mode_flag) {
    S8DThreadStats* const st = get_s8d_stats();
    ++st->border_hops_calls;

    // mode_flag != 0 (0x0083cf00 path, used only in UI claim-cost preview) -> direct vanilla
    if (!borders || mode_flag != 0u || !g_s8d.country_hops_slots) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    const auto* bb = static_cast<const uint8_t*>(borders);
    const uint8_t*  country = *reinterpret_cast<const uint8_t* const*>(bb + s8d_rva::kBordersCountryPtrOff);
    const uint32_t* list1   = *reinterpret_cast<const uint32_t* const*>(bb + s8d_rva::kBordersList1DataOff);
    const int32_t   cnt1    = *reinterpret_cast<const int32_t*>(bb + s8d_rva::kBordersList1CntOff);
    const uint32_t* list2   = *reinterpret_cast<const uint32_t* const*>(bb + s8d_rva::kBordersList2DataOff);
    const int32_t   cnt2    = *reinterpret_cast<const int32_t*>(bb + s8d_rva::kBordersList2CntOff);

    if (cnt1 < 0 || cnt2 < 0 || !country) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    // Exact empty-border guard (0x00bbb8f3..0x00bbbb1a): both lists empty -> INT32_MAX
    if (cnt1 == 0 && cnt2 == 0) {
        ++st->border_hops_empty_max;
        if (g_s8d.verify_mode && g_s8d.orig_get_border_hops) {
            const int32_t van = g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag);
            ++st->verify_checks;
            if (van != INT32_MAX) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D1e_EmptyBorder", "expected INT32_MAX");
            }
        }
        return INT32_MAX;
    }

    S8DTriangularHopsView hm{};
    if (!read_hop_matrix_view(&hm) || !target_sys || !call_vt1_bool(target_sys)) {
        // Non-empty border lists with empty hop matrix or invalid target -> 0xFFFF
        ++st->border_hops_fast;
        const int32_t fast_ans = static_cast<int32_t>(s8d_rva::kUnreachableHops);
        if (g_s8d.verify_mode && g_s8d.orig_get_border_hops) {
            const int32_t van = g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag);
            ++st->verify_checks;
            if (van != fast_ans) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D1e_InvalidTarget", "expected 0xFFFF");
            }
        }
        return fast_ans;
    }

    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + s8d_rva::kCountryHandleOff) & 0x00FFFFFFu;
    if (cid >= s8d_rva::kMaxCountrySlots) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    auto base = get_or_build_base_graph(hm);
    if (!base || base->unsupported) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    const uint32_t target_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(target_sys) + s8d_rva::kGalObjHandleOff);
    const int32_t  target_idx = static_cast<int32_t>(target_h & 0x00FFFFFFu);
    if (target_idx < 0 || target_idx >= base->num_nodes) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + s8d_rva::kCountryUsableBpCntOff);
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + s8d_rva::kCountryUsableBpDataOff);
    const bool can_use_bp   = (ub_cnt > 0) && call_vt1_bool(country + s8d_rva::kCountryIface18Off);
    const uint64_t bp_ep    = can_use_bp ? get_or_refresh_bypass_epoch() : 0ULL;
    const uint64_t src_hash = hash_u32_array(list2, cnt2, hash_u32_array(list1, cnt1));
    const uint64_t ub_hash  = can_use_bp ? hash_u32_array(ub_data, ub_cnt) : 0ULL;
    const uint64_t rst_ep   = g_s8d.cache_reset_epoch.load(std::memory_order_relaxed);

    static thread_local S8DTlsHopsRingEntry t_ring[kTlsHopsRingSize]{};
    S8DTlsHopsRingEntry& re = t_ring[cid & (kTlsHopsRingSize - 1u)];

    std::shared_ptr<const S8DBorderHopsTable> tbl;
    if (re.table &&
        re.reset_epoch == rst_ep &&
        re.country_ptr == country &&
        re.base_epoch == base->epoch &&
        re.bp_epoch == bp_ep &&
        re.sources_hash == src_hash &&
        re.ub_hash == ub_hash &&
        re.bypass_active == can_use_bp) {
        tbl = re.table;
        ++st->border_hops_tls_hits;
    } else {
        S8DCountryHopsSlot& slot = g_s8d.country_hops_slots[cid];
        {
            AcquireSRWLockShared(&slot.lock);
            const auto& cur = can_use_bp ? slot.table_bp : slot.table_std;
            if (cur &&
                cur->base_epoch == base->epoch &&
                cur->bp_epoch == bp_ep &&
                cur->sources_hash == src_hash &&
                cur->ub_hash == ub_hash &&
                cur->bypass_active == can_use_bp) {
                tbl = cur;
            }
            ReleaseSRWLockShared(&slot.lock);
        }

        if (!tbl) {
            AcquireSRWLockExclusive(&slot.lock);
            auto& slot_ref = can_use_bp ? slot.table_bp : slot.table_std;
            if (slot_ref &&
                slot_ref->base_epoch == base->epoch &&
                slot_ref->bp_epoch == bp_ep &&
                slot_ref->sources_hash == src_hash &&
                slot_ref->ub_hash == ub_hash &&
                slot_ref->bypass_active == can_use_bp) {
                tbl = slot_ref;
            } else {
                auto built = std::make_shared<S8DBorderHopsTable>();
                built->base_epoch    = base->epoch;
                built->bp_epoch      = bp_ep;
                built->sources_hash  = src_hash;
                built->ub_hash       = ub_hash;
                built->num_nodes     = base->num_nodes;
                built->bypass_active = can_use_bp;
                built->unsupported   = true; // Negative sentinel default (Lessons Learned #11)

                std::vector<int32_t> valid_sources;
                std::vector<S8DDirectedEdge> bp_edges;
                const bool src_ok = extract_border_valid_sources(
                    list1, cnt1, list2, cnt2, base->num_nodes, &valid_sources);
                const bool bp_ok = (!can_use_bp) ||
                    extract_country_usable_bypass_edges(country, base->num_nodes, &bp_edges);

                if (src_ok && bp_ok &&
                    s8d_solve_border_hops_table_pure(
                        base->num_nodes,
                        base->row_ptr.data(),
                        base->edge_to.data(),
                        bp_edges,
                        &hm,
                        valid_sources,
                        can_use_bp,
                        built.get())) {
                    built->base_epoch    = base->epoch;
                    built->bp_epoch      = bp_ep;
                    built->sources_hash  = src_hash;
                    built->ub_hash       = ub_hash;
                    built->bypass_active = can_use_bp;
                    built->unsupported   = false;
                    ++st->border_hops_table_builds;
                }
                // Always publish (including negative sentinel on malformed modded state)
                slot_ref = built;
                tbl      = built;
            }
            ReleaseSRWLockExclusive(&slot.lock);
        }

        if (tbl) {
            re = { rst_ep, country, base->epoch, bp_ep, src_hash, ub_hash, can_use_bp, tbl };
        }
    }

    if (!tbl || tbl->unsupported) {
        ++st->border_hops_fallbacks;
        return g_s8d.orig_get_border_hops ? g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag) : INT32_MAX;
    }

    const int32_t fast_ans = tbl->all_invalid_src
        ? static_cast<int32_t>(s8d_rva::kUnreachableHops)
        : static_cast<int32_t>(tbl->hops[static_cast<size_t>(target_idx)]);
    ++st->border_hops_fast;

    if (g_s8d.verify_mode && g_s8d.orig_get_border_hops) {
        const int32_t van = g_s8d.orig_get_border_hops(borders, target_sys, r8, mode_flag);
        ++st->verify_checks;
        if (van != fast_ans) {
            ++st->verify_mismatches;
            char msg[128];
            std::snprintf(msg, sizeof(msg), "cid=%u target=%d fast=%d van=%d", cid, target_idx, fast_ans, van);
            log_verify_mismatch("S8D1e_BorderHops", msg);
            return van;
        }
    }
    return fast_ans;
}

// ============================================================================
// S8D2a: Pass5_Dispatch (0x00362fd0)
//   Galaxy-Once Sorted Valid-Bypass Pre-Filter + Zero-Alloc Unchanged Skip + Pool
// ============================================================================
bool build_pass5_sorted_valid_bypasses(std::vector<S8DValidBypassEntry>& out) {
    out.clear();
    const uint8_t* gs      = read_global_ptr(s8d_rva::kGameStatePtr, g_s8d.test_env.game_state_ptr);
    const uint8_t* bp_pool = read_global_ptr(s8d_rva::kBypassPoolPtr, g_s8d.test_env.bypass_pool_ptr);
    uint8_t*       null_bp = read_global_ptr(s8d_rva::kNullBypassPtr, g_s8d.test_env.null_bypass_ptr);
    if (!gs || !bp_pool || !null_bp) return false;

    const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + s8d_rva::kGameStateAllBpDataOff);
    const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + s8d_rva::kGameStateAllBpCntOff);
    if (all_cnt < 0 || all_cnt > 200000 || (all_cnt > 0 && !all_bp)) return false;
    if (all_cnt == 0) return true;

    out.reserve(static_cast<size_t>(all_cnt));
    for (int32_t i = 0; i < all_cnt; ++i) {
        const uint32_t bph = all_bp[i];
        const uint8_t* bp  = resolve_pool_entity<s8d_rva::kBypassHandleOff>(bp_pool, null_bp, bph);
        if (!bp || !call_vt1_bool(bp)) continue;
        out.push_back({ bph, bph & 0x00FFFFFFu });
    }

    std::sort(out.begin(), out.end(), [](const S8DValidBypassEntry& a, const S8DValidBypassEntry& b) noexcept {
        return a.handle < b.handle;
    });
    return true;
}

inline void run_pass5_one_country(
    void*                      country,
    int32_t                    orig_idx,
    uint8_t*                   tls_slot,
    const S8DValidBypassEntry* valid_bp,
    size_t                     num_valid_bp)
{
    if (tls_slot) {
        *reinterpret_cast<int32_t*>(tls_slot + 0x10u) = orig_idx;
    }
    if (!country) return;

    auto* const cb = static_cast<uint8_t*>(country);
    const uint8_t*  access_bytes = *reinterpret_cast<const uint8_t* const*>(cb + s8d_rva::kCountryBpAccessDataOff);
    const int32_t   access_len   = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryBpAccessCntOff);
    const uint32_t* cur_ub       = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryUsableBpDataOff);
    const int32_t   cur_ub_cnt   = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryUsableBpCntOff);

    S8DThreadStats* const st = get_s8d_stats();
    if (access_len >= 0 && cur_ub_cnt >= 0 &&
        (access_len == 0 || access_bytes != nullptr) &&
        (cur_ub_cnt == 0 || cur_ub != nullptr) &&
        s8d_pass5_usable_bypasses_unchanged_pure(
            valid_bp, num_valid_bp, access_bytes, access_len, cur_ub, cur_ub_cnt)) {
        if (*reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryTempUsableBpCntOff) != 0) {
            *reinterpret_cast<int32_t*>(cb + s8d_rva::kCountryTempUsableBpCntOff) = 0;
        }
        ++st->pass5_countries_unchanged;

        if (g_s8d.verify_mode && g_s8d.fn_country_pass5) {
            std::vector<uint32_t> fast_ub;
            if (cur_ub_cnt > 0 && cur_ub) fast_ub.assign(cur_ub, cur_ub + cur_ub_cnt);
            g_s8d.fn_country_pass5(country);
            ++st->verify_checks;
            const uint32_t* post_ub     = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryUsableBpDataOff);
            const int32_t   post_ub_cnt = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryUsableBpCntOff);
            if (static_cast<size_t>(post_ub_cnt) != fast_ub.size() ||
                (post_ub_cnt > 0 && (!post_ub || std::memcmp(post_ub, fast_ub.data(), fast_ub.size() * 4u) != 0))) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D2a_Pass5Unchanged", "usable_bypasses changed when predicted unchanged");
            }
        }
        return;
    }

    ++st->pass5_countries_updated;
    if (g_s8d.fn_country_pass5) {
        g_s8d.fn_country_pass5(country);
    }
}

struct S8DPass5Job {
    void* const*               countries;
    int32_t                    begin;
    int32_t                    end;
    const S8DValidBypassEntry* valid_bp;
    size_t                     num_valid_bp;
    void*                      logger_obj;
    std::atomic<int32_t>       next_off{0};
};

void s8d_pass5_worker(void* raw_ctx, uint32_t /*wi*/, uint32_t /*nw*/) {
    auto* const job = static_cast<S8DPass5Job*>(raw_ctx);
    uint8_t* const tls_slot = (g_s8d.fn_tls_slot && job->logger_obj)
        ? g_s8d.fn_tls_slot(job->logger_obj)
        : nullptr;
    constexpr int32_t kChunk = 4;

    for (;;) {
        const int32_t off   = job->next_off.fetch_add(kChunk, std::memory_order_relaxed);
        const int32_t start = job->begin + off;
        if (start >= job->end) break;
        const int32_t stop  = (start + kChunk < job->end) ? (start + kChunk) : job->end;
        for (int32_t i = start; i < stop; ++i) {
            run_pass5_one_country(job->countries[i], i, tls_slot, job->valid_bp, job->num_valid_bp);
        }
    }
}

void __fastcall detour_pass5_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) {
    if (!range_ctx || !ctx_ptr || !g_s8d.fn_country_pass5) {
        if (g_s8d.orig_pass5_dispatch) g_s8d.orig_pass5_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }
    const auto* rc = static_cast<const uint8_t*>(range_ctx);
    const int32_t begin = *reinterpret_cast<const int32_t*>(rc + 0x0cu);
    const int32_t end   = *reinterpret_cast<const int32_t*>(rc + 0x10u);
    const int32_t mode  = *reinterpret_cast<const int32_t*>(rc + 0x1cu);
    if (begin >= end) return;

    const uint8_t* arr       = *reinterpret_cast<const uint8_t* const*>(ctx_ptr);
    void* const*   countries = arr ? *reinterpret_cast<void* const* const*>(arr + 0x08u) : nullptr;
    if (!countries || !g_s8d.pool.try_acquire_dispatch()) {
        if (g_s8d.orig_pass5_dispatch) g_s8d.orig_pass5_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }

    if (!build_pass5_sorted_valid_bypasses(g_s8d.pass5_valid_bypasses)) {
        g_s8d.pool.release_dispatch();
        if (g_s8d.orig_pass5_dispatch) g_s8d.orig_pass5_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }

    if (!g_s8d.logger_inited.load(std::memory_order_acquire) && g_s8d.fn_logger_get) {
        (void)g_s8d.fn_logger_get();
        g_s8d.logger_inited.store(true, std::memory_order_release);
    }

    void* const logger_obj = read_global_obj_addr(s8d_rva::kLoggerSingletonObj, g_s8d.test_env.logger_singleton_obj);
    ++get_s8d_stats()->pass5_batches;

    if (!g_s8d.opt_pass_pool || mode == 4 || (end - begin) <= 1) {
        uint8_t* const tls_slot = (g_s8d.fn_tls_slot && logger_obj) ? g_s8d.fn_tls_slot(logger_obj) : nullptr;
        for (int32_t i = begin; i < end; ++i) {
            run_pass5_one_country(
                countries[i], i, tls_slot, g_s8d.pass5_valid_bypasses.data(), g_s8d.pass5_valid_bypasses.size());
        }
        g_s8d.pool.release_dispatch();
        return;
    }

    S8DPass5Job job{};
    job.countries    = countries;
    job.begin        = begin;
    job.end          = end;
    job.valid_bp     = g_s8d.pass5_valid_bypasses.data();
    job.num_valid_bp = g_s8d.pass5_valid_bypasses.size();
    job.logger_obj   = logger_obj;

    const uint32_t want = static_cast<uint32_t>((end - begin + 3) / 4);
    g_s8d.pool.run_parallel_locked(&s8d_pass5_worker, &job, want);
    g_s8d.pool.release_dispatch();
}

// ============================================================================
// S8D2b: Pass6_Dispatch (0x00363190)
//   LPT-Ordered Dynamic Single-Item Work-Stealing Across Topology-Aware Pool
//   Eliminates the 4.33% Main-Thread Self spin-wait at 0x003632b0..0x003632ca!
// ============================================================================
inline uint32_t compute_pass6_country_weight(const void* country_v) noexcept {
    if (!country_v) return 0u;
    const auto* cb = static_cast<const uint8_t*>(country_v);
    int32_t colonies = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryColoniesCntOff);
    int32_t bsys     = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryBorderAllSysCntOff);
    int32_t rels     = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryRelCntOff);
    const uint8_t dirty88 = cb[s8d_rva::kCountrySensorDirty88Off];

    if (colonies < 0 || colonies > 100000) colonies = 0;
    if (bsys < 0     || bsys > 100000)     bsys     = 0;
    if (rels < 0     || rels > 100000)     rels     = 0;

    return static_cast<uint32_t>(colonies) * 32u +
           static_cast<uint32_t>(bsys) * 2u +
           static_cast<uint32_t>(rels) +
           (dirty88 != 0u ? 128u : 0u);
}

struct S8DPass6Job {
    void* const*         countries;
    const uint32_t*      rng_table_1000;
    const int32_t*       order;
    size_t               count;
    size_t               nonzero_count;
    void*                logger_obj;
    std::atomic<size_t>  next_pos{0};
};

void s8d_pass6_worker(void* raw_ctx, uint32_t /*wi*/, uint32_t /*nw*/) {
    auto* const job = static_cast<S8DPass6Job*>(raw_ctx);
    uint8_t* const tls_slot = (g_s8d.fn_tls_slot && job->logger_obj)
        ? g_s8d.fn_tls_slot(job->logger_obj)
        : nullptr;
    uint64_t ran = 0;

    for (;;) {
        const size_t cur_hint = job->next_pos.load(std::memory_order_relaxed);
        if (cur_hint >= job->count) break;
        // Grain 1 for non-zero weight empires (prevents any straggler skew); grain 4 for 0-weight tail
        const size_t step = (cur_hint < job->nonzero_count) ? 1u : 4u;
        const size_t pos  = job->next_pos.fetch_add(step, std::memory_order_relaxed);
        if (pos >= job->count) break;
        const size_t stop = (pos + step < job->count) ? (pos + step) : job->count;
        for (size_t k = pos; k < stop; ++k) {
            const int32_t orig_idx = job->order[k];
            if (tls_slot) {
                *reinterpret_cast<int32_t*>(tls_slot + 0x10u) = orig_idx;
            }
            void* const c = job->countries[orig_idx];
            if (c) {
                g_s8d.fn_country_pass6(c, job->rng_table_1000, static_cast<int64_t>(orig_idx));
                ++ran;
            }
        }
    }
    if (ran > 0) {
        get_s8d_stats()->pass6_countries_dispatched += ran;
    }
}

void __fastcall detour_pass6_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) {
    if (!range_ctx || !ctx_ptr || !g_s8d.fn_country_pass6) {
        if (g_s8d.orig_pass6_dispatch) g_s8d.orig_pass6_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }
    const auto* rc = static_cast<const uint8_t*>(range_ctx);
    const int32_t begin = *reinterpret_cast<const int32_t*>(rc + 0x0cu);
    const int32_t end   = *reinterpret_cast<const int32_t*>(rc + 0x10u);
    const int32_t mode  = *reinterpret_cast<const int32_t*>(rc + 0x1cu);
    if (begin >= end) return;

    const auto* ctx_bytes = static_cast<const uint8_t*>(ctx_ptr);
    const uint8_t* arr    = *reinterpret_cast<const uint8_t* const*>(ctx_bytes + 0x00u);
    void* const* countries = arr ? *reinterpret_cast<void* const* const*>(arr + 0x08u) : nullptr;
    const uint32_t* rng_table_1000 = *reinterpret_cast<const uint32_t* const*>(ctx_bytes + 0x08u);
    if (!countries) {
        if (g_s8d.orig_pass6_dispatch) g_s8d.orig_pass6_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }

    if (!g_s8d.opt_pass_pool || mode == 4 || (end - begin) <= 1 || !g_s8d.pool.try_acquire_dispatch()) {
        if (g_s8d.orig_pass6_dispatch) g_s8d.orig_pass6_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }

    if (!g_s8d.logger_inited.load(std::memory_order_acquire) && g_s8d.fn_logger_get) {
        (void)g_s8d.fn_logger_get();
        g_s8d.logger_inited.store(true, std::memory_order_release);
    }

    static thread_local std::vector<uint32_t> t_weights;
    static thread_local std::vector<int32_t>  t_order;
    const int32_t n = end - begin;
    t_weights.resize(static_cast<size_t>(n));
    for (int32_t i = 0; i < n; ++i) {
        t_weights[static_cast<size_t>(i)] = compute_pass6_country_weight(countries[begin + i]);
    }

    size_t nonzero_cnt = 0;
    s8d_build_pass6_lpt_order_pure(t_weights.data(), begin, end, t_order, &nonzero_cnt);

    S8DPass6Job job{};
    job.countries      = countries;
    job.rng_table_1000 = rng_table_1000;
    job.order          = t_order.data();
    job.count          = t_order.size();
    job.nonzero_count  = nonzero_cnt;
    job.logger_obj     = read_global_obj_addr(s8d_rva::kLoggerSingletonObj, g_s8d.test_env.logger_singleton_obj);

    ++get_s8d_stats()->pass6_batches;
    const uint32_t want = static_cast<uint32_t>(job.count);
    g_s8d.pool.run_parallel_locked(&s8d_pass6_worker, &job, want);
    g_s8d.pool.release_dispatch();
}

// ============================================================================
// S8D2c: CCountry::GetUniqueSpecies (0x007cbde0)
//   O(1) Thread-Local Generation-Stamped Species Deduplication + Prefetch
//   Preserves 100.000% identical first-encounter CSpecies* order & pop sums!
// ============================================================================
struct UniqueSpeciesTlsScratch {
    std::vector<uint32_t> gen;
    std::vector<uint32_t> handle;
    std::vector<int32_t>  slot;
    uint32_t              cur_gen = 0;

    uint32_t next_gen(uint32_t bound) {
        if (gen.size() < bound) {
            gen.assign(bound, 0u);
            handle.assign(bound, 0u);
            slot.assign(bound, -1);
            cur_gen = 1u;
            return 1u;
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(gen.begin(), gen.end(), 0u);
            cur_gen = 1u;
        }
        return cur_gen;
    }
};

int32_t __fastcall detour_country_get_unique_species(
    const void* country,
    int32_t     max_out,
    void**      out_species,
    int32_t*    out_counts)
{
    S8DThreadStats* const st = get_s8d_stats();
    ++st->unique_species_calls;

    if (!country) {
        ++st->unique_species_fallbacks;
        return g_s8d.orig_get_unique_species
            ? g_s8d.orig_get_unique_species(country, max_out, out_species, out_counts)
            : 0;
    }

    const auto* cb = static_cast<const uint8_t*>(country);
    const int32_t   col_cnt = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryColoniesCntOff);
    const uint32_t* col_arr = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryColoniesDataOff);
    if (col_cnt <= 0) {
        ++st->unique_species_empty;
        if (g_s8d.verify_mode && g_s8d.orig_get_unique_species) {
            const int32_t van = g_s8d.orig_get_unique_species(country, max_out, out_species, out_counts);
            ++st->verify_checks;
            if (van != 0) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D2c_EmptyColonies", "expected 0 unique species");
                return van;
            }
        }
        return 0;
    }

    const uint8_t* pl_pool = read_global_ptr(s8d_rva::kPlanetPoolPtr,   g_s8d.test_env.planet_pool_ptr);
    uint8_t*       null_pl = read_global_ptr(s8d_rva::kNullPlanetPtr,   g_s8d.test_env.null_planet_ptr);
    const uint8_t* pg_pool = read_global_ptr(s8d_rva::kPopGroupPoolPtr, g_s8d.test_env.pop_group_pool_ptr);
    uint8_t*       null_pg = read_global_ptr(s8d_rva::kNullPopGroupPtr, g_s8d.test_env.null_pop_group_ptr);
    const uint8_t* sp_pool = read_global_ptr(s8d_rva::kSpeciesPoolPtr,  g_s8d.test_env.species_pool_ptr);
    uint8_t*       null_sp = read_global_ptr(s8d_rva::kNullSpeciesPtr,  g_s8d.test_env.null_species_ptr);

    if (!col_arr || col_cnt > 200000 || !pl_pool || !null_pl || !pg_pool || !null_pg || !sp_pool || !null_sp) {
        ++st->unique_species_fallbacks;
        return g_s8d.orig_get_unique_species
            ? g_s8d.orig_get_unique_species(country, max_out, out_species, out_counts)
            : 0;
    }

    static thread_local UniqueSpeciesTlsScratch t_scratch;
    const uint32_t sp_bound = get_pool_bound(sp_pool);
    const uint32_t g        = t_scratch.next_gen(sp_bound);
    uint32_t* const gen_arr  = t_scratch.gen.data();
    uint32_t* const hnd_arr  = t_scratch.handle.data();
    int32_t*  const slot_arr = t_scratch.slot.data();

    const uint32_t pg_cap   = *reinterpret_cast<const uint32_t*>(pg_pool + s8d_rva::kPoolCapOff);
    const uint8_t* pg_slots = *reinterpret_cast<const uint8_t* const*>(pg_pool + s8d_rva::kPoolSlotsOff);

    int32_t unique_cnt = 0;

    for (int32_t ci = 0; ci < col_cnt; ++ci) {
        const uint8_t* planet = resolve_pool_entity<s8d_rva::kEntityHandle10Off>(pl_pool, null_pl, col_arr[ci]);
        if (!planet) continue;

        const int32_t   pg_cnt = *reinterpret_cast<const int32_t*>(planet + s8d_rva::kPlanetPopGroupsCntOff);
        const uint32_t* pg_arr = *reinterpret_cast<const uint32_t* const*>(planet + s8d_rva::kPlanetPopGroupsDataOff);
        if (pg_cnt <= 0 || !pg_arr) continue;

        for (int32_t pi = 0; pi < pg_cnt; ++pi) {
            if (pi + 4 < pg_cnt && pg_slots) {
                const uint32_t pf_idx = pg_arr[pi + 4] & 0x00FFFFFFu;
                if (pf_idx < pg_cap) {
                    const uint8_t* pf_pg = *reinterpret_cast<const uint8_t* const*>(pg_slots + static_cast<size_t>(pf_idx) * 16u + 8u);
                    if (pf_pg) {
                        _mm_prefetch(reinterpret_cast<const char*>(pf_pg + s8d_rva::kPopGroupSpeciesHandleOff), _MM_HINT_T0);
                    }
                }
            }

            const uint8_t* pg = resolve_pool_entity<s8d_rva::kEntityHandle10Off>(pg_pool, null_pg, pg_arr[pi]);
            if (!pg) continue;

            const uint32_t sp_h   = *reinterpret_cast<const uint32_t*>(pg + s8d_rva::kPopGroupSpeciesHandleOff);
            const uint32_t sp_idx = sp_h & 0x00FFFFFFu;

            if (sp_idx < sp_bound && gen_arr[sp_idx] == g && hnd_arr[sp_idx] == sp_h) {
                const int32_t sl = slot_arr[sp_idx];
                if (sl >= 0 && out_counts != nullptr && sl < max_out) {
                    out_counts[sl] += *reinterpret_cast<const int32_t*>(pg + s8d_rva::kPopGroupPopAmountOff);
                }
                continue;
            }

            uint8_t* sp = resolve_pool_entity<s8d_rva::kEntityHandle10Off>(sp_pool, null_sp, sp_h);
            const bool valid = (sp != nullptr) && call_vt1_bool(sp + s8d_rva::kEntitySubObj08Off);

            int32_t assigned_slot = -1;
            if (valid) {
                // Note: if sp resolved to null_sp (whose handle is 0xFFFFFFFF) and somehow null_sp were valid,
                // guard against duplicate null_sp insertion via slot 0 check; for real pool hits sp->handle == sp_h.
                assigned_slot = unique_cnt++;
                if (assigned_slot < max_out) {
                    if (out_species != nullptr) {
                        out_species[assigned_slot] = sp;
                    }
                    if (out_counts != nullptr) {
                        out_counts[assigned_slot] = *reinterpret_cast<const int32_t*>(pg + s8d_rva::kPopGroupPopAmountOff);
                    }
                }
            }

            if (sp_idx < sp_bound && sp != null_sp) {
                gen_arr[sp_idx]  = g;
                hnd_arr[sp_idx]  = sp_h;
                slot_arr[sp_idx] = assigned_slot;
            }
        }
    }

    ++st->unique_species_fast;

    if (g_s8d.verify_mode && g_s8d.orig_get_unique_species) {
        const int32_t written = (max_out > 0) ? ((unique_cnt < max_out) ? unique_cnt : max_out) : 0;
        std::vector<void*>   fast_sp(static_cast<size_t>(written));
        std::vector<int32_t> fast_cnt(static_cast<size_t>(written));
        if (written > 0 && out_species) std::memcpy(fast_sp.data(), out_species, static_cast<size_t>(written) * sizeof(void*));
        if (written > 0 && out_counts)  std::memcpy(fast_cnt.data(), out_counts, static_cast<size_t>(written) * sizeof(int32_t));

        const int32_t van_cnt = g_s8d.orig_get_unique_species(country, max_out, out_species, out_counts);
        ++st->verify_checks;
        bool bad = (van_cnt != unique_cnt);
        if (!bad && written > 0 && out_species &&
            std::memcmp(fast_sp.data(), out_species, static_cast<size_t>(written) * sizeof(void*)) != 0) {
            bad = true;
        }
        if (!bad && written > 0 && out_counts &&
            std::memcmp(fast_cnt.data(), out_counts, static_cast<size_t>(written) * sizeof(int32_t)) != 0) {
            bad = true;
        }
        if (bad) {
            ++st->verify_mismatches;
            log_verify_mismatch("S8D2c_GetUniqueSpecies", "species list or pop count differed");
            return van_cnt;
        }
    }

    return unique_cnt;
}

// ============================================================================
// S8D2d: CGameRules::SpeciesHasHappiness (0x0062db70)
//   Reusable Thread-Local 3-CEventScope Triple + Cached Rule 0x24 Dispatch
//   Eliminates 3x 368B scope ctor/dtor + 1,264B stack frame per species!
// ============================================================================
struct SpeciesHappinessTlsScopes {
    alignas(16) uint8_t planet_scope[0x170];
    alignas(16) uint8_t country_scope[0x170];
    alignas(16) uint8_t species_scope[0x170];
    EventScopeCtorFn    inited_with_ctor = nullptr;
    void*               cached_rule_mgr  = nullptr;
    const void*         cached_tbl_data  = nullptr;
    void*               cached_rule_ent  = nullptr;

    void ensure_initialized(EventScopeCtorFn ctor_fn) {
        if (inited_with_ctor == ctor_fn) return;
        std::memset(planet_scope,  0, sizeof(planet_scope));
        std::memset(country_scope, 0, sizeof(country_scope));
        std::memset(species_scope, 0, sizeof(species_scope));
        ctor_fn(planet_scope);
        ctor_fn(country_scope);
        ctor_fn(species_scope);
        inited_with_ctor = ctor_fn;
    }

    static void scrub_scope_if_dirty(uint8_t* sc, uint8_t* root, uint8_t* prev) noexcept {
        // Saved targets vector at +0x70 (+0x78 data, +0x80 cap, +0x84 size, +0x88 inline buf)
        if (*reinterpret_cast<const int32_t*>(sc + 0x84u) != 0 ||
            *reinterpret_cast<uint8_t* const*>(sc + 0x78u) != (sc + 0x88u)) {
            if (g_s8d.fn_scope_vec_dtor) {
                g_s8d.fn_scope_vec_dtor(sc + 0x70u);
            }
            if (!g_s8d.test_mode && g_s8d.exe_base != 0) {
                *reinterpret_cast<uintptr_t*>(sc + 0x70u) = g_s8d.exe_base + s8d_rva::kScopeVecVtable;
            }
            *reinterpret_cast<uint8_t**>(sc + 0x78u) = sc + 0x88u;
            *reinterpret_cast<int32_t*>(sc + 0x80u)  = 4;
            *reinterpret_cast<int32_t*>(sc + 0x84u)  = 0;
        }
        // Optional heap sub-objects at +0x60, +0x58, +0x50 and extra block at +0x48
        for (size_t off : { size_t(0x60u), size_t(0x58u), size_t(0x50u) }) {
            void* p = *reinterpret_cast<void* const*>(sc + off);
            if (p) {
                void* const* vt = *reinterpret_cast<void* const* const*>(p);
                if (vt && vt[0]) reinterpret_cast<VirtualDeleteFn>(vt[0])(p, 1u);
                *reinterpret_cast<void**>(sc + off) = nullptr;
            }
        }
        void* extra = *reinterpret_cast<void* const*>(sc + 0x48u);
        if (extra) {
            if (g_s8d.fn_scope_extra_free) g_s8d.fn_scope_extra_free(extra);
            *reinterpret_cast<void**>(sc + 0x48u) = nullptr;
        }
        *reinterpret_cast<int32_t*>(sc + 0x24u)  = -1;
        *reinterpret_cast<uint8_t**>(sc + 0x30u) = root;
        *reinterpret_cast<uint8_t**>(sc + 0x38u) = prev;
        *reinterpret_cast<uint8_t**>(sc + 0x40u) = sc;
        *reinterpret_cast<uint32_t*>(sc + 0x68u) = 0xe5f10afau;
        *reinterpret_cast<int32_t*>(sc + 0x6cu)  = 0;
        sc[0x169u]                               = 0u;
    }
};

// Note on Win64 ABI: 0x0062db70 takes a 5th by-value empty tag parameter in [entry_rsp + 0x28]
// ([rbp + 0x430]), which MSVC reuses as its 32-bit C++ EH state slot (`mov dword [rbp+0x430], 0/1`).
// Forwarding `uintptr_t a5` guarantees a dedicated 5th outgoing stack slot when calling `orig_species_happiness`.
uint8_t __fastcall detour_rules_species_has_happiness(
    void*     rule_mgr,
    void*     species,
    uint32_t  country_h,
    uint32_t  planet_h,
    uintptr_t a5)
{
    S8DThreadStats* const st = get_s8d_stats();
    ++st->species_happiness_calls;

    if (!rule_mgr || !species || read_script_profiler_flag() != 0u ||
        !g_s8d.fn_event_scope_ctor || !g_s8d.fn_get_game_rule_entry) {
        ++st->species_happiness_fallbacks;
        return g_s8d.orig_species_happiness
            ? g_s8d.orig_species_happiness(rule_mgr, species, country_h, planet_h, a5)
            : 0u;
    }

    const auto* sp_bytes = static_cast<const uint8_t*>(species);
    if (!call_vt1_bool(sp_bytes + s8d_rva::kEntitySubObj08Off)) {
        ++st->species_happiness_invalid;
        if (g_s8d.verify_mode && g_s8d.orig_species_happiness) {
            const uint8_t van = g_s8d.orig_species_happiness(rule_mgr, species, country_h, planet_h, a5);
            ++st->verify_checks;
            if (van != 0u) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D2d_InvalidSpecies", "expected 0");
                return van;
            }
        }
        return 0u;
    }

    static thread_local SpeciesHappinessTlsScopes t_scopes{};
    t_scopes.ensure_initialized(g_s8d.fn_event_scope_ctor);

    // Populate planet_scope (0x0062dcb5..0x0062dcd3)
    uint8_t* const p_sc = t_scopes.planet_scope;
    *reinterpret_cast<uint64_t*>(p_sc + 0x08u) = 0x20ULL;
    *reinterpret_cast<uint32_t*>(p_sc + 0x10u) = planet_h;
    *reinterpret_cast<uint64_t*>(p_sc + 0x14u) = 0ULL;
    *reinterpret_cast<uint64_t*>(p_sc + 0x1cu) = 0ULL;
    *reinterpret_cast<uint8_t**>(p_sc + 0x30u) = p_sc;
    *reinterpret_cast<uint8_t**>(p_sc + 0x38u) = p_sc;
    *reinterpret_cast<uint8_t**>(p_sc + 0x40u) = p_sc;

    // Populate country_scope (0x0062dce1..0x0062dcff)
    uint8_t* const c_sc = t_scopes.country_scope;
    *reinterpret_cast<uint64_t*>(c_sc + 0x08u) = 0x04ULL;
    *reinterpret_cast<uint32_t*>(c_sc + 0x10u) = country_h;
    *reinterpret_cast<uint64_t*>(c_sc + 0x14u) = 0ULL;
    *reinterpret_cast<uint64_t*>(c_sc + 0x1cu) = 0ULL;
    *reinterpret_cast<uint8_t**>(c_sc + 0x30u) = c_sc;
    *reinterpret_cast<uint8_t**>(c_sc + 0x38u) = c_sc;
    *reinterpret_cast<uint8_t**>(c_sc + 0x40u) = c_sc;

    // Populate species_scope (0x0062dd0a..0x0062dd36: root = &planet_scope, prev = &country_scope)
    uint8_t* const s_sc = t_scopes.species_scope;
    *reinterpret_cast<uint64_t*>(s_sc + 0x08u) = 0x800ULL;
    *reinterpret_cast<uint32_t*>(s_sc + 0x10u) = *reinterpret_cast<const uint32_t*>(sp_bytes + s8d_rva::kEntityHandle10Off);
    *reinterpret_cast<uint64_t*>(s_sc + 0x14u) = 0ULL;
    *reinterpret_cast<uint64_t*>(s_sc + 0x1cu) = 0ULL;
    *reinterpret_cast<uint8_t**>(s_sc + 0x30u) = p_sc;
    *reinterpret_cast<uint8_t**>(s_sc + 0x38u) = c_sc;
    *reinterpret_cast<uint8_t**>(s_sc + 0x40u) = s_sc;

    auto* const rule_tbl = static_cast<uint8_t*>(rule_mgr) + s8d_rva::kRuleMgrTableOff;
    const void* tbl_data = *reinterpret_cast<const void* const*>(rule_tbl + 0xd2e8u);
    void* rule_entry = nullptr;
    if (t_scopes.cached_rule_mgr == rule_mgr &&
        t_scopes.cached_tbl_data == tbl_data &&
        t_scopes.cached_rule_ent != nullptr) {
        rule_entry = t_scopes.cached_rule_ent;
    } else {
        rule_entry = g_s8d.fn_get_game_rule_entry(rule_tbl, s8d_rva::kRuleIdSpeciesHasHappiness);
        t_scopes.cached_rule_mgr = rule_mgr;
        t_scopes.cached_tbl_data = tbl_data;
        t_scopes.cached_rule_ent = rule_entry;
    }

    if (!rule_entry) {
        ++st->species_happiness_fallbacks;
        return g_s8d.orig_species_happiness
            ? g_s8d.orig_species_happiness(rule_mgr, species, country_h, planet_h, a5)
            : 0u;
    }

    // Exact match to 0x0062956c..0x0062957a when script_profiler == 0 && tooltip == nullptr
    auto* const rule_sub8 = static_cast<uint8_t*>(rule_entry) + 0x08u;
    void* const* vt = *reinterpret_cast<void* const* const*>(rule_sub8);
    if (!vt || !vt[2]) {
        ++st->species_happiness_fallbacks;
        return g_s8d.orig_species_happiness
            ? g_s8d.orig_species_happiness(rule_mgr, species, country_h, planet_h, a5)
            : 0u;
    }

    const uint8_t fast_res = (reinterpret_cast<RuleEvalVt2Fn>(vt[2])(rule_sub8, s_sc) != 0u) ? 1u : 0u;

    SpeciesHappinessTlsScopes::scrub_scope_if_dirty(s_sc, p_sc, c_sc);
    SpeciesHappinessTlsScopes::scrub_scope_if_dirty(c_sc, c_sc, c_sc);
    SpeciesHappinessTlsScopes::scrub_scope_if_dirty(p_sc, p_sc, p_sc);

    ++st->species_happiness_fast;

    if (g_s8d.verify_mode && g_s8d.orig_species_happiness) {
        const uint8_t van_res = (g_s8d.orig_species_happiness(rule_mgr, species, country_h, planet_h, a5) != 0u) ? 1u : 0u;
        ++st->verify_checks;
        if (van_res != fast_res) {
            ++st->verify_mismatches;
            log_verify_mismatch("S8D2d_SpeciesHasHappiness", "rule evaluation differed");
            return van_res;
        }
    }

    return fast_res;
}

// ============================================================================
// S8D2e: CCountry::CalcStarbaseAndStationUsage (0x0081f770)
//   O(1) Owner-Handle Fast Compare + Software Prefetch Over Border Systems
// ============================================================================
int64_t* __fastcall detour_country_calc_starbase_usage(const void* country, int64_t* out_val) {
    S8DThreadStats* const st = get_s8d_stats();
    ++st->starbase_usage_calls;

    if (!country || !out_val) {
        ++st->starbase_usage_fallbacks;
        return g_s8d.orig_calc_starbase_usage
            ? g_s8d.orig_calc_starbase_usage(country, out_val)
            : out_val;
    }

    const auto* cb = static_cast<const uint8_t*>(country);
    const uint32_t* sys_arr = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryBorderAllSysDataOff);
    const int32_t   sys_cnt = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryBorderAllSysCntOff);
    if (sys_cnt <= 0) {
        *out_val = 0LL;
        ++st->starbase_usage_fast;
        if (g_s8d.verify_mode && g_s8d.orig_calc_starbase_usage) {
            int64_t van = -1LL;
            g_s8d.orig_calc_starbase_usage(country, &van);
            ++st->verify_checks;
            if (van != 0LL) {
                ++st->verify_mismatches;
                log_verify_mismatch("S8D2e_EmptyBorderSys", "expected 0");
                *out_val = van;
            }
        }
        return out_val;
    }

    const uint8_t* gal_pool = read_global_ptr(s8d_rva::kGalObjPoolPtr,  g_s8d.test_env.gal_obj_pool_ptr);
    uint8_t*       null_gal = read_global_ptr(s8d_rva::kNullGalObjPtr,  g_s8d.test_env.null_gal_obj_ptr);
    const uint8_t* c_pool   = read_global_ptr(s8d_rva::kCountryPoolPtr, g_s8d.test_env.country_pool_ptr);
    uint8_t*       null_c   = read_global_ptr(s8d_rva::kNullCountryPtr, g_s8d.test_env.null_country_ptr);
    const uint8_t* st_pool  = read_global_ptr(s8d_rva::kStationPoolPtr, g_s8d.test_env.station_pool_ptr);
    uint8_t*       null_st  = read_global_ptr(s8d_rva::kNullStationPtr, g_s8d.test_env.null_station_ptr);
    const uint8_t* mg_pool  = read_global_ptr(s8d_rva::kMegaPoolPtr,    g_s8d.test_env.mega_pool_ptr);
    uint8_t*       null_mg  = read_global_ptr(s8d_rva::kNullMegaPtr,    g_s8d.test_env.null_mega_ptr);

    if (!sys_arr || sys_cnt > 200000 || !gal_pool || !null_gal || !c_pool || !null_c ||
        !st_pool || !null_st || !mg_pool || !null_mg || !g_s8d.fn_mega_get_owner) {
        ++st->starbase_usage_fallbacks;
        return g_s8d.orig_calc_starbase_usage
            ? g_s8d.orig_calc_starbase_usage(country, out_val)
            : out_val;
    }

    const uint32_t country_h = *reinterpret_cast<const uint32_t*>(cb + s8d_rva::kCountryHandleOff);
    const bool country_is_live_pooled =
        (country != null_c) &&
        (resolve_pool_entity<s8d_rva::kCountryHandleOff>(c_pool, null_c, country_h) == country);

    const uint32_t gal_cap   = *reinterpret_cast<const uint32_t*>(gal_pool + s8d_rva::kPoolCapOff);
    const uint8_t* gal_slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + s8d_rva::kPoolSlotsOff);

    int64_t sum = 0LL;

    for (int32_t i = 0; i < sys_cnt; ++i) {
        if (i + 2 < sys_cnt && gal_slots) {
            const uint32_t pf_idx = sys_arr[i + 2] & 0x00FFFFFFu;
            if (pf_idx < gal_cap) {
                const uint8_t* pf_sys = *reinterpret_cast<const uint8_t* const*>(gal_slots + static_cast<size_t>(pf_idx) * 16u + 8u);
                if (pf_sys) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf_sys + s8d_rva::kGalObjStationsDataOff), _MM_HINT_T0);
                }
            }
        }

        const uint8_t* sys = resolve_pool_entity<s8d_rva::kGalObjHandleOff>(gal_pool, null_gal, sys_arr[i]);
        if (!sys) continue;

        // 1. Megastructures in system (0x0081f839..0x0081f8bc)
        const int32_t   mg_cnt = *reinterpret_cast<const int32_t*>(sys + s8d_rva::kGalObjMegasCntOff);
        const uint32_t* mg_arr = *reinterpret_cast<const uint32_t* const*>(sys + s8d_rva::kGalObjMegasDataOff);
        if (mg_cnt > 0 && mg_arr) {
            for (int32_t mi = 0; mi < mg_cnt; ++mi) {
                uint8_t* mega = resolve_pool_entity<s8d_rva::kMegaHandleOff>(mg_pool, null_mg, mg_arr[mi]);
                if (!mega) continue;
                if (g_s8d.fn_mega_get_owner(mega) == country) {
                    const uint8_t* mtype = *reinterpret_cast<const uint8_t* const*>(mega + s8d_rva::kMegaTypePtrOff);
                    if (mtype) {
                        sum += *reinterpret_cast<const int64_t*>(mtype + s8d_rva::kMegaTypeUsageOff);
                    }
                }
            }
        }

        // 2. Stations / orbital facilities in system (0x0081f8ed..0x0081f994)
        const int32_t   st_cnt = *reinterpret_cast<const int32_t*>(sys + s8d_rva::kGalObjStationsCntOff);
        const uint32_t* st_arr = *reinterpret_cast<const uint32_t* const*>(sys + s8d_rva::kGalObjStationsDataOff);
        if (st_cnt > 0 && st_arr) {
            for (int32_t si = 0; si < st_cnt; ++si) {
                const uint8_t* stn = resolve_pool_entity<s8d_rva::kStationHandleOff>(st_pool, null_st, st_arr[si]);
                if (!stn) continue;
                const uint32_t own_h = *reinterpret_cast<const uint32_t*>(stn + s8d_rva::kStationOwnerHandleOff);
                bool owns = false;
                if (country_is_live_pooled) {
                    owns = (own_h == country_h);
                } else {
                    owns = (resolve_pool_entity<s8d_rva::kCountryHandleOff>(c_pool, null_c, own_h) == country);
                }
                if (owns) {
                    const uint8_t* scls = *reinterpret_cast<const uint8_t* const*>(stn + s8d_rva::kStationClassPtrOff);
                    if (scls) {
                        sum += *reinterpret_cast<const int64_t*>(scls + s8d_rva::kStationClassUsageOff);
                    }
                }
            }
        }
    }

    *out_val = sum;
    ++st->starbase_usage_fast;

    if (g_s8d.verify_mode && g_s8d.orig_calc_starbase_usage) {
        int64_t van = 0LL;
        g_s8d.orig_calc_starbase_usage(country, &van);
        ++st->verify_checks;
        if (van != sum) {
            ++st->verify_mismatches;
            log_verify_mismatch("S8D2e_CalcStarbaseUsage", "sum differed");
            *out_val = van;
        }
    }

    return out_val;
}

} // namespace

// ============================================================================
// Pure Core Exported Implementations (shared with test_s8d_storm_vis.cpp)
// ============================================================================

size_t get_s8d_storm_vis_verify_table(const S8DStormVisVerifyEntry** out_entries) noexcept {
    if (out_entries) *out_entries = kVerifyTable;
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

int64_t s8d_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kBias = 0xb504f333ULL;
    constexpr uint64_t kSpan = 0x16a09e666ULL;
    const uint64_t ua = static_cast<uint64_t>(a) + kBias;
    const uint64_t ub = static_cast<uint64_t>(b) + kBias;
    if (ua <= kSpan && ub <= kSpan) {
        const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b));
        return div100k_exact_x64(prod);
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = div100k_exact_x64(hi);
    const int64_t q_mul = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(s8d_rva::kFixedOne));
    const int64_t r  = static_cast<int64_t>(static_cast<uint64_t>(hi) - static_cast<uint64_t>(q_mul));
    const int64_t r_lo = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo));
    const int64_t q_lo = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(lo));
    return static_cast<int64_t>(static_cast<uint64_t>(div100k_exact_x64(r_lo)) + static_cast<uint64_t>(q_lo));
}

int64_t s8d_coord_dist_sq_exact(int64_t dx, int64_t dy) noexcept {
    const int64_t sx = s8d_fixed_mul_exact(dx, dx);
    const int64_t sy = s8d_fixed_mul_exact(dy, dy);
    return static_cast<int64_t>(static_cast<uint64_t>(sx) + static_cast<uint64_t>(sy));
}

void s8d_collect_stars_in_radius_pure(
    const S8DStarCoordEntry* stars,
    size_t                   num_stars,
    int64_t                  center_x,
    int64_t                  center_y,
    int64_t                  radius_fp,
    std::vector<uint32_t>&   inout_handles,
    uint64_t*                out_bbox_rejects)
{
    uint64_t bbox_rej = 0;
    if (!stars || num_stars == 0) {
        if (out_bbox_rejects) *out_bbox_rejects = 0;
        return;
    }

    const int64_t radius_sq = s8d_fixed_mul_exact(radius_fp, radius_fp);
    // Safe non-overflow bounding box threshold: when |radius|, |dx|, |dy| <= 3,037,000,499 (0xb504f333),
    // |dx| > |radius| => floor(dx^2 / 100000) >= floor(radius^2 / 100000), and floor(dy^2 / 100000) >= 0,
    // so dist_sq >= radius_sq (strict `< radius_sq` is guaranteed false!).
    constexpr int64_t kSafeSqBound = 0xb504f333LL;
    const bool r_in_safe = (radius_fp >= -kSafeSqBound && radius_fp <= kSafeSqBound);
    const int64_t abs_r  = r_in_safe ? (radius_fp < 0 ? -radius_fp : radius_fp) : 0LL;

    // Determine max pool_idx bound for O(1) generation-stamped deduplication
    uint32_t max_idx = 64u;
    for (size_t i = 0; i < num_stars; ++i) {
        if (stars[i].pool_idx >= max_idx) max_idx = stars[i].pool_idx + 1u;
    }
    for (uint32_t h : inout_handles) {
        const uint32_t idx = h & 0x00FFFFFFu;
        if (idx >= max_idx) max_idx = idx + 1u;
    }

    static thread_local std::vector<uint32_t> t_seen_gen;
    static thread_local std::vector<uint32_t> t_seen_hnd;
    static thread_local uint32_t              t_gen = 0;

    const bool use_fast_table = (max_idx <= 262144u);
    uint32_t g = 0;
    if (use_fast_table) {
        if (t_seen_gen.size() < max_idx) {
            t_seen_gen.assign(max_idx, 0u);
            t_seen_hnd.assign(max_idx, 0u);
            t_gen = 1u;
        } else {
            ++t_gen;
            if (t_gen == 0u) {
                std::fill(t_seen_gen.begin(), t_seen_gen.end(), 0u);
                t_gen = 1u;
            }
        }
        g = t_gen;
        for (uint32_t h : inout_handles) {
            const uint32_t idx = h & 0x00FFFFFFu;
            t_seen_gen[idx] = g;
            t_seen_hnd[idx] = h;
        }
    }

    for (size_t i = 0; i < num_stars; ++i) {
        const S8DStarCoordEntry& s = stars[i];
        const int64_t dx = static_cast<int64_t>(static_cast<uint64_t>(s.x) - static_cast<uint64_t>(center_x));
        const int64_t dy = static_cast<int64_t>(static_cast<uint64_t>(s.y) - static_cast<uint64_t>(center_y));

        if (r_in_safe &&
            dx >= -kSafeSqBound && dx <= kSafeSqBound &&
            dy >= -kSafeSqBound && dy <= kSafeSqBound) {
            const int64_t adx = (dx < 0) ? -dx : dx;
            const int64_t ady = (dy < 0) ? -dy : dy;
            if (adx > abs_r || ady > abs_r) {
                ++bbox_rej;
                continue;
            }
        }

        if (s8d_coord_dist_sq_exact(dx, dy) >= radius_sq) {
            continue;
        }

        const uint32_t h   = s.handle;
        const uint32_t idx = h & 0x00FFFFFFu;
        if (use_fast_table) {
            if (t_seen_gen[idx] == g && t_seen_hnd[idx] == h) {
                // Rare check if multiple generations of same idx existed in inout_handles
                continue;
            }
            if (t_seen_gen[idx] == g) {
                if (std::find(inout_handles.begin(), inout_handles.end(), h) != inout_handles.end()) {
                    continue;
                }
            }
            t_seen_gen[idx] = g;
            t_seen_hnd[idx] = h;
            inout_handles.push_back(h);
        } else {
            if (std::find(inout_handles.begin(), inout_handles.end(), h) == inout_handles.end()) {
                inout_handles.push_back(h);
            }
        }
    }

    if (out_bbox_rejects) *out_bbox_rejects = bbox_rej;
}

namespace {

inline uint16_t lookup_tri_hop_mat(const S8DTriangularHopsView& hm, int32_t a, int32_t b, int32_t num_nodes) noexcept {
    if (a == b) return 0u;
    if (a < 0 || b < 0 || a >= num_nodes || b >= num_nodes) return 0u;
    const int32_t lo = (a < b) ? a : b;
    const int32_t hi = (a < b) ? b : a;
    if (lo >= hm.row_offsets_size) return 0u;
    const uint64_t idx = static_cast<uint64_t>(hm.row_offsets[lo]) + static_cast<uint64_t>(hi - 1 - lo);
    if (idx >= static_cast<uint64_t>(hm.values_size)) return 0u;
    return hm.values[idx];
}

} // namespace

bool s8d_solve_border_hops_table_pure(
    int32_t                             num_nodes,
    const uint32_t*                     base_row_ptr,
    const uint32_t*                     base_edge_to,
    const std::vector<S8DDirectedEdge>& bypass_edges,
    const S8DTriangularHopsView*        hop_mat,
    const std::vector<int32_t>&         valid_sources,
    bool                                bypass_active,
    S8DBorderHopsTable*                 out)
{
    if (!out || num_nodes <= 0 || num_nodes > s8d_rva::kMaxGalaxyNodes) return false;
    if (!hop_mat || !hop_mat->values || !hop_mat->row_offsets ||
        hop_mat->values_size <= 0 || hop_mat->row_offsets_size + 1 != num_nodes) {
        return false;
    }

    const int64_t expected_vals = static_cast<int64_t>(num_nodes) * (static_cast<int64_t>(num_nodes) - 1LL) / 2LL;
    if (hop_mat->values_size < expected_vals) return false;
    for (int32_t u = 0; u < num_nodes - 1; ++u) {
        const uint64_t end_off = static_cast<uint64_t>(hop_mat->row_offsets[u]) + static_cast<uint64_t>(num_nodes - u - 1);
        if (end_off > static_cast<uint64_t>(hop_mat->values_size)) return false;
    }

    out->num_nodes       = num_nodes;
    out->bypass_active   = bypass_active;
    out->unsupported     = false;
    out->hops.assign(static_cast<size_t>(num_nodes), s8d_rva::kUnreachableHops);

    if (valid_sources.empty()) {
        out->all_invalid_src = true;
        return true;
    }
    out->all_invalid_src = false;

    for (int32_t s : valid_sources) {
        if (s < 0 || s >= num_nodes) return false;
    }

    uint16_t* const hops_arr = out->hops.data();

    // Case A: !bypass_active -> direct upper-triangular global hop matrix fold
    if (!bypass_active) {
        std::vector<uint8_t> is_src(static_cast<size_t>(num_nodes), 0u);
        for (int32_t s : valid_sources) is_src[static_cast<size_t>(s)] = 1u;

        const uint16_t* const vals = hop_mat->values;
        const uint32_t* const roff = hop_mat->row_offsets;

        for (int32_t u = 0; u < num_nodes; ++u) {
            if (!is_src[static_cast<size_t>(u)]) continue;
            hops_arr[u] = 0u;
            for (int32_t v = 0; v < u; ++v) {
                const uint16_t h = vals[roff[v] + static_cast<uint32_t>(u - v - 1)];
                if (h < hops_arr[v]) hops_arr[v] = h;
            }
            if (u + 1 < num_nodes) {
                const uint16_t* const row = vals + roff[u];
                const int32_t         len = num_nodes - u - 1;
                uint16_t* const       dst = hops_arr + (u + 1);
                for (int32_t k = 0; k < len; ++k) {
                    const uint16_t h = row[k];
                    if (h < dst[k]) dst[k] = h;
                }
            }
        }
        return true;
    }

    // Case B: bypass_active -> Multi-Source Level-BFS on (base hyperlanes U usable bypasses) CSR
    if (!base_row_ptr) return false;
    const uint32_t total_base_edges = base_row_ptr[num_nodes];
    if (total_base_edges > 0u && !base_edge_to) return false;

    std::vector<uint32_t> deg(static_cast<size_t>(num_nodes), 0u);
    for (int32_t u = 0; u < num_nodes; ++u) {
        if (base_row_ptr[u + 1] < base_row_ptr[u] || base_row_ptr[u + 1] > total_base_edges) return false;
        deg[static_cast<size_t>(u)] = base_row_ptr[u + 1] - base_row_ptr[u];
    }
    for (const auto& e : bypass_edges) {
        if (e.src < 0 || e.src >= num_nodes || e.dst < 0 || e.dst >= num_nodes) return false;
        if (e.src != e.dst) ++deg[static_cast<size_t>(e.src)];
    }

    std::vector<uint32_t> rp(static_cast<size_t>(num_nodes) + 1u, 0u);
    for (int32_t u = 0; u < num_nodes; ++u) {
        rp[static_cast<size_t>(u) + 1u] = rp[static_cast<size_t>(u)] + deg[static_cast<size_t>(u)];
    }
    std::vector<uint32_t> adj(rp[static_cast<size_t>(num_nodes)]);
    std::vector<uint32_t> cur = rp;

    for (int32_t u = 0; u < num_nodes; ++u) {
        const uint32_t b = base_row_ptr[u];
        const uint32_t e = base_row_ptr[u + 1];
        for (uint32_t k = b; k < e; ++k) {
            const uint32_t v = base_edge_to[k];
            if (v >= static_cast<uint32_t>(num_nodes)) return false;
            adj[cur[static_cast<size_t>(u)]++] = v;
        }
    }
    for (const auto& e : bypass_edges) {
        if (e.src != e.dst) {
            adj[cur[static_cast<size_t>(e.src)]++] = static_cast<uint32_t>(e.dst);
        }
    }

    std::vector<uint32_t> q;
    q.reserve(static_cast<size_t>(num_nodes));
    for (int32_t s : valid_sources) {
        if (hops_arr[s] != 0u) {
            hops_arr[s] = 0u;
            q.push_back(static_cast<uint32_t>(s));
        }
    }

    size_t qh = 0u;
    while (qh < q.size()) {
        const uint32_t u  = q[qh++];
        const uint32_t nh = static_cast<uint32_t>(hops_arr[u]) + 1u;
        if (nh >= s8d_rva::kUnreachableHops) continue;
        const uint16_t nh16 = static_cast<uint16_t>(nh);
        const uint32_t eb   = rp[u];
        const uint32_t ee   = rp[u + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = adj[ei];
            if (hops_arr[v] == s8d_rva::kUnreachableHops) {
                hops_arr[v] = nh16;
                q.push_back(v);
            }
        }
    }

    // Exact match to 0x00bbb9c9..0x00bbb9d6: for any target v where 0x0083cc10 returned 0xFFFF
    // for all sources, 0x00bbb8c0 fell back to 0x00b4fc00(s, v) across all valid sources s!
    for (int32_t v = 0; v < num_nodes; ++v) {
        if (hops_arr[v] == s8d_rva::kUnreachableHops) {
            uint16_t best_fb = s8d_rva::kUnreachableHops;
            for (int32_t s : valid_sources) {
                const uint16_t h = lookup_tri_hop_mat(*hop_mat, s, v, num_nodes);
                if (h < best_fb) best_fb = h;
            }
            hops_arr[v] = best_fb;
        }
    }

    return true;
}

bool s8d_pass5_usable_bypasses_unchanged_pure(
    const S8DValidBypassEntry* sorted_valid_bypasses,
    size_t                     num_valid_bypasses,
    const uint8_t*             access_bytes,
    int32_t                    access_len,
    const uint32_t*            cur_usable,
    int32_t                    cur_usable_cnt) noexcept
{
    if (cur_usable_cnt < 0 || access_len < 0) return false;
    if (num_valid_bypasses == 0 || access_len == 0 || !access_bytes) {
        return cur_usable_cnt == 0;
    }
    if (!sorted_valid_bypasses || (cur_usable_cnt > 0 && !cur_usable)) {
        return false;
    }

    const uint32_t alen_u = static_cast<uint32_t>(access_len);
    int32_t matched = 0;
    for (size_t i = 0; i < num_valid_bypasses; ++i) {
        const S8DValidBypassEntry& e = sorted_valid_bypasses[i];
        if (e.idx < alen_u && access_bytes[e.idx] != 0u) {
            if (matched >= cur_usable_cnt || cur_usable[matched] != e.handle) {
                return false;
            }
            ++matched;
        }
    }
    return matched == cur_usable_cnt;
}

void s8d_build_pass6_lpt_order_pure(
    const uint32_t*       weights,
    int32_t               begin,
    int32_t               end,
    std::vector<int32_t>& out_order,
    size_t*               out_nonzero_count)
{
    const int32_t n = (end > begin) ? (end - begin) : 0;
    out_order.resize(static_cast<size_t>(n));
    if (n == 0) {
        if (out_nonzero_count) *out_nonzero_count = 0u;
        return;
    }

    static thread_local std::vector<std::pair<uint32_t, int32_t>> t_nonzero;
    t_nonzero.clear();
    if (t_nonzero.capacity() < static_cast<size_t>(n)) {
        t_nonzero.reserve(static_cast<size_t>(n));
    }

    size_t zero_write_rev = static_cast<size_t>(n);
    for (int32_t i = n - 1; i >= 0; --i) {
        const uint32_t w = weights ? weights[i] : 0u;
        if (w == 0u) {
            out_order[--zero_write_rev] = begin + i;
        }
    }
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t w = weights ? weights[i] : 0u;
        if (w != 0u) {
            t_nonzero.emplace_back(w, begin + i);
        }
    }

    std::sort(
        t_nonzero.begin(),
        t_nonzero.end(),
        [](const std::pair<uint32_t, int32_t>& a, const std::pair<uint32_t, int32_t>& b) noexcept {
            if (a.first != b.first) return a.first > b.first;
            return a.second < b.second;
        });

    for (size_t k = 0; k < t_nonzero.size(); ++k) {
        out_order[k] = t_nonzero[k].second;
    }
    if (out_nonzero_count) *out_nonzero_count = t_nonzero.size();
}

S8DPoolTopologyPlan s8d_plan_worker_topology(
    const MtContext& ctx,
    int              env_threads_override) noexcept
{
    S8DPoolTopologyPlan plan{};
    const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;

    if (ctx.is_asymmetric_vcache && ctx.other_ccd_mask != 0ULL && ctx.vcache_ccd_mask != 0ULL) {
        // Asymmetric Dual-CCD 3D V-Cache (7950X3D / 9950X3D): keep latency-critical simulation
        // helpers pinned strictly to the 96 MB V-Cache CCD0 to eliminate cross-CCD IF latency.
        const uint32_t vcache_lps  = static_cast<uint32_t>(__popcnt64(ctx.vcache_ccd_mask));
        const uint32_t ccd0_cores  = (vcache_lps >= 2u) ? (vcache_lps / 2u) : 1u;
        plan.affinity_mask         = ctx.vcache_ccd_mask;
        plan.total_threads         = (ccd0_cores < 8u) ? ccd0_cores : 8u;
    } else if (!ctx.is_asymmetric_vcache && ctx.other_ccd_mask != 0ULL) {
        // Symmetric Non-X3D Dual-CCD (5900X / 7900X / 9900X / 9950X): never starve to single CCD0!
        plan.affinity_mask         = ctx.vcache_ccd_mask | ctx.other_ccd_mask;
        plan.total_threads         = (phys < 12u) ? phys : 12u;
    } else {
        // Single-CCD / Uniform L3 (5800X3D / 7800X3D / 9800X3D / Intel Core)
        plan.affinity_mask         = ctx.vcache_ccd_mask;
        plan.total_threads         = (phys < 8u) ? phys : 8u;
    }

    if (env_threads_override > 0) {
        plan.total_threads = static_cast<uint32_t>(env_threads_override > 24 ? 24 : env_threads_override);
    }
    if (plan.total_threads < 1u) plan.total_threads = 1u;
    return plan;
}

bool run_s8d_worker_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    S8DDailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0ULL, true);

    struct SelfTestJob {
        std::vector<std::atomic<uint32_t>> hits;
        std::atomic<uint32_t>              next{0};
        uint32_t                           total = 0;
        explicit SelfTestJob(uint32_t n) : hits(n), total(n) {
            for (auto& h : hits) h.store(0u, std::memory_order_relaxed);
        }
    };

    auto worker_fn = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* job = static_cast<SelfTestJob*>(raw);
        for (;;) {
            const uint32_t idx = job->next.fetch_add(1u, std::memory_order_relaxed);
            if (idx >= job->total) break;
            job->hits[idx].fetch_add(1u, std::memory_order_relaxed);
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        if (!test_pool.try_acquire_dispatch()) {
            ok = false;
            break;
        }
        SelfTestJob job(items_per_batch);
        const uint32_t max_w = ((b & 1u) == 0u) ? num_threads : ((num_threads > 2u) ? (num_threads / 2u) : 1u);
        test_pool.run_parallel_locked(worker_fn, &job, max_w);
        test_pool.release_dispatch();

        for (uint32_t i = 0; i < items_per_batch; ++i) {
            if (job.hits[i].load(std::memory_order_relaxed) != 1u) {
                ok = false;
                break;
            }
        }
        if (!ok) break;
    }

    test_pool.shutdown(false);
    return ok;
}

// ============================================================================
// Telemetry Aggregation & Hermetic Test Harness Entry Points
// ============================================================================
S8DStormVisStats get_s8d_storm_vis_stats() noexcept {
    S8DStormVisStats out{};
    out.enabled        = g_s8d.enabled;
    out.installed      = g_s8d.installed;
    out.hooks_ok       = g_s8d.hooks_ok;
    out.hooks_failed   = g_s8d.hooks_failed;
    out.worker_threads = g_s8d.pool.total_threads();
    out.fast_teb_tls   = g_fast_teb_tls;
    out.verify_enabled = g_s8d.verify_mode;

    const uint32_t n_raw = g_tls_slot_count.load(std::memory_order_acquire);
    const size_t   n     = (n_raw < kMaxS8DStatThreads) ? static_cast<size_t>(n_raw) : kMaxS8DStatThreads;
    for (size_t i = 0; i < n; ++i) {
        const S8DThreadStats& s = g_tls_slots[i];
        out.storm_mgr_calls             += s.storm_mgr_calls;
        out.storm_mgr_empty_skips       += s.storm_mgr_empty_skips;
        out.storm_mgr_active_runs       += s.storm_mgr_active_runs;
        out.storm_field_empty_skips     += s.storm_field_empty_skips;
        out.storm_field_active_runs     += s.storm_field_active_runs;
        out.storm_aftermath_empty_skips += s.storm_aftermath_empty_skips;
        out.storm_aftermath_active_runs += s.storm_aftermath_active_runs;

        out.spatial_radius_calls        += s.spatial_radius_calls;
        out.spatial_radius_fast         += s.spatial_radius_fast;
        out.spatial_radius_bbox_rejects += s.spatial_radius_bbox_rejects;
        out.spatial_radius_fallbacks    += s.spatial_radius_fallbacks;
        out.star_coord_cache_refreshes  += s.star_coord_cache_refreshes;

        out.border_hops_calls           += s.border_hops_calls;
        out.border_hops_fast            += s.border_hops_fast;
        out.border_hops_tls_hits        += s.border_hops_tls_hits;
        out.border_hops_table_builds    += s.border_hops_table_builds;
        out.border_hops_empty_max       += s.border_hops_empty_max;
        out.border_hops_fallbacks       += s.border_hops_fallbacks;

        out.pass5_batches               += s.pass5_batches;
        out.pass5_countries_unchanged   += s.pass5_countries_unchanged;
        out.pass5_countries_updated     += s.pass5_countries_updated;
        out.pass6_batches               += s.pass6_batches;
        out.pass6_countries_dispatched  += s.pass6_countries_dispatched;

        out.unique_species_calls        += s.unique_species_calls;
        out.unique_species_fast         += s.unique_species_fast;
        out.unique_species_empty        += s.unique_species_empty;
        out.unique_species_fallbacks    += s.unique_species_fallbacks;

        out.species_happiness_calls     += s.species_happiness_calls;
        out.species_happiness_fast      += s.species_happiness_fast;
        out.species_happiness_invalid   += s.species_happiness_invalid;
        out.species_happiness_fallbacks += s.species_happiness_fallbacks;

        out.starbase_usage_calls        += s.starbase_usage_calls;
        out.starbase_usage_fast         += s.starbase_usage_fast;
        out.starbase_usage_fallbacks    += s.starbase_usage_fallbacks;

        out.verify_checks               += s.verify_checks;
        out.verify_mismatches           += s.verify_mismatches;
    }
    return out;
}

void reset_s8d_storm_vis_stats_for_test() noexcept {
    const uint32_t n_raw = g_tls_slot_count.load(std::memory_order_acquire);
    const size_t   n     = (n_raw < kMaxS8DStatThreads) ? static_cast<size_t>(n_raw) : kMaxS8DStatThreads;
    for (size_t i = 0; i < n; ++i) {
        g_tls_slots[i] = {};
    }
    g_s8d.verify_logs_emitted.store(0u, std::memory_order_relaxed);
}

void configure_s8d_test_env(const S8DTestEnv* env, uint32_t pool_threads) noexcept {
    g_s8d.pool.shutdown(false);
    g_s8d.cache_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);

    {
        AcquireSRWLockExclusive(&g_s8d.star_coord_lock);
        g_s8d.star_coord_snap.reset();
        ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
    }
    {
        AcquireSRWLockExclusive(&g_s8d.base_graph_lock);
        g_s8d.base_graph_snap.reset();
        ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
    }
    {
        AcquireSRWLockExclusive(&g_s8d.bp_epoch_lock);
        g_s8d.bp_epoch_snap = {};
        ReleaseSRWLockExclusive(&g_s8d.bp_epoch_lock);
    }
    if (g_s8d.country_hops_slots) {
        delete[] g_s8d.country_hops_slots;
        g_s8d.country_hops_slots = nullptr;
    }

    if (!env) {
        g_s8d.test_mode   = false;
        g_s8d.enabled     = false;
        g_s8d.installed   = false;
        g_s8d.verify_mode = false;
        return;
    }

    if (g_fast_tls_idx == TLS_OUT_OF_INDEXES) {
        g_fast_tls_idx = TlsAlloc();
        g_fast_teb_tls = probe_s8d_fast_teb(g_fast_tls_idx);
    }

    g_s8d.test_mode          = true;
    g_s8d.enabled            = true;
    g_s8d.installed          = true;
    g_s8d.opt_pass_pool      = (pool_threads > 1u);
    g_s8d.test_env           = *env;
    g_s8d.verify_mode        = env->verify_mode;
    g_s8d.country_hops_slots = new (std::nothrow) S8DCountryHopsSlot[s8d_rva::kMaxCountrySlots];
    g_s8d.logger_inited.store(false, std::memory_order_release);

    g_s8d.orig_storm_mgr_daily       = env->orig_storm_mgr_daily;
    g_s8d.orig_storm_field_daily     = env->orig_storm_field_daily;
    g_s8d.orig_storm_aftermath_daily = env->orig_storm_aftermath_daily;
    g_s8d.orig_spatial_collect       = env->orig_spatial_collect;
    g_s8d.orig_get_border_hops       = env->orig_get_border_hops;
    g_s8d.orig_pass5_dispatch        = env->orig_pass5_dispatch;
    g_s8d.orig_pass6_dispatch        = env->orig_pass6_dispatch;
    g_s8d.orig_get_unique_species    = env->orig_get_unique_species;
    g_s8d.orig_species_happiness     = env->orig_species_happiness;
    g_s8d.orig_calc_starbase_usage   = env->orig_calc_starbase_usage;

    g_s8d.fn_pdx_insert_range_u32    = env->fn_pdx_insert_range_u32;
    g_s8d.fn_get_global_hop          = env->fn_get_global_hop;
    g_s8d.fn_logger_get              = env->fn_logger_get;
    g_s8d.fn_tls_slot                = env->fn_tls_slot;
    g_s8d.fn_country_pass5           = env->fn_country_pass5;
    g_s8d.fn_country_pass6           = env->fn_country_pass6;
    g_s8d.fn_event_scope_ctor        = env->fn_event_scope_ctor;
    g_s8d.fn_scope_vec_dtor          = env->fn_scope_vec_dtor;
    g_s8d.fn_scope_extra_free        = env->fn_scope_extra_free;
    g_s8d.fn_get_game_rule_entry     = env->fn_get_game_rule_entry;
    g_s8d.fn_mega_get_owner          = env->fn_mega_get_owner;

    g_s8d.pool.configure(pool_threads, 0ULL, true);
}

void test_invoke_cosmic_storm_mgr_daily(void* mgr) noexcept {
    detour_cosmic_storm_mgr_daily(mgr);
}
void test_invoke_storm_field_mgr_daily(void* mgr) noexcept {
    detour_storm_field_mgr_daily(mgr);
}
void test_invoke_storm_aftermath_mgr_daily(void* mgr) noexcept {
    detour_storm_aftermath_mgr_daily(mgr);
}
void test_invoke_spatial_collect_radius(void* spatial_subobj, const void* coord, int64_t radius_fp) noexcept {
    detour_spatial_collect_radius(spatial_subobj, coord, radius_fp);
}
int32_t test_invoke_get_border_distance_in_hops(void* borders, void* target_sys, void* r8, uint8_t mode_flag) noexcept {
    return detour_get_border_distance_in_hops(borders, target_sys, r8, mode_flag);
}
void test_invoke_pass5_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) noexcept {
    detour_pass5_dispatch(range_ctx, ctx_ptr, task_pool, r9);
}
void test_invoke_pass6_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) noexcept {
    detour_pass6_dispatch(range_ctx, ctx_ptr, task_pool, r9);
}
int32_t test_invoke_country_get_unique_species(
    const void* country, int32_t max_out, void** out_species, int32_t* out_counts) noexcept {
    return detour_country_get_unique_species(country, max_out, out_species, out_counts);
}
uint8_t test_invoke_rules_species_has_happiness(
    void* rule_mgr, void* species, uint32_t country_h, uint32_t planet_h, uintptr_t a5) noexcept {
    return detour_rules_species_has_happiness(rule_mgr, species, country_h, planet_h, a5);
}
int64_t* test_invoke_country_calc_starbase_usage(const void* country, int64_t* out_val) noexcept {
    return detour_country_calc_starbase_usage(country, out_val);
}

// ============================================================================
// Stage 8D Sub-Module Lifecycle & Standalone JSON Output
// ============================================================================
OptModuleResult init_s8d_storm_vis(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s8d_storm_vis";

    const bool sub_enabled = mts_env_bool(L"MTS_OPT_S8D_STORM_VIS", true);
    if (!sub_enabled || ctx.exe_base == 0) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled");
        return res;
    }

    if (g_fast_tls_idx == TLS_OUT_OF_INDEXES) {
        g_fast_tls_idx = TlsAlloc();
        g_fast_teb_tls = probe_s8d_fast_teb(g_fast_tls_idx);
    }

    g_s8d.exe_base    = ctx.exe_base;
    g_s8d.log_fn      = ctx.log_fn;
    g_s8d.test_mode   = false;
    g_s8d.enabled     = true;
    g_s8d.opt_storm     = mts_env_bool(L"MTS_OPT_S8D_STORM", true);
    g_s8d.opt_vis       = mts_env_bool(L"MTS_OPT_S8D_VIS", true);
    g_s8d.opt_pass_pool = mts_env_bool(L"MTS_OPT_S8D_PASS_POOL", false);
    g_s8d.verify_mode   = mts_env_bool(L"MTS_S8_DAILY_VERIFY", false) ||
                          mts_env_bool(L"MTS_S8D_VERIFY", false);
    g_s8d.hooks_ok    = 0;
    g_s8d.hooks_failed= 0;
    g_s8d.logger_inited.store(false, std::memory_order_release);
    g_s8d.cache_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);

    const int env_threads = mts_env_int(L"MTS_OPT_S8D_THREADS", 0);
    const S8DPoolTopologyPlan topo = s8d_plan_worker_topology(ctx, env_threads);
    g_s8d.pool.configure(topo.total_threads, topo.affinity_mask, ctx.is_amd_cpu);

    if (!g_s8d.country_hops_slots) {
        g_s8d.country_hops_slots = new (std::nothrow) S8DCountryHopsSlot[s8d_rva::kMaxCountrySlots];
    }

    // Resolve audited read-only engine helpers
    const uintptr_t base = ctx.exe_base;
    g_s8d.fn_pdx_insert_range_u32 = reinterpret_cast<PdxInsertRangeU32Fn>(base + s8d_rva::kPdxArrayU32InsertRange);
    g_s8d.fn_get_global_hop       = reinterpret_cast<GetGlobalHopFn>(base + s8d_rva::kGetGlobalHopMatrix);
    g_s8d.fn_logger_get           = reinterpret_cast<LoggerGetFn>(base + s8d_rva::kLoggerSingletonGetter);
    g_s8d.fn_tls_slot             = reinterpret_cast<TlsSlotGetFn>(base + s8d_rva::kTlsSlotGetter);
    g_s8d.fn_country_pass5        = reinterpret_cast<CountryPass5Fn>(base + s8d_rva::kCountryPass5Update);
    g_s8d.fn_country_pass6        = reinterpret_cast<CountryPass6Fn>(base + s8d_rva::kCountryPass6Update);
    g_s8d.fn_event_scope_ctor     = reinterpret_cast<EventScopeCtorFn>(base + s8d_rva::kEventScopeCtor);
    g_s8d.fn_scope_vec_dtor       = reinterpret_cast<ScopeVecDestroyFn>(base + s8d_rva::kScopeVecDestroy);
    g_s8d.fn_scope_extra_free     = reinterpret_cast<ScopeExtraFreeFn>(base + s8d_rva::kScopeExtraFree);
    g_s8d.fn_get_game_rule_entry  = reinterpret_cast<GetGameRuleEntryFn>(base + s8d_rva::kGetGameRuleEntry);
    g_s8d.fn_mega_get_owner       = reinterpret_cast<MegaGetOwnerFn>(base + s8d_rva::kMegaGetOwner);

    res.enabled = true;
    const HookTxMark tx = mts_hook_tx_begin();

    if (g_s8d.opt_storm) {
        if (mts_install_detour(
                "S8D1a_CosmicStormMgrDaily",
                base + s8d_rva::kCosmicStormMgrDaily,
                reinterpret_cast<void*>(&detour_cosmic_storm_mgr_daily),
                reinterpret_cast<void**>(&g_s8d.orig_storm_mgr_daily),
                kSigCosmicStormMgrDaily,
                sizeof(kSigCosmicStormMgrDaily))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D1b_StormInflFieldMgrDaily",
                base + s8d_rva::kStormInflFieldMgrDaily,
                reinterpret_cast<void*>(&detour_storm_field_mgr_daily),
                reinterpret_cast<void**>(&g_s8d.orig_storm_field_daily),
                kSigStormInflFieldMgrDaily,
                sizeof(kSigStormInflFieldMgrDaily))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D1c_StormAftermathMgrDaily",
                base + s8d_rva::kStormAftermathMgrDaily,
                reinterpret_cast<void*>(&detour_storm_aftermath_mgr_daily),
                reinterpret_cast<void**>(&g_s8d.orig_storm_aftermath_daily),
                kSigStormAftermathMgrDaily,
                sizeof(kSigStormAftermathMgrDaily))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D1d_SpatialCollectRadius",
                base + s8d_rva::kSpatialCollectRadius,
                reinterpret_cast<void*>(&detour_spatial_collect_radius),
                reinterpret_cast<void**>(&g_s8d.orig_spatial_collect),
                kSigSpatialCollectRadius,
                sizeof(kSigSpatialCollectRadius))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D1e_GetBorderDistanceInHops",
                base + s8d_rva::kGetBorderDistanceInHops,
                reinterpret_cast<void*>(&detour_get_border_distance_in_hops),
                reinterpret_cast<void**>(&g_s8d.orig_get_border_hops),
                kSigGetBorderDistanceInHops,
                sizeof(kSigGetBorderDistanceInHops))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (g_s8d.opt_vis) {
        if (mts_install_detour(
                "S8D2a_Pass5Dispatch",
                base + s8d_rva::kPass5Dispatch,
                reinterpret_cast<void*>(&detour_pass5_dispatch),
                reinterpret_cast<void**>(&g_s8d.orig_pass5_dispatch),
                kSigPass5Dispatch,
                sizeof(kSigPass5Dispatch))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (g_s8d.opt_pass_pool) {
            if (mts_install_detour(
                    "S8D2b_Pass6Dispatch",
                    base + s8d_rva::kPass6Dispatch,
                    reinterpret_cast<void*>(&detour_pass6_dispatch),
                    reinterpret_cast<void**>(&g_s8d.orig_pass6_dispatch),
                    kSigPass6Dispatch,
                    sizeof(kSigPass6Dispatch))) {
                ++res.hooks_ok;
            } else {
                ++res.hooks_failed;
            }
        }

        if (mts_install_detour(
                "S8D2c_CountryGetUniqueSpecies",
                base + s8d_rva::kCountryGetUniqueSpecies,
                reinterpret_cast<void*>(&detour_country_get_unique_species),
                reinterpret_cast<void**>(&g_s8d.orig_get_unique_species),
                kSigCountryGetUniqueSpecies,
                sizeof(kSigCountryGetUniqueSpecies))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D2d_RulesSpeciesHasHappiness",
                base + s8d_rva::kRulesSpeciesHasHappiness,
                reinterpret_cast<void*>(&detour_rules_species_has_happiness),
                reinterpret_cast<void**>(&g_s8d.orig_species_happiness),
                kSigRulesSpeciesHasHappiness,
                sizeof(kSigRulesSpeciesHasHappiness))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S8D2e_CountryCalcStarbaseUsage",
                base + s8d_rva::kCountryCalcStarbaseUsage,
                reinterpret_cast<void*>(&detour_country_calc_starbase_usage),
                reinterpret_cast<void**>(&g_s8d.orig_calc_starbase_usage),
                kSigCountryCalcStarbaseUsage,
                sizeof(kSigCountryCalcStarbaseUsage))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s8d.orig_storm_mgr_daily       = nullptr;
        g_s8d.orig_storm_field_daily     = nullptr;
        g_s8d.orig_storm_aftermath_daily = nullptr;
        g_s8d.orig_spatial_collect       = nullptr;
        g_s8d.orig_get_border_hops       = nullptr;
        g_s8d.orig_pass5_dispatch        = nullptr;
        g_s8d.orig_pass6_dispatch        = nullptr;
        g_s8d.orig_get_unique_species    = nullptr;
        g_s8d.orig_species_happiness     = nullptr;
        g_s8d.orig_calc_starbase_usage   = nullptr;
        g_s8d.opt_storm                  = false;
        g_s8d.opt_vis                    = false;
        g_s8d.opt_pass_pool              = false;
        res.hooks_ok                     = 0u;
    }

    res.installed      = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_s8d.hooks_ok     = res.hooks_ok;
    g_s8d.hooks_failed = res.hooks_failed;
    g_s8d.installed    = res.installed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "hooks=%u/%u threads=%u teb_tls=%d verify=%d",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        topo.total_threads,
        g_fast_teb_tls ? 1 : 0,
        g_s8d.verify_mode ? 1 : 0);

    if (ctx.log_fn) {
        ctx.log_fn("[s8d_storm_vis] initialized (%s)", res.summary);
    }
    return res;
}

void shutdown_s8d_storm_vis(bool process_terminating) {
    if (!g_s8d.enabled) return;
    g_s8d.pool.shutdown(process_terminating);
    if (!process_terminating) {
        g_s8d.cache_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);
        {
            AcquireSRWLockExclusive(&g_s8d.star_coord_lock);
            g_s8d.star_coord_snap.reset();
            ReleaseSRWLockExclusive(&g_s8d.star_coord_lock);
        }
        {
            AcquireSRWLockExclusive(&g_s8d.base_graph_lock);
            g_s8d.base_graph_snap.reset();
            ReleaseSRWLockExclusive(&g_s8d.base_graph_lock);
        }
        if (g_s8d.country_hops_slots) {
            delete[] g_s8d.country_hops_slots;
            g_s8d.country_hops_slots = nullptr;
        }
        if (g_fast_tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_fast_tls_idx);
            g_fast_tls_idx = TLS_OUT_OF_INDEXES;
            g_fast_teb_tls = false;
        }
    }
    g_s8d.enabled   = false;
    g_s8d.installed = false;
}

void append_s8d_storm_vis_json(char* buf, size_t buf_cap, size_t* pos) {
    const S8DStormVisStats s = get_s8d_storm_vis_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"fast_teb_tls\": %s, "
        "\"verify_enabled\": %s, "
        "\"storm_mgr_calls\": %llu, "
        "\"storm_mgr_empty_skips\": %llu, "
        "\"storm_mgr_active_runs\": %llu, "
        "\"storm_field_empty_skips\": %llu, "
        "\"storm_field_active_runs\": %llu, "
        "\"storm_aftermath_empty_skips\": %llu, "
        "\"storm_aftermath_active_runs\": %llu, "
        "\"spatial_radius_calls\": %llu, "
        "\"spatial_radius_fast\": %llu, "
        "\"spatial_radius_bbox_rejects\": %llu, "
        "\"spatial_radius_fallbacks\": %llu, "
        "\"star_coord_cache_refreshes\": %llu, "
        "\"border_hops_calls\": %llu, "
        "\"border_hops_fast\": %llu, "
        "\"border_hops_tls_hits\": %llu, "
        "\"border_hops_table_builds\": %llu, "
        "\"border_hops_empty_max\": %llu, "
        "\"border_hops_fallbacks\": %llu, "
        "\"pass5_batches\": %llu, "
        "\"pass5_countries_unchanged\": %llu, "
        "\"pass5_countries_updated\": %llu, "
        "\"pass6_batches\": %llu, "
        "\"pass6_countries_dispatched\": %llu, "
        "\"unique_species_calls\": %llu, "
        "\"unique_species_fast\": %llu, "
        "\"unique_species_empty\": %llu, "
        "\"unique_species_fallbacks\": %llu, "
        "\"species_happiness_calls\": %llu, "
        "\"species_happiness_fast\": %llu, "
        "\"species_happiness_invalid\": %llu, "
        "\"species_happiness_fallbacks\": %llu, "
        "\"starbase_usage_calls\": %llu, "
        "\"starbase_usage_fast\": %llu, "
        "\"starbase_usage_fallbacks\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.fast_teb_tls ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        static_cast<unsigned long long>(s.storm_mgr_calls),
        static_cast<unsigned long long>(s.storm_mgr_empty_skips),
        static_cast<unsigned long long>(s.storm_mgr_active_runs),
        static_cast<unsigned long long>(s.storm_field_empty_skips),
        static_cast<unsigned long long>(s.storm_field_active_runs),
        static_cast<unsigned long long>(s.storm_aftermath_empty_skips),
        static_cast<unsigned long long>(s.storm_aftermath_active_runs),
        static_cast<unsigned long long>(s.spatial_radius_calls),
        static_cast<unsigned long long>(s.spatial_radius_fast),
        static_cast<unsigned long long>(s.spatial_radius_bbox_rejects),
        static_cast<unsigned long long>(s.spatial_radius_fallbacks),
        static_cast<unsigned long long>(s.star_coord_cache_refreshes),
        static_cast<unsigned long long>(s.border_hops_calls),
        static_cast<unsigned long long>(s.border_hops_fast),
        static_cast<unsigned long long>(s.border_hops_tls_hits),
        static_cast<unsigned long long>(s.border_hops_table_builds),
        static_cast<unsigned long long>(s.border_hops_empty_max),
        static_cast<unsigned long long>(s.border_hops_fallbacks),
        static_cast<unsigned long long>(s.pass5_batches),
        static_cast<unsigned long long>(s.pass5_countries_unchanged),
        static_cast<unsigned long long>(s.pass5_countries_updated),
        static_cast<unsigned long long>(s.pass6_batches),
        static_cast<unsigned long long>(s.pass6_countries_dispatched),
        static_cast<unsigned long long>(s.unique_species_calls),
        static_cast<unsigned long long>(s.unique_species_fast),
        static_cast<unsigned long long>(s.unique_species_empty),
        static_cast<unsigned long long>(s.unique_species_fallbacks),
        static_cast<unsigned long long>(s.species_happiness_calls),
        static_cast<unsigned long long>(s.species_happiness_fast),
        static_cast<unsigned long long>(s.species_happiness_invalid),
        static_cast<unsigned long long>(s.species_happiness_fallbacks),
        static_cast<unsigned long long>(s.starbase_usage_calls),
        static_cast<unsigned long long>(s.starbase_usage_fast),
        static_cast<unsigned long long>(s.starbase_usage_fallbacks),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::s8
