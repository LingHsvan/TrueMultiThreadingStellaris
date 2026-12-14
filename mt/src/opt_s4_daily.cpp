#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s4_daily.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

namespace mts {

namespace {

// ============================================================================
// Audited Hook & Mid-Function Patch Verification Table (12 clean sites)
// ============================================================================
// Every single RVA verified against D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// v4.6.2 (9281): 0 collisions with all 78 Stage 3A+3B sites and sibling Stage 4 modules.
constexpr uint8_t kSigAnyRelationTrigger[12]      = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x55,0x57 };
constexpr uint8_t kSigModNodeCollectDirty[12]     = { 0x48,0x8b,0xc4,0x41,0x54,0x48,0x81,0xec,0x80,0x00,0x00,0x00 };
constexpr uint8_t kSigSensorPassWrapper[12]       = { 0x48,0x8b,0xc4,0x48,0x89,0x58,0x08,0x48,0x89,0x68,0x18,0x44 };
constexpr uint8_t kSigSysBlocksSensors[12]        = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x48,0x89 };
constexpr uint8_t kSigCountryCanSeeFleet[12]      = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x44,0x88 };
constexpr uint8_t kSigSensorVisOuter[12]          = { 0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41 };
constexpr uint8_t kSigSensorVisExploredPatch[12]  = { 0x49,0x8b,0x47,0x18,0x33,0xd2,0x44,0x8b,0x4b,0x08,0x48,0x8b };
constexpr uint8_t kSigFleetOriginReorderPatch[8]  = { 0x48,0x8b,0xcf,0xe8,0x48,0x8e,0x01,0x00 };
constexpr uint8_t kSigTimedModLoop[12]            = { 0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x6c,0x24,0x20,0x41,0x56 };
constexpr uint8_t kSigSectorUpdateCountry[12]     = { 0x89,0x4c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41 };
constexpr uint8_t kSigSectorFindBest[12]          = { 0x48,0x89,0x54,0x24,0x10,0x55,0x53,0x56,0x57,0x41,0x54,0x41 };
constexpr uint8_t kSigShipCalcRegenStats[12]      = { 0x48,0x89,0x4c,0x24,0x08,0x53,0x55,0x56,0x57,0x41,0x54,0x41 };

constexpr S4DailyVerifyEntry kS4DailyVerifyTable[] = {
    { "S4D1_AnyRelationTrigger",     s4_daily_rva::kAnyRelationTrigger,      kSigAnyRelationTrigger,      sizeof(kSigAnyRelationTrigger),      false },
    { "S4D2_ModNodeCollectDirty",    s4_daily_rva::kModNodeCollectDirty,     kSigModNodeCollectDirty,     sizeof(kSigModNodeCollectDirty),     false },
    { "S4D3a_SensorPassWrapper",     s4_daily_rva::kSensorPassWrapper,       kSigSensorPassWrapper,       sizeof(kSigSensorPassWrapper),       false },
    { "S4D3b_SysBlocksSensors",      s4_daily_rva::kSysBlocksSensors,        kSigSysBlocksSensors,        sizeof(kSigSysBlocksSensors),        false },
    { "S4D3c_CountryCanSeeFleet",    s4_daily_rva::kCountryCanSeeFleet,      kSigCountryCanSeeFleet,      sizeof(kSigCountryCanSeeFleet),      false },
    { "S4D3d_SensorVisOuter",        s4_daily_rva::kSensorVisOuter,          kSigSensorVisOuter,          sizeof(kSigSensorVisOuter),          false },
    { "S4D3e_SensorVisExploredPatch",s4_daily_rva::kSensorVisExploredPatch,  kSigSensorVisExploredPatch,  sizeof(kSigSensorVisExploredPatch),  true  },
    { "S4D4a_FleetOriginPatch",      s4_daily_rva::kFleetOriginReorderPatch, kSigFleetOriginReorderPatch, sizeof(kSigFleetOriginReorderPatch), true  },
    { "S4D4b_TimedModLoop",          s4_daily_rva::kTimedModLoop,            kSigTimedModLoop,            sizeof(kSigTimedModLoop),            false },
    { "S4D5a_SectorUpdateCountry",   s4_daily_rva::kSectorUpdateCountry,     kSigSectorUpdateCountry,     sizeof(kSigSectorUpdateCountry),     false },
    { "S4D5b_SectorFindBest",        s4_daily_rva::kSectorFindBest,          kSigSectorFindBest,          sizeof(kSigSectorFindBest),          false },
    { "S4D6_ShipCalcRegenStats",     s4_daily_rva::kShipCalcRegenStats,      kSigShipCalcRegenStats,      sizeof(kSigShipCalcRegenStats),      false },
};

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using AnyRelationEvalFn      = uint8_t  (__fastcall*)(void* trig, void* parent_scope);
using ModNodeCollectFn       = void     (__fastcall*)(void* mgr, uint32_t type_idx);
using SensorPassWrapperFn    = void     (__fastcall*)(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val);
using SysBlocksSensorsFn     = uint8_t  (__fastcall*)(void* rule_mgr, void* sys);
using CountryCanSeeFleetFn   = uint8_t  (__fastcall*)(void* country, void* fleet, uint8_t flag);
using SensorVisOuterFn       = void     (__fastcall*)(void* country);
using TimedModLoopFn         = void     (__fastcall*)(void* mgr, void* arr);
using SectorUpdateCountryFn  = void     (__fastcall*)(uint32_t country_id);
using SectorFindBestFn       = uint8_t  (__fastcall*)(void* sector_list, void* sys);
using ShipCalcRegenStatsFn   = int64_t* (__fastcall*)(void* ship, int64_t* out_val, const void* desc);

using ScopeGetCountryFn      = void*    (__fastcall*)(void* scope);
using FillRelHandlesFn       = int32_t  (__fastcall*)(uint32_t* out_buf, void* scope);
using ScopeCopyTargetsFn     = void     (__fastcall*)(void* dst_scope, void* src_scope);
using ScopeValidateCountryFn = uint8_t  (__fastcall*)(void* scope);
using ScopeVecDestroyFn      = void     (__fastcall*)(void* vec);
using ScopeGetEmptyDataFn    = void*    (__fastcall*)();
using ScopeMapClearFn        = void     (__fastcall*)(void* map);
using CrtFreeFn              = void     (__fastcall*)(void* ptr);
using VirtualDeleteFn        = void     (__fastcall*)(void* obj, uint32_t flags);
using ModDirtySetInsertFn    = void*    (__fastcall*)(void* set_ptr, void* out_pair, uint32_t hash, const uint32_t* key);
using AllocVfnAllocFn        = void*    (__fastcall*)(void* alloc_obj, size_t bytes, size_t align);
using AllocVfnFreeFn         = void     (__fastcall*)(void* alloc_obj, void* ptr);
using CountryRelFlagsFn      = uint32_t*(__fastcall*)(void* country_a, uint32_t* out_flags, void* country_b);
using CountryCanSeeSysFn     = uint8_t  (__fastcall*)(void* country, void* fleet, uint8_t flag);
using CountryGetSysVisFn     = uint8_t  (__fastcall*)(void* country, void* sys);
using FleetGetSysHandleFn    = uint32_t*(__fastcall*)(uint32_t* out_h, void* fleet);
using CountryCloakDetFn      = int32_t  (__fastcall*)(void* cloak_mgr, uint32_t sys_handle);
using FleetIsCloakedDetFn    = uint8_t  (__fastcall*)(void* fleet, void* country, int32_t detect_str);
using FleetHasSpecialShipFn  = uint8_t  (__fastcall*)(void* fleet);
using OriginIsValidFn        = uint8_t  (__fastcall*)(void* origin);
using FleetGetOriginFn       = void*    (__fastcall*)(void* fleet_iface38);
using TimedModEvalTrigFn     = uint8_t  (__fastcall*)(void* def_obj, void* ev_ctx);
using TimedModPushPendFn     = void     (__fastcall*)(void* pending_arr, int32_t idx, void* item_ptr);
using TimedModSwapEraseFn    = void     (__fastcall*)(void* arr, int32_t idx);
using PlanetGetCoordObjFn    = void*    (__fastcall*)(void* coord_ptr);
using CoordGetGalObjFn       = void*    (__fastcall*)(void* coord_obj);
using MapShipSizeModIdFn     = int32_t  (__fastcall*)(void* ship_size, int32_t mod_id);
using ShipRegenCombineFn     = void     (__fastcall*)(int64_t* out_val, int64_t base_val, int64_t v1, int64_t v2);
using BoolVfn0Fn             = uint8_t  (__fastcall*)(void* obj);
using PtrVfn0Fn              = void*    (__fastcall*)(void* obj);
using TriggerEvalChildFn     = uint8_t  (__fastcall*)(void* trig, void* scope);

// Exact 16-byte NativeOpinionCache read by 0x01b1b310 via PE TLS+0x10628
struct S4NativeOpinionCache {
    uint32_t dim;
    uint32_t pad;
    int32_t* matrix;
};
static_assert(sizeof(S4NativeOpinionCache) == 16, "S4NativeOpinionCache must be 16 bytes");

// ============================================================================
// Zero-Contention Per-Thread Sharded Telemetry (ZERO LOCK XADD on hot paths!)
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S4ThreadStats {
    uint64_t anyrel_calls             = 0;
    uint64_t anyrel_parallel          = 0;
    uint64_t anyrel_inline            = 0;
    uint64_t anyrel_rels_eval         = 0;
    uint64_t anyrel_early_hits        = 0;

    uint64_t modnode_calls            = 0;
    uint64_t modnode_empty_tls_skips  = 0;
    uint64_t modnode_empty_main_skips = 0;
    uint64_t modnode_nodes_collected  = 0;

    uint64_t sensor_pass_batches      = 0;
    uint64_t sys_blocks_cache_hits    = 0;
    uint64_t sys_blocks_cache_misses  = 0;
    uint64_t cansee_calls             = 0;
    uint64_t cansee_noncloak_fast     = 0;
    uint64_t cansee_cloak_slow        = 0;
    uint64_t explored_o1_hits         = 0;
    uint64_t explored_fallback        = 0;

    uint64_t fleet_origin_fast_skips  = 0;
    uint64_t fleet_origin_slow_checks = 0;
    uint64_t timed_mod_loops          = 0;
    uint64_t timed_mod_fast_skips     = 0;
    uint64_t timed_mod_eval_calls     = 0;

    uint64_t sector_country_passes    = 0;
    uint64_t sector_find_calls        = 0;
    uint64_t sector_cache_rejects     = 0;
    uint64_t sector_cache_fallbacks   = 0;
    uint64_t sector_cache_builds      = 0;
    uint64_t sector_cache_invalidates = 0;

    uint64_t ship_regen_calls         = 0;
    uint64_t ship_regen_fast          = 0;
    uint64_t ship_regen_fallback      = 0;

    uint64_t verify_checks            = 0;
    uint64_t verify_mismatches        = 0;
};
#pragma warning(pop)

constexpr size_t kMaxStatThreads = 256u;
S4ThreadStats g_tls_stats_slots[kMaxStatThreads]{};
std::atomic<uint32_t> g_tls_stats_count{0};

inline S4ThreadStats* get_tls_stats() noexcept {
    static thread_local S4ThreadStats* t_slot = nullptr;
    if (!t_slot) {
        const uint32_t idx = g_tls_stats_count.fetch_add(1u, std::memory_order_relaxed);
        t_slot = &g_tls_stats_slots[idx < kMaxStatThreads ? idx : (kMaxStatThreads - 1u)];
    }
    return t_slot;
}

// ============================================================================
// Persistent CCD0-Pinned CreateThread Pool (PE TLS Initialized, Try-Acquire!)
// ============================================================================
class S4DailyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 16u ? 16u : total_threads);
        affinity_mask_ = affinity_mask;
        is_amd_        = is_amd;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    // Non-blocking acquire so nested or concurrent callers never oversubscribe or deadlock.
    bool try_acquire_dispatch() noexcept {
        bool expected = false;
        return dispatch_busy_.compare_exchange_strong(expected, true, std::memory_order_acquire, std::memory_order_relaxed);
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
                auto* arg = new (std::nothrow) WorkerArg{this, i + 1u};
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 0, &S4DailyWorkerPool::thread_proc, arg, 0, nullptr);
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

    // Must be called while caller holds `try_acquire_dispatch()`.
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
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
        started_.store(false, std::memory_order_release);
    }

private:
    struct WorkerArg {
        S4DailyWorkerPool* pool;
        uint32_t           idx;
    };

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* arg = static_cast<WorkerArg*>(param);
        S4DailyWorkerPool* const pool = arg->pool;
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
            // Always account for EVERY background worker before dispatch() returns,
            // guaranteeing no stale-gen worker can ever observe a subsequent dispatch's ctx.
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
// Module Global State
// ============================================================================
struct S4DailyState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      enable_anyrel    = false;
    bool      enable_modnode   = false;
    bool      enable_sensor    = false;
    bool      enable_fleet     = false;
    bool      enable_sector    = false;
    bool      enable_shipregen = false;
    bool      has_avx2         = false;
    bool      verify_enabled   = false;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;
    uintptr_t exe_base         = 0;
    MtLogFn   log_fn           = nullptr;

    S4DailyWorkerPool pool;

    // Original trampolines for the 10 detours
    AnyRelationEvalFn      orig_anyrel        = nullptr;
    ModNodeCollectFn       orig_modnode       = nullptr;
    SensorPassWrapperFn    orig_sensor_wrap   = nullptr;
    SysBlocksSensorsFn     orig_sys_blocks    = nullptr;
    CountryCanSeeFleetFn   orig_cansee_fleet  = nullptr;
    SensorVisOuterFn       orig_sensor_vis    = nullptr;
    TimedModLoopFn         orig_timed_mod     = nullptr;
    SectorUpdateCountryFn  orig_sector_upd    = nullptr;
    SectorFindBestFn       orig_sector_find   = nullptr;
    ShipCalcRegenStatsFn   orig_ship_regen    = nullptr;

    // Resolved internal game helpers
    ScopeGetCountryFn      fn_scope_country   = nullptr;
    FillRelHandlesFn       fn_fill_rels       = nullptr;
    ScopeCopyTargetsFn     fn_scope_copy      = nullptr;
    ScopeValidateCountryFn fn_scope_valid_c   = nullptr;
    ScopeVecDestroyFn      fn_scope_vec_dtor  = nullptr;
    ScopeGetEmptyDataFn    fn_scope_empty     = nullptr;
    ScopeMapClearFn        fn_scope_map_clr   = nullptr;
    CrtFreeFn              fn_crt_free        = nullptr;
    ModDirtySetInsertFn    fn_mod_dirty_ins   = nullptr;
    CountryRelFlagsFn      fn_rel_flags       = nullptr;
    CountryCanSeeSysFn     fn_cansee_sys      = nullptr;
    CountryGetSysVisFn     fn_get_sys_vis     = nullptr;
    FleetGetSysHandleFn    fn_fleet_sys_h     = nullptr;
    CountryCloakDetFn      fn_cloak_det       = nullptr;
    FleetIsCloakedDetFn    fn_fleet_cloaked   = nullptr;
    FleetHasSpecialShipFn  fn_fleet_special   = nullptr;
    OriginIsValidFn        fn_origin_valid    = nullptr;
    TimedModEvalTrigFn     fn_timed_eval      = nullptr;
    TimedModPushPendFn     fn_timed_push      = nullptr;
    TimedModSwapEraseFn    fn_timed_erase     = nullptr;
    PlanetGetCoordObjFn    fn_planet_coord    = nullptr;
    MapShipSizeModIdFn     fn_map_ship_mod    = nullptr;
    ShipRegenCombineFn     fn_regen_combine   = nullptr;

    // S4D3a/b: Per-DailyUpdate sensor-pass cache for 0x00642ad0 (system_blocks_sensors)
    // Lock-free atomic state per system index: 0 = uncomputed, 1 = false, 2 = true.
    std::atomic<bool>      sys_blocks_cache_active{false};
    std::atomic<uint8_t>*  sys_blocks_states  = nullptr;
    uint32_t               sys_blocks_cap     = 0;
    void*                  sys_blocks_mgr     = nullptr;

    std::atomic<uint32_t>  verify_logs_emitted{0};
};

static S4DailyState g_s4d{};

inline void s4d_logf(const char* fmt, ...) {
    if (!g_s4d.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s4d.log_fn("%s", buf);
}

inline uint8_t* read_global_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<uint8_t* const*>(g_s4d.exe_base + rva);
}

inline void* read_global_voidp(uint32_t rva) noexcept {
    return *reinterpret_cast<void* const*>(g_s4d.exe_base + rva);
}

inline uint32_t count_bits64(uint64_t v) noexcept {
    uint32_t c = 0;
    while (v) {
        v &= (v - 1u);
        ++c;
    }
    return c;
}

template <size_t HandleOffset>
inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s4_daily_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + s4_daily_rva::kPoolSlotsOff);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_h = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + HandleOffset);
                    if (obj_h == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

// ============================================================================
// S4D1: Parallel CAnyRelationTrigger::Evaluate (0x01a092f0)
// ============================================================================
struct alignas(16) S4ChildEventScopeRaw {
    uint8_t bytes[0x180];

    void init_from_parent(uintptr_t exe_base, void* parent_scope) noexcept {
        std::memset(bytes, 0, sizeof(bytes));
        const uintptr_t scope_vt = exe_base + s4_daily_rva::kScopeVtable;
        const uintptr_t vec_vt   = exe_base + s4_daily_rva::kScopeVecVtable;

        *reinterpret_cast<uintptr_t*>(bytes + 0x00u) = scope_vt;
        *reinterpret_cast<uint32_t*>(bytes + 0x24u)  = 0xFFFFFFFFu;
        *reinterpret_cast<void**>(bytes + 0x30u)     = bytes;
        *reinterpret_cast<void**>(bytes + 0x38u)     = bytes;
        *reinterpret_cast<void**>(bytes + 0x40u)     = bytes;
        *reinterpret_cast<uint32_t*>(bytes + 0x68u)  = 0xe5f10afau;
        *reinterpret_cast<uintptr_t*>(bytes + 0x70u) = vec_vt;
        *reinterpret_cast<void**>(bytes + 0x78u)     = bytes + 0x88u;
        *reinterpret_cast<uint64_t*>(bytes + 0x80u)  = 4ULL;

        g_s4d.fn_scope_copy(bytes, parent_scope);

        const auto* pb = static_cast<const uint8_t*>(parent_scope);
        *reinterpret_cast<void**>(bytes + 0x30u) = *reinterpret_cast<void* const*>(pb + 0x30u);
        *reinterpret_cast<void**>(bytes + 0x38u) = *reinterpret_cast<void* const*>(pb + 0x38u);
        *reinterpret_cast<void**>(bytes + 0x40u) = parent_scope;
    }

    void set_country(uint32_t country_handle) noexcept {
        *reinterpret_cast<uint64_t*>(bytes + 0x08u) = 4ULL;
        *reinterpret_cast<uint32_t*>(bytes + 0x10u) = country_handle;
        *reinterpret_cast<uint64_t*>(bytes + 0x14u) = 0ULL;
        *reinterpret_cast<uint64_t*>(bytes + 0x1cu) = 0ULL;
    }

    void destroy(uintptr_t exe_base) noexcept {
        g_s4d.fn_scope_vec_dtor(bytes + 0x70u);

        for (size_t off : {size_t{0x60u}, size_t{0x58u}, size_t{0x50u}}) {
            void* p = *reinterpret_cast<void**>(bytes + off);
            if (p) {
                void** vt = *reinterpret_cast<void***>(p);
                reinterpret_cast<VirtualDeleteFn>(vt[0])(p, 1u);
            }
        }

        uint8_t* extra = *reinterpret_cast<uint8_t**>(bytes + 0x48u);
        if (extra) {
            void* d40 = *reinterpret_cast<void**>(extra + 0x40u);
            void* empty_str = reinterpret_cast<void*>(exe_base + s4_daily_rva::kScopeEmptyStrData);
            if (d40 && d40 != empty_str && d40 != g_s4d.fn_scope_empty()) {
                g_s4d.fn_crt_free(d40);
            }
            const uintptr_t map_vt = exe_base + s4_daily_rva::kScopeMapVtable;
            *reinterpret_cast<uintptr_t*>(extra + 0x18u) = map_vt;
            g_s4d.fn_scope_map_clr(extra + 0x18u);
            if (void* p20 = *reinterpret_cast<void**>(extra + 0x20u)) {
                g_s4d.fn_crt_free(p20);
            }
            *reinterpret_cast<uintptr_t*>(extra + 0x00u) = map_vt;
            g_s4d.fn_scope_map_clr(extra + 0x00u);
            if (void* p08 = *reinterpret_cast<void**>(extra + 0x08u)) {
                g_s4d.fn_crt_free(p08);
            }
            g_s4d.fn_crt_free(extra);
        }
    }
};

struct S4ThreadOpinionCacheBuf {
    std::vector<int32_t> matrix;
    S4NativeOpinionCache hdr{0, 0, nullptr};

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

thread_local S4ThreadOpinionCacheBuf t_s4_opinion_cache;
thread_local bool t_in_s4_anyrel_worker = false;

class S4ScopedTlsOpinionCache {
public:
    S4ScopedTlsOpinionCache(uintptr_t exe_base, uint32_t country_dim) noexcept {
        if (!t_s4_opinion_cache.prepare(country_dim)) return;
        const uint32_t tls_idx = *reinterpret_cast<const uint32_t*>(exe_base + s4_daily_rva::kPeTlsIndex);
        auto** tls_arr = reinterpret_cast<uint8_t**>(__readgsqword(0x58));
        if (!tls_arr) return;
        uint8_t* exe_tls = tls_arr[tls_idx];
        if (!exe_tls) return;

        const uint32_t init_bits = *reinterpret_cast<const uint32_t*>(exe_tls + s4_daily_rva::kPeTlsOpinionInitOff);
        const uint8_t  use_glob  = *reinterpret_cast<const uint8_t*>(exe_tls + s4_daily_rva::kPeTlsOpinionUseGlobOff);
        void* const    cur_ptr   = *reinterpret_cast<void* const*>(exe_tls + s4_daily_rva::kPeTlsOpinionCachePtrOff);
        if (cur_ptr != nullptr) return;
        if ((init_bits & 1u) != 0u && use_glob != 0u &&
            *reinterpret_cast<void* const*>(exe_base + s4_daily_rva::kGlobalAiOpinionCache) != nullptr) {
            return;
        }

        exe_tls_  = exe_tls;
        old_init_ = init_bits;
        old_flag_ = use_glob;
        old_ptr_  = cur_ptr;
        active_   = true;

        *reinterpret_cast<uint32_t*>(exe_tls + s4_daily_rva::kPeTlsOpinionInitOff)    = (init_bits | 1u);
        *reinterpret_cast<uint8_t*>(exe_tls + s4_daily_rva::kPeTlsOpinionUseGlobOff)  = 0u;
        *reinterpret_cast<void**>(exe_tls + s4_daily_rva::kPeTlsOpinionCachePtrOff)   = &t_s4_opinion_cache.hdr;
    }

    ~S4ScopedTlsOpinionCache() noexcept {
        if (active_ && exe_tls_) {
            *reinterpret_cast<void**>(exe_tls_ + s4_daily_rva::kPeTlsOpinionCachePtrOff)  = old_ptr_;
            *reinterpret_cast<uint8_t*>(exe_tls_ + s4_daily_rva::kPeTlsOpinionUseGlobOff) = old_flag_;
            *reinterpret_cast<uint32_t*>(exe_tls_ + s4_daily_rva::kPeTlsOpinionInitOff)   = old_init_;
        }
    }

private:
    uint8_t* exe_tls_  = nullptr;
    uint32_t old_init_ = 0;
    uint8_t  old_flag_ = 0;
    void*    old_ptr_  = nullptr;
    bool     active_   = false;
};

struct AnyRelJobCtx {
    void*                 trig;
    void*                 parent_scope;
    const uint32_t*       handles;
    int32_t               count;
    uint32_t              country_dim;
    uintptr_t             exe_base;
    std::atomic<int32_t>  next_idx{0};
    std::atomic<uint32_t> found{0};
};

void anyrel_worker_fn(void* raw_ctx, uint32_t /*worker_idx*/, uint32_t /*num_workers*/) {
    auto* ctx = static_cast<AnyRelJobCtx*>(raw_ctx);
    const bool prev_flag = t_in_s4_anyrel_worker;
    t_in_s4_anyrel_worker = true;

    S4ScopedTlsOpinionCache opt_cache(ctx->exe_base, ctx->country_dim);
    S4ChildEventScopeRaw scope{};
    scope.init_from_parent(ctx->exe_base, ctx->parent_scope);

    void** vt = *reinterpret_cast<void***>(ctx->trig);
    auto eval_child = reinterpret_cast<TriggerEvalChildFn>(vt[0x1f]); // vfn + 0xf8

    constexpr int32_t kChunk = 4;
    uint64_t local_eval = 0;

    for (;;) {
        if (ctx->found.load(std::memory_order_relaxed) != 0u) break;
        const int32_t start = ctx->next_idx.fetch_add(kChunk, std::memory_order_relaxed);
        if (start >= ctx->count) break;
        const int32_t end = (start + kChunk < ctx->count) ? (start + kChunk) : ctx->count;

        for (int32_t i = start; i < end; ++i) {
            if (ctx->found.load(std::memory_order_relaxed) != 0u) break;
            scope.set_country(ctx->handles[i]);
            ++local_eval;
            if (g_s4d.fn_scope_valid_c(scope.bytes) != 0u) {
                if (eval_child(ctx->trig, scope.bytes) != 0u) {
                    ctx->found.store(1u, std::memory_order_relaxed);
                    break;
                }
            }
        }
    }

    get_tls_stats()->anyrel_rels_eval += local_eval;
    scope.destroy(ctx->exe_base);
    t_in_s4_anyrel_worker = prev_flag;
}

uint8_t __fastcall detour_any_relation_trigger(void* trig, void* parent_scope) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->anyrel_calls;

    if (!trig || !parent_scope || t_in_s4_anyrel_worker) {
        ++st->anyrel_inline;
        return g_s4d.orig_anyrel(trig, parent_scope);
    }

    // Never parallelize if script_profiler is enabled or UpdateAI global opinion cache is active
    if (*reinterpret_cast<const uint8_t*>(g_s4d.exe_base + s4_daily_rva::kScriptProfilerFlag) != 0u ||
        *reinterpret_cast<void* const*>(g_s4d.exe_base + s4_daily_rva::kGlobalAiOpinionCache) != nullptr) {
        ++st->anyrel_inline;
        return g_s4d.orig_anyrel(trig, parent_scope);
    }

    const uint8_t* country = static_cast<const uint8_t*>(g_s4d.fn_scope_country(parent_scope));
    if (!country) {
        ++st->anyrel_inline;
        return g_s4d.orig_anyrel(trig, parent_scope);
    }

    const int32_t rel_cap = *reinterpret_cast<const int32_t*>(country + s4_daily_rva::kCountryRelCountOff);
    if (rel_cap < 12 || !g_s4d.pool.try_acquire_dispatch()) {
        ++st->anyrel_inline;
        return g_s4d.orig_anyrel(trig, parent_scope);
    }

    uint32_t stack_buf[512];
    std::vector<uint32_t> heap_buf;
    uint32_t* buf = stack_buf;
    if (rel_cap > 512) {
        heap_buf.resize(static_cast<size_t>(rel_cap));
        buf = heap_buf.data();
    }

    const int32_t rel_count = g_s4d.fn_fill_rels(buf, parent_scope);
    if (rel_count < 12) {
        g_s4d.pool.release_dispatch();
        ++st->anyrel_inline;
        return g_s4d.orig_anyrel(trig, parent_scope);
    }

    uint32_t country_dim = 0;
    const uint8_t* cpool = read_global_ptr(s4_daily_rva::kCountryPoolPtr);
    if (cpool) {
        const int32_t max_c = *reinterpret_cast<const int32_t*>(cpool + s4_daily_rva::kPoolMaxIdOff);
        if (max_c >= 0 && max_c < 512) {
            country_dim = static_cast<uint32_t>(max_c + 1);
        }
    }

    AnyRelJobCtx job{};
    job.trig         = trig;
    job.parent_scope = parent_scope;
    job.handles      = buf;
    job.count        = rel_count;
    job.country_dim  = country_dim;
    job.exe_base     = g_s4d.exe_base;

    ++st->anyrel_parallel;
    const uint32_t want_workers = static_cast<uint32_t>((rel_count + 3) / 4);
    g_s4d.pool.run_parallel_locked(&anyrel_worker_fn, &job, want_workers);
    g_s4d.pool.release_dispatch();

    const uint8_t fast_res = (job.found.load(std::memory_order_relaxed) != 0u) ? 1u : 0u;
    if (fast_res) {
        ++st->anyrel_early_hits;
    }

    if (g_s4d.verify_enabled) {
        const uint8_t van_res = g_s4d.orig_anyrel(trig, parent_scope);
        ++st->verify_checks;
        if (fast_res != van_res) {
            ++st->verify_mismatches;
            if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D1 any_relation]: fast=%u van=%u rel_count=%d",
                         fast_res, van_res, rel_count);
            }
        }
    }

    return fast_res;
}

// ============================================================================
// S4D2: CModifierNodeManager::CollectDirtyNodesForType (0x003445b0)
// ============================================================================
struct ModNodeOutVec {
    void**  data;
    int32_t cap;
    int32_t size;
    void*   allocator;
};

struct alignas(8) ModDirtySetRaw {
    void*    vtable;
    uint8_t* buckets;
    int32_t  count;
    uint32_t mask;
    uint8_t  max_psl;
};

void __fastcall detour_modnode_collect_dirty(void* mgr_ptr, uint32_t type_idx) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->modnode_calls;

    if (!mgr_ptr) {
        g_s4d.orig_modnode(mgr_ptr, type_idx);
        return;
    }

    auto* const mgr = static_cast<uint8_t*>(mgr_ptr);
    uint8_t* const outer = *reinterpret_cast<uint8_t* const*>(mgr + 0x30u);
    if (!outer) {
        g_s4d.orig_modnode(mgr_ptr, type_idx);
        return;
    }
    uint8_t* const root = *reinterpret_cast<uint8_t* const*>(outer + 0x40u);
    if (!root) {
        g_s4d.orig_modnode(mgr_ptr, type_idx);
        return;
    }

    const size_t tbl_off = static_cast<size_t>(type_idx) * 40u;
    auto* const main_tbl = reinterpret_cast<ModDirtySetRaw*>(root + tbl_off);
    const bool use_avx2  = g_s4d.has_avx2;

    uint32_t key_stack[1024];
    std::vector<uint32_t> key_heap;

    // Loop 1: Merge per-thread dirty Robin-Hood hash sets into main_tbl,
    // SKIPPING any thread table with count <= 0 in O(1)!
    for (uint8_t* tnode = *reinterpret_cast<uint8_t* const*>(root + 0x580u);
         tnode != nullptr;
         tnode = *reinterpret_cast<uint8_t* const*>(tnode + 0x580u))
    {
        auto* const tls_tbl = reinterpret_cast<ModDirtySetRaw*>(tnode + tbl_off);
        const int32_t cnt = tls_tbl->count;
        if (cnt <= 0) {
            ++st->modnode_empty_tls_skips;
            if (g_s4d.verify_enabled && tls_tbl->buckets) {
                const int64_t total_slots = static_cast<int64_t>(static_cast<int32_t>(tls_tbl->mask + 1u + tls_tbl->max_psl));
                uint32_t stray = 0;
                for (int64_t s = 0; s < total_slots; ++s) {
                    if (tls_tbl->buckets[s * 8] != 0u) {
                        ++stray;
                        break;
                    }
                }
                ++st->verify_checks;
                if (stray != 0u) {
                    ++st->verify_mismatches;
                    if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D2 tls]: count=%d but stray non-zero bucket!", cnt);
                    }
                }
            }
            continue;
        }

        uint32_t* keys = key_stack;
        size_t cap = _countof(key_stack);
        if (static_cast<size_t>(cnt) > cap) {
            key_heap.resize(static_cast<size_t>(cnt));
            keys = key_heap.data();
            cap  = key_heap.size();
        }

        const size_t extracted = s4_robinhood_drain_u32(
            tls_tbl->buckets, &tls_tbl->count, tls_tbl->mask, tls_tbl->max_psl,
            keys, cap, use_avx2);

        uint8_t out_pair[32];
        for (size_t i = 0; i < extracted; ++i) {
            const uint32_t k = keys[i];
            const uint32_t h = s4_fnv1a_u32(k);
            g_s4d.fn_mod_dirty_ins(main_tbl, out_pair, h, &k);
        }
    }

    // Loop 2: Drain main_tbl into mgr's output vector for type_idx,
    // SKIPPING in O(1) whenever main_tbl->count <= 0!
    const int32_t main_cnt = main_tbl->count;
    if (main_cnt <= 0) {
        ++st->modnode_empty_main_skips;
        if (g_s4d.verify_enabled && main_tbl->buckets) {
            const int64_t total_slots = static_cast<int64_t>(static_cast<int32_t>(main_tbl->mask + 1u + main_tbl->max_psl));
            uint32_t stray = 0;
            for (int64_t s = 0; s < total_slots; ++s) {
                if (main_tbl->buckets[s * 8] != 0u) {
                    ++stray;
                    break;
                }
            }
            ++st->verify_checks;
            if (stray != 0u) {
                ++st->verify_mismatches;
                if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D2 main]: count=%d but stray non-zero bucket!", main_cnt);
                }
            }
        }
        return;
    }

    uint32_t* keys = key_stack;
    size_t cap = _countof(key_stack);
    if (static_cast<size_t>(main_cnt) > cap) {
        key_heap.resize(static_cast<size_t>(main_cnt));
        keys = key_heap.data();
        cap  = key_heap.size();
    }

    const size_t extracted = s4_robinhood_drain_u32(
        main_tbl->buckets, &main_tbl->count, main_tbl->mask, main_tbl->max_psl,
        keys, cap, use_avx2);

    const uint32_t pool_size  = *reinterpret_cast<const uint32_t*>(mgr + 0x14u);
    const uint8_t* pool_array = *reinterpret_cast<const uint8_t* const*>(mgr + 0x08u);
    auto* const out_vec       = reinterpret_cast<ModNodeOutVec*>(
        mgr + (static_cast<size_t>(type_idx) + 2u) * 64u);
    const float growth        = *reinterpret_cast<const float*>(g_s4d.exe_base + s4_daily_rva::kModNodeVecGrowthFloat);

    uint64_t collected = 0;
    for (size_t i = 0; i < extracted; ++i) {
        const uint32_t k   = keys[i];
        const uint32_t idx = k & 0xFFFFFu;
        if (idx >= pool_size || !pool_array) continue;
        const uint8_t* entry = pool_array + static_cast<size_t>(idx) * 24u;
        if (*reinterpret_cast<const uint32_t*>(entry) != k) continue;
        uint8_t* const node = *reinterpret_cast<uint8_t* const*>(entry + 8u);
        if (!node) continue;
        if (*reinterpret_cast<const uint8_t*>(node + 0x108u) == 0u) continue;

        const int32_t sz = out_vec->size;
        if (sz == out_vec->cap) {
            int32_t new_cap = sz + 1;
            const int32_t grown = static_cast<int32_t>(static_cast<float>(out_vec->cap) * growth);
            if (grown > new_cap) new_cap = grown;
            void** alloc_vt = *reinterpret_cast<void***>(out_vec->allocator);
            auto alloc_fn = reinterpret_cast<AllocVfnAllocFn>(alloc_vt[1]);
            auto free_fn  = reinterpret_cast<AllocVfnFreeFn>(alloc_vt[2]);
            auto** new_data = static_cast<void**>(
                alloc_fn(out_vec->allocator, static_cast<size_t>(new_cap) * sizeof(void*), 8u));
            new_data[sz] = node;
            if (sz > 0 && out_vec->data) {
                std::memcpy(new_data, out_vec->data, static_cast<size_t>(sz) * sizeof(void*));
            }
            void** old_data = out_vec->data;
            out_vec->size = 0;
            free_fn(out_vec->allocator, old_data);
            out_vec->data = new_data;
            out_vec->cap  = new_cap;
            out_vec->size = sz + 1;
        } else {
            out_vec->data[sz] = node;
            out_vec->size     = sz + 1;
        }
        ++collected;
    }
    st->modnode_nodes_collected += collected;
}

// ============================================================================
// S4D3: Sensor & Visibility Pipeline Overhaul
// ============================================================================

// S4D3a: Bracket 0x00349d80 (DailyUpdate parallel UpdateVisibleFleets pass)
void __fastcall detour_sensor_pass_wrapper(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->sensor_pass_batches;

    // Ensure atomic per-system cache covers all systems in CEntityPool<CGalacticObject>
    const uint8_t* gal_pool = read_global_ptr(s4_daily_rva::kGalObjPoolPtr);
    bool activated = false;
    if (gal_pool) {
        const int32_t max_id = *reinterpret_cast<const int32_t*>(gal_pool + s4_daily_rva::kPoolMaxIdOff);
        const uint32_t need  = (max_id >= 0 && max_id < 65535) ? static_cast<uint32_t>(max_id + 1) : 0u;
        if (need > 0u) {
            if (need > g_s4d.sys_blocks_cap) {
                delete[] g_s4d.sys_blocks_states;
                g_s4d.sys_blocks_states = new (std::nothrow) std::atomic<uint8_t>[need];
                g_s4d.sys_blocks_cap    = g_s4d.sys_blocks_states ? need : 0u;
            }
            if (g_s4d.sys_blocks_states && g_s4d.sys_blocks_cap >= need) {
                for (uint32_t i = 0; i < need; ++i) {
                    g_s4d.sys_blocks_states[i].store(0u, std::memory_order_relaxed);
                }
                g_s4d.sys_blocks_mgr = nullptr;
                g_s4d.sys_blocks_cache_active.store(true, std::memory_order_release);
                activated = true;
            }
        }
    }

    g_s4d.orig_sensor_wrap(ctx, edx_val, count, r9_val);

    if (activated) {
        g_s4d.sys_blocks_cache_active.store(false, std::memory_order_release);
    }
}

// S4D3b: 0x00642ad0 (CGameRuleManager::SystemBlocksSensors — country-independent!)
uint8_t __fastcall detour_sys_blocks_sensors(void* rule_mgr, void* sys) {
    if (!g_s4d.sys_blocks_cache_active.load(std::memory_order_acquire) || !sys) {
        return g_s4d.orig_sys_blocks(rule_mgr, sys);
    }

    const uint32_t sys_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sys) + s4_daily_rva::kGalObjHandleOff);
    const uint32_t sys_idx = sys_h & 0x00FFFFFFu;
    if (sys_idx >= g_s4d.sys_blocks_cap || !g_s4d.sys_blocks_states) {
        return g_s4d.orig_sys_blocks(rule_mgr, sys);
    }

    S4ThreadStats* const st = get_tls_stats();
    const uint8_t state = g_s4d.sys_blocks_states[sys_idx].load(std::memory_order_relaxed);
    if (state != 0u) {
        ++st->sys_blocks_cache_hits;
        const uint8_t fast_res = (state == 2u) ? 1u : 0u;
        if (g_s4d.verify_enabled) {
            const uint8_t van_res = g_s4d.orig_sys_blocks(rule_mgr, sys);
            ++st->verify_checks;
            if (fast_res != van_res) {
                ++st->verify_mismatches;
                if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D3b sys_blocks]: sys_idx=%u fast=%u van=%u",
                             sys_idx, fast_res, van_res);
                }
            }
        }
        return fast_res;
    }

    ++st->sys_blocks_cache_misses;
    const uint8_t res = g_s4d.orig_sys_blocks(rule_mgr, sys);
    g_s4d.sys_blocks_states[sys_idx].store(res ? 2u : 1u, std::memory_order_relaxed);
    return res;
}

// S4D3c: 0x007e71c0 (CCountry::CanSeeFleet) — skip cloak-detect probe for non-cloaked fleets!
uint8_t __fastcall detour_country_can_see_fleet(void* country, void* fleet, uint8_t flag) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->cansee_calls;

    if (!country || !fleet) {
        return g_s4d.orig_cansee_fleet(country, fleet, flag);
    }

    auto* const fb = static_cast<uint8_t*>(fleet);
    auto* const cb = static_cast<uint8_t*>(country);

    uint8_t fast_res = 0u;

    // 1. fleet->iface_0x18->vfn_4() (IsValid)
    uint8_t* iface18 = fb + 0x18u;
    void** fvt = *reinterpret_cast<void***>(iface18);
    if (reinterpret_cast<BoolVfn0Fn>(fvt[4])(iface18) != 0u) {
        const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + s4_daily_rva::kFleetShipCountOff);
        const int32_t disabled = *reinterpret_cast<const int32_t*>(fb + s4_daily_rva::kFleetDisabledCountOff);
        const uint32_t fflags  = *reinterpret_cast<const uint32_t*>(fb + s4_daily_rva::kFleetFlagsOff);

        if (disabled < ship_cnt && (((fflags >> 5) & 1u) == 0u)) {
            const uint32_t fowner_h = *reinterpret_cast<const uint32_t*>(fb + s4_daily_rva::kFleetOwnerHandleOff);
            const uint32_t my_h     = *reinterpret_cast<const uint32_t*>(cb + s4_daily_rva::kCountryHandleOff);
            if (fowner_h == my_h) {
                fast_res = 1u;
            } else {
                const uint8_t* cpool = read_global_ptr(s4_daily_rva::kCountryPoolPtr);
                void*          nullc = read_global_voidp(s4_daily_rva::kNullCountryPtr);
                void* fowner = resolve_pool_obj<s4_daily_rva::kCountryHandleOff>(cpool, nullc, fowner_h);

                bool allied_share = (fowner == country);
                if (!allied_share) {
                    uint32_t rel_tmp = 0;
                    const uint32_t* rfp = g_s4d.fn_rel_flags(fowner, &rel_tmp, country);
                    allied_share = (((*rfp) >> 3) & 1u) != 0u;
                }
                if (allied_share) {
                    const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(
                        static_cast<const uint8_t*>(fowner) + s4_daily_rva::kCountryTypePtrOff);
                    if (ctype && (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 9) & 1u) != 0u) {
                        fast_res = 1u;
                    }
                }

                if (fast_res == 0u) {
                    // Check country->reveal_systems Robin-Hood set at [country + 0x1f50]
                    const uint32_t sys_h   = *reinterpret_cast<const uint32_t*>(fb + s4_daily_rva::kFleetSysHandleOff);
                    const int32_t  set_cnt = *reinterpret_cast<const int32_t*>(cb + 0x1f60u);
                    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(cb + 0x1f58u);
                    const uint32_t mask    = *reinterpret_cast<const uint32_t*>(cb + 0x1f64u);
                    const uint8_t  max_psl = *reinterpret_cast<const uint8_t*>(cb + 0x1f68u);

                    if (set_cnt > 0 && buckets && s4_robinhood_contains_u32(buckets, mask, max_psl, sys_h)) {
                        fast_res = 1u;
                    } else {
                        // System visibility check: inline fast path when fleet is NOT in hyperjump (state != 4)
                        uint8_t sys_vis_ok = 0u;
                        const int32_t fstate = *reinterpret_cast<const int32_t*>(fb + s4_daily_rva::kFleetStateEnumOff);
                        if (fstate != 4) {
                            const uint8_t* gal_pool = read_global_ptr(s4_daily_rva::kGalObjPoolPtr);
                            void*          null_gal = read_global_voidp(s4_daily_rva::kNullGalObjPtr);
                            void* sys = resolve_pool_obj<s4_daily_rva::kGalObjHandleOff>(gal_pool, null_gal, sys_h);
                            if (g_s4d.fn_get_sys_vis(country, sys) >= 3u) {
                                void** svt = *reinterpret_cast<void***>(sys);
                                if (reinterpret_cast<BoolVfn0Fn>(svt[1])(sys) != 0u) {
                                    sys_vis_ok = 1u;
                                }
                            }
                        } else {
                            sys_vis_ok = g_s4d.fn_cansee_sys(country, fleet, 0u);
                        }

                        if (sys_vis_ok != 0u) {
                            // ONLY run cloak-detect probe when fleet is actually cloaked (bit 13)!
                            if (((fflags >> 13) & 1u) == 0u) {
                                ++st->cansee_noncloak_fast;
                                fast_res = 1u;
                            } else {
                                ++st->cansee_cloak_slow;
                                uint32_t cur_sys_h = 0;
                                g_s4d.fn_fleet_sys_h(&cur_sys_h, fleet);
                                const int32_t det = g_s4d.fn_cloak_det(cb + s4_daily_rva::kCountryCloakDetectOff, cur_sys_h);
                                fast_res = (g_s4d.fn_fleet_cloaked(fleet, country, det) == 0u) ? 1u : 0u;
                            }
                        }
                    }
                }
            }
        }
    }

    if (g_s4d.verify_enabled) {
        const uint8_t van_res = g_s4d.orig_cansee_fleet(country, fleet, flag);
        ++st->verify_checks;
        if (fast_res != van_res) {
            ++st->verify_mismatches;
            if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D3c cansee]: fast=%u van=%u", fast_res, van_res);
            }
        }
    }

    return fast_res;
}

// S4D3d/e: 0x007be690 + mid-fn patch at 0x007beefa (O(1) explored-systems lookup!)
struct ExploredSysTlsIndex {
    void*                 active_country = nullptr;
    bool                  has_collision  = false;
    std::vector<uint32_t> stamp;
    std::vector<uint32_t> handle;
    uint32_t              cur_gen        = 0;

    void build_for(void* country, int32_t max_sys_id) {
        const size_t need = static_cast<size_t>(max_sys_id > 0 ? max_sys_id : 1);
        if (stamp.size() < need) {
            stamp.assign(need, 0u);
            handle.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(stamp.begin(), stamp.end(), 0u);
                cur_gen = 1u;
            }
        }
        has_collision = false;

        const auto* cb = static_cast<const uint8_t*>(country);
        const uint8_t* intel_mgr = *reinterpret_cast<const uint8_t* const*>(cb + s4_daily_rva::kCountryIntelMgrPtrOff);
        if (intel_mgr) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(intel_mgr + 0x5cu);
            const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(intel_mgr + 0x50u);
            if (cnt > 0 && arr) {
                const uint32_t g = cur_gen;
                for (int32_t i = 0; i < cnt; ++i) {
                    const uint32_t h   = arr[i];
                    const uint32_t idx = h & 0x00FFFFFFu;
                    if (idx < need) {
                        if (stamp[idx] == g && handle[idx] != h) {
                            has_collision = true;
                            break;
                        }
                        stamp[idx]  = g;
                        handle[idx] = h;
                    } else {
                        has_collision = true;
                        break;
                    }
                }
            }
        }
        active_country = country;
    }
};

thread_local ExploredSysTlsIndex t_explored_idx;

inline uint8_t linear_scan_explored_vanilla(const void* country, uint32_t sys_handle) noexcept {
    if (!country) return 0u;
    const auto* cb = static_cast<const uint8_t*>(country);
    const uint8_t* intel_mgr = *reinterpret_cast<const uint8_t* const*>(cb + s4_daily_rva::kCountryIntelMgrPtrOff);
    if (!intel_mgr) return 0u;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(intel_mgr + 0x5cu);
    if (cnt <= 0) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(intel_mgr + 0x50u);
    if (!arr) return 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (arr[i] == sys_handle) return 1u;
    }
    return 0u;
}

extern "C" uint8_t __fastcall s4_sensor_is_explored(void* country, uint32_t sys_handle) noexcept {
    S4ThreadStats* const st = get_tls_stats();
    uint8_t fast_res = 0u;
    if (country && t_explored_idx.active_country == country && !t_explored_idx.has_collision) {
        const uint32_t idx = sys_handle & 0x00FFFFFFu;
        if (idx < t_explored_idx.stamp.size()) {
            fast_res = (t_explored_idx.stamp[idx] == t_explored_idx.cur_gen &&
                        t_explored_idx.handle[idx] == sys_handle) ? 1u : 0u;
            ++st->explored_o1_hits;
        } else {
            ++st->explored_fallback;
            fast_res = linear_scan_explored_vanilla(country, sys_handle);
        }
    } else {
        ++st->explored_fallback;
        fast_res = linear_scan_explored_vanilla(country, sys_handle);
    }

    if (g_s4d.verify_enabled) {
        const uint8_t van_res = linear_scan_explored_vanilla(country, sys_handle);
        ++st->verify_checks;
        if (fast_res != van_res) {
            ++st->verify_mismatches;
            if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D3e explored]: h=0x%x fast=%u van=%u",
                         sys_handle, fast_res, van_res);
            }
        }
    }
    return fast_res;
}

void __fastcall detour_sensor_vis_outer(void* country) {
    void* const prev_country = t_explored_idx.active_country;
    if (country) {
        const uint8_t* gal_pool = read_global_ptr(s4_daily_rva::kGalObjPoolPtr);
        if (gal_pool) {
            const int32_t max_id = *reinterpret_cast<const int32_t*>(gal_pool + s4_daily_rva::kPoolMaxIdOff);
            if (max_id >= 0 && max_id < 65535) {
                t_explored_idx.build_for(country, max_id + 1);
            }
        }
    }
    g_s4d.orig_sensor_vis(country);
    t_explored_idx.active_country = prev_country;
}

// ============================================================================
// S4D4: CFleet::DailyUpdateSerial Origin Reorder + CPlanetTimedEvent Fast-Reject
// ============================================================================

// S4D4a: Invoked from 8B mid-fn patch at 0x00d7f180 inside 0x00d7f150.
// Returns 1 to skip the missing-origin MIA fallback (matching 0x00d7f18a: jne 0x140d7f214).
extern "C" uint8_t __fastcall s4_fleet_skip_origin_check(void* fleet) noexcept {
    S4ThreadStats* const st = get_tls_stats();
    if (!fleet) {
        ++st->fleet_origin_slow_checks;
        return g_s4d.fn_fleet_special(fleet);
    }

    auto* const fb = static_cast<uint8_t*>(fleet);
    const int32_t fstate = *reinterpret_cast<const int32_t*>(fb + s4_daily_rva::kFleetStateEnumOff);

    bool origin_ok = false;
    if (fstate == 2 || fstate == 3) {
        uint8_t* iface38 = fb + 0x38u;
        void** vt = *reinterpret_cast<void***>(iface38);
        void* origin = reinterpret_cast<FleetGetOriginFn>(vt[1])(iface38);
        origin_ok = (g_s4d.fn_origin_valid(origin) != 0u);
    } else if (fstate == 4) {
        origin_ok = (*reinterpret_cast<const int32_t*>(fb + s4_daily_rva::kFleetStateOriginCntOff) != 0);
    } else {
        origin_ok = true;
    }

    if (origin_ok) {
        ++st->fleet_origin_fast_skips;
        return 1u; // exact jump to 0x00d7f214 without scanning 53,680 ships!
    }

    ++st->fleet_origin_slow_checks;
    return g_s4d.fn_fleet_special(fleet);
}

// S4D4b: 0x00ba0da0 (CPlanetTimedEvent::CheckTriggerList) — inline empty-trigger fast-reject + prefetch!
void __fastcall detour_timed_mod_loop(void* mgr, void* arr_ptr) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->timed_mod_loops;

    if (!mgr || !arr_ptr) {
        g_s4d.orig_timed_mod(mgr, arr_ptr);
        return;
    }

    const uint8_t script_prof = *reinterpret_cast<const uint8_t*>(g_s4d.exe_base + s4_daily_rva::kScriptProfilerFlag);
    if (script_prof != 0u) {
        g_s4d.orig_timed_mod(mgr, arr_ptr);
        return;
    }

    auto* const arr_b = static_cast<uint8_t*>(arr_ptr);
    int32_t idx = *reinterpret_cast<const int32_t*>(arr_b + 0x14u) - 1;
    if (idx < 0) return;

    uint8_t* const pending_arr = static_cast<uint8_t*>(mgr) + 0x18u;
    uint64_t fast_skips = 0;
    uint64_t eval_calls = 0;

    for (; idx >= 0; --idx) {
        uint8_t** data = *reinterpret_cast<uint8_t***>(arr_b + 0x08u);
        if (idx >= 4) {
            const char* pf = reinterpret_cast<const char*>(data[idx - 4]);
            if (pf) {
                _mm_prefetch(pf, _MM_HINT_T0);
            }
        }
        uint8_t* item = data[idx];
        uint8_t** def_pp = *reinterpret_cast<uint8_t***>(item + 0x08u);
        if (!def_pp) continue;

        uint8_t* def_obj = *def_pp;
        // Exact fast-reject matching 0x009fe59c..0x009fe5c3 when script_profiler == 0:
        // if [def_obj + 0x5b0] == nullptr or [[def_obj + 0x5b0] + 0x8c] == 0, 0x009fe410 ALWAYS returns 0!
        const uint8_t* trig = *reinterpret_cast<const uint8_t* const*>(def_obj + 0x5b0u);
        if (!trig || *reinterpret_cast<const int32_t*>(trig + 0x8cu) == 0) {
            ++fast_skips;
            if (g_s4d.verify_enabled) {
                const uint8_t van = g_s4d.fn_timed_eval(def_obj, item + 0x10u);
                ++st->verify_checks;
                if (van != 0u) {
                    ++st->verify_mismatches;
                    if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D4b timed_mod]: fast=0 van=%u", van);
                    }
                }
            }
            continue;
        }

        ++eval_calls;
        if (g_s4d.fn_timed_eval(def_obj, item + 0x10u) != 0u) {
            // Re-read data pointer in case of mutation, push to [mgr+0x18], then swap-erase at idx
            uint8_t** cur_data = *reinterpret_cast<uint8_t***>(arr_b + 0x08u);
            const int32_t pend_sz = *reinterpret_cast<const int32_t*>(pending_arr + 0x14u);
            g_s4d.fn_timed_push(pending_arr, pend_sz, &cur_data[idx]);
            g_s4d.fn_timed_erase(arr_ptr, idx);
        }
    }

    st->timed_mod_fast_skips += fast_skips;
    st->timed_mod_eval_calls += eval_calls;
}

// ============================================================================
// S4D5: Sector Multi-Destination Bounded BFS Cache (0x00a583b0 + 0x00a58c10)
// ============================================================================
struct SectorReachEntry {
    const void*           sector_ptr  = nullptr;
    const void*           capital_sys = nullptr;
    uint32_t              country_id  = 0;
    uint32_t              sector_id   = 0;
    uint16_t              max_jumps   = 0;
    uint32_t              gen         = 0;
    std::vector<uint32_t> reach_gen;
};

struct SectorCountryCache {
    bool                          active = false;
    std::vector<SectorReachEntry> entries;
    uint32_t                      next_gen = 1u;

    void reset_for_country() noexcept {
        active = true;
        for (auto& e : entries) {
            e.sector_ptr = nullptr;
        }
    }

    void invalidate() noexcept {
        for (auto& e : entries) {
            e.sector_ptr = nullptr;
        }
    }

    SectorReachEntry* find_or_build(
        const S4SectorEnv& env,
        int32_t            num_sys,
        const void*        sec_ptr,
        const void*        cap_sys,
        uint32_t           country_id,
        uint32_t           sector_id,
        uint16_t           max_jumps,
        uint64_t*          out_builds)
    {
        for (auto& e : entries) {
            if (e.sector_ptr == sec_ptr &&
                e.capital_sys == cap_sys &&
                e.country_id == country_id &&
                e.sector_id == sector_id &&
                e.max_jumps == max_jumps &&
                static_cast<int32_t>(e.reach_gen.size()) >= num_sys)
            {
                return &e;
            }
        }

        // Reuse an empty slot or append
        SectorReachEntry* slot = nullptr;
        for (auto& e : entries) {
            if (e.sector_ptr == nullptr) {
                slot = &e;
                break;
            }
        }
        if (!slot) {
            entries.emplace_back();
            slot = &entries.back();
        }

        if (static_cast<int32_t>(slot->reach_gen.size()) < num_sys) {
            slot->reach_gen.assign(static_cast<size_t>(num_sys), 0u);
        }
        ++next_gen;
        if (next_gen == 0u) {
            for (auto& e : entries) {
                std::fill(e.reach_gen.begin(), e.reach_gen.end(), 0u);
            }
            next_gen = 1u;
        }

        slot->sector_ptr  = sec_ptr;
        slot->capital_sys = cap_sys;
        slot->country_id  = country_id;
        slot->sector_id   = sector_id;
        slot->max_jumps   = max_jumps;
        slot->gen         = next_gen;

        s4_sector_build_reach_set(
            env, cap_sys, country_id, sector_id, max_jumps,
            slot->reach_gen.data(), num_sys, slot->gen);
        if (out_builds) ++(*out_builds);
        return slot;
    }
};

thread_local SectorCountryCache t_sector_cache;

// Exact country sector_max_jumps modifier lookup matching 0x00a58e55..0x00a58ed2 & 0x00a5910c..0x00a59147
inline uint16_t compute_sector_max_jumps(const uint8_t* country, const uint8_t* sec_type) noexcept {
    int64_t bonus = 0;
    if (country) {
        const uint8_t* iface18 = country + 0x18u;
        void** cvt = *reinterpret_cast<void***>(const_cast<uint8_t*>(iface18));
        if (reinterpret_cast<BoolVfn0Fn>(cvt[1])(const_cast<uint8_t*>(iface18)) != 0u) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(country + s4_daily_rva::kCountryModCountOff);
            if (cnt > 0) {
                const int32_t* ids = *reinterpret_cast<const int32_t* const*>(country + s4_daily_rva::kCountryModIdsPtrOff);
                int32_t found = -1;
                if (ids) {
                    for (int32_t i = 0; i < cnt; ++i) {
                        if (ids[i] == 0x21d) {
                            found = i;
                            break;
                        }
                    }
                }
                if (found >= 0) {
                    const int64_t* vals = *reinterpret_cast<const int64_t* const*>(country + s4_daily_rva::kCountryModValsPtrOff);
                    int64_t raw = vals[static_cast<size_t>(found) * 2u];
                    const uint8_t* defs = read_global_ptr(s4_daily_rva::kModDefsTablePtr);
                    if (defs) {
                        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
                            defs + static_cast<size_t>(0x21d) * s4_daily_rva::kModDefStride + s4_daily_rva::kModDefFlagsOff);
                        if ((flags >> 5) & 1u) {
                            if (raw < 0) raw = 0;
                            if (raw > s4_daily_rva::kFixedPointOne) raw = s4_daily_rva::kFixedPointOne;
                        }
                    }
                    bonus = raw / s4_daily_rva::kFixedPointOne;
                }
            }
        }
    }
    const uint16_t base_jumps = *reinterpret_cast<const uint16_t*>(sec_type + 0x240u);
    return static_cast<uint16_t>(static_cast<uint16_t>(bonus) + base_jumps);
}

void __fastcall detour_sector_update_country(uint32_t country_id) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->sector_country_passes;

    const bool prev_active = t_sector_cache.active;
    t_sector_cache.reset_for_country();
    g_s4d.orig_sector_upd(country_id);
    t_sector_cache.active = prev_active;
}

uint8_t __fastcall detour_sector_find_best(void* sector_list_ptr, void* dst_sys) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->sector_find_calls;

    if (!t_sector_cache.active || !sector_list_ptr || !dst_sys) {
        ++st->sector_cache_fallbacks;
        return g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
    }

    const uint8_t* gal_pool = read_global_ptr(s4_daily_rva::kGalObjPoolPtr);
    void*          null_gal = read_global_voidp(s4_daily_rva::kNullGalObjPtr);
    if (!gal_pool) {
        ++st->sector_cache_fallbacks;
        return g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
    }

    const int32_t max_id  = *reinterpret_cast<const int32_t*>(gal_pool + s4_daily_rva::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;
    if (num_sys <= 0 || num_sys > 32767) {
        ++st->sector_cache_fallbacks;
        return g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
    }

    const auto* dst_b = static_cast<const uint8_t*>(dst_sys);
    const uint32_t dst_h   = *reinterpret_cast<const uint32_t*>(dst_b + s4_daily_rva::kGalObjHandleOff);
    const uint32_t dst_idx = dst_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(dst_idx) >= num_sys) {
        ++st->sector_cache_fallbacks;
        return g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
    }

    const auto* list_b = static_cast<const uint8_t*>(sector_list_ptr);
    void* const* secs  = *reinterpret_cast<void* const* const*>(list_b + 0x08u);
    const int32_t cnt  = *reinterpret_cast<const int32_t*>(list_b + 0x14u);
    if (cnt <= 0 || !secs) {
        ++st->sector_cache_rejects;
        return 0u;
    }

    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(dst_b + s4_daily_rva::kGalObjOwnerHandleOff);
    const uint8_t* cpool      = read_global_ptr(s4_daily_rva::kCountryPoolPtr);
    void*          nullc      = read_global_voidp(s4_daily_rva::kNullCountryPtr);
    const uint8_t* country    = static_cast<const uint8_t*>(
        resolve_pool_obj<s4_daily_rva::kCountryHandleOff>(cpool, nullc, country_id));

    const uint8_t* ppool      = read_global_ptr(s4_daily_rva::kPlanetPoolPtr);
    void*          nullp      = read_global_voidp(s4_daily_rva::kNullPlanetPtr);

    S4SectorEnv env{ gal_pool, null_gal };
    bool any_sector_can_reach = false;

    for (int32_t i = 0; i < cnt; ++i) {
        const auto* sec = static_cast<const uint8_t*>(secs[i]);
        if (!sec) continue;
        // Exact eligibility checks matching 0x00a58dea..0x00a58e12
        if (*reinterpret_cast<const uint8_t*>(sec + 0x35cu) == 0u) continue;
        const uint8_t* sec_type = *reinterpret_cast<const uint8_t* const*>(sec + 0x170u);
        if (!sec_type) continue;
        const int32_t max_sys = *reinterpret_cast<const int16_t*>(sec_type + 0x238u);
        if (max_sys != 0 && static_cast<uint32_t>(max_sys) <= *reinterpret_cast<const uint32_t*>(sec + 0x14cu)) {
            continue;
        }

        const uint16_t max_jumps = compute_sector_max_jumps(country, sec_type);
        if (max_jumps == 0u) {
            // Exact match to 0x00a58ed2: max_jumps == 0 skips distance check (unconditionally eligible)
            any_sector_can_reach = true;
            break;
        }

        // Resolve sector capital system matching 0x00a58ed8..0x00a58f30
        const uint32_t cap_planet_h = *reinterpret_cast<const uint32_t*>(sec + 0x16cu);
        const uint8_t* cap_planet = static_cast<const uint8_t*>(
            resolve_pool_obj<0x10u>(ppool, nullp, cap_planet_h));
        if (!cap_planet) {
            any_sector_can_reach = true;
            break;
        }
        void* coord_ptr = *reinterpret_cast<void* const*>(cap_planet + 0x10f8u);
        void* coord_obj = coord_ptr ? g_s4d.fn_planet_coord(coord_ptr) : nullptr;
        if (!coord_obj) {
            any_sector_can_reach = true;
            break;
        }
        void** cvt = *reinterpret_cast<void***>(coord_obj);
        void* cap_sys = reinterpret_cast<CoordGetGalObjFn>(cvt[16])(coord_obj); // vfn + 0x80
        if (!cap_sys) {
            any_sector_can_reach = true;
            break;
        }

        const uint32_t sec_id = *reinterpret_cast<const uint32_t*>(sec + 0x08u);
        SectorReachEntry* entry = t_sector_cache.find_or_build(
            env, num_sys, sec, cap_sys, country_id, sec_id, max_jumps, &st->sector_cache_builds);

        if (entry && entry->reach_gen[dst_idx] == entry->gen) {
            any_sector_can_reach = true;
            break;
        }
    }

    if (!any_sector_can_reach) {
        ++st->sector_cache_rejects;
        if (g_s4d.verify_enabled) {
            const uint8_t van = g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
            ++st->verify_checks;
            if (van != 0u) {
                ++st->verify_mismatches;
                if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D5 sector]: fast=0 van=%u dst_idx=%u", van, dst_idx);
                }
                t_sector_cache.invalidate();
                ++st->sector_cache_invalidates;
            }
            return van;
        }
        return 0u;
    }

    ++st->sector_cache_fallbacks;
    const uint8_t res = g_s4d.orig_sector_find(sector_list_ptr, dst_sys);
    if (res != 0u) {
        // System was assigned to a sector ([dst+0x644] changed from -1 -> sec_id): invalidate cache!
        t_sector_cache.invalidate();
        ++st->sector_cache_invalidates;
    }
    return res;
}

// ============================================================================
// S4D6: CShip::CalcRegenStats Single-Pass Multi-ID AVX2 (0x00dd3e80)
// ============================================================================
struct ShipRegenDescRaw {
    uint8_t (__fastcall* sys_pred_fn)(void* sys_adj); // +0x00
    int32_t sys_this_adj;                              // +0x08
    int32_t pad0c;                                     // +0x0c
    int64_t base_combine;                              // +0x10
    int64_t base_flat;                                 // +0x18
    int64_t base_pct;                                  // +0x20
    int64_t base_mult_ooc;                             // +0x28
    int32_t mod_id_flat;                               // +0x30
    int32_t mod_id_pct;                                // +0x34
    int32_t mod_id_mult;                               // +0x38
    int32_t mod_id_post;                               // +0x3c
    int32_t mod_id_extra_pct;                          // +0x40
};
static_assert(offsetof(ShipRegenDescRaw, mod_id_extra_pct) == 0x40, "ShipRegenDescRaw layout mismatch");

inline int64_t clamp_mod_val_s4(int64_t val, int32_t mod_id, const uint8_t* defs) noexcept {
    if (defs && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<size_t>(mod_id) * s4_daily_rva::kModDefStride + s4_daily_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > s4_daily_rva::kFixedPointOne) return s4_daily_rva::kFixedPointOne;
        }
    }
    return val;
}

int64_t* __fastcall detour_ship_calc_regen_stats(void* ship, int64_t* out_val, const void* desc_raw) {
    S4ThreadStats* const st = get_tls_stats();
    ++st->ship_regen_calls;

    if (!ship || !out_val || !desc_raw) {
        ++st->ship_regen_fallback;
        return g_s4d.orig_ship_regen(ship, out_val, desc_raw);
    }

    auto* const sb   = static_cast<uint8_t*>(ship);
    auto* const desc = static_cast<const ShipRegenDescRaw*>(desc_raw);

    // Resolve ship->CModifier* via [ship+0x40]->vfn[0x12] (vfn + 0x90)
    uint8_t* mod_iface = sb + 0x40u;
    void** mvt = *reinterpret_cast<void***>(mod_iface);
    const auto* mod = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(mvt[18])(mod_iface));

    // Resolve CShipSize* via [ship+0x518]->vfn[2] (vfn + 0x10)
    uint8_t* des_iface = sb + 0x518u;
    void** dvt = *reinterpret_cast<void***>(des_iface);
    const auto* des_tbl = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(dvt[2])(des_iface));
    const int32_t sz_idx = *reinterpret_cast<const int32_t*>(sb + s4_daily_rva::kShipDesignSizeIdxOff);
    const uint8_t* sz_arr = *reinterpret_cast<const uint8_t* const*>(des_tbl + 0x20u);
    const int32_t  sz_cnt = *reinterpret_cast<const int32_t*>(des_tbl + 0x2cu);
    const uint8_t* sz_entry = (sz_idx >= 0 && sz_idx < sz_cnt)
        ? (sz_arr + static_cast<size_t>(sz_idx) * 0x110u)
        : sz_arr;
    void* const ship_size = *reinterpret_cast<void* const*>(sz_entry + 8u);
    if (!ship_size) {
        ++st->ship_regen_fallback;
        return g_s4d.orig_ship_regen(ship, out_val, desc_raw);
    }
    const auto* ship_size_b = static_cast<const uint8_t*>(ship_size);

    // Resolve fleet ONCE (vanilla resolves fleet TWICE at 0x00dd3ffc and 0x00dd42c5!)
    const uint8_t* fleet_pool = read_global_ptr(s4_daily_rva::kFleetPoolPtr);
    void*          null_fleet = read_global_voidp(s4_daily_rva::kNullFleetPtr);
    const uint32_t fleet_h    = *reinterpret_cast<const uint32_t*>(sb + s4_daily_rva::kShipFleetHandleOff);
    const auto* fleet = static_cast<const uint8_t*>(
        resolve_pool_obj<s4_daily_rva::kFleetHandleOff>(fleet_pool, null_fleet, fleet_h));
    if (!fleet) {
        ++st->ship_regen_fallback;
        return g_s4d.orig_ship_regen(ship, out_val, desc_raw);
    }

    const uint8_t* combat_obj = *reinterpret_cast<const uint8_t* const*>(fleet + s4_daily_rva::kFleetCombatObjPtrOff);
    const bool in_combat = (combat_obj && *reinterpret_cast<const int32_t*>(combat_obj + 0x32cu) != 0) &&
                           (*reinterpret_cast<const int32_t*>(fleet + s4_daily_rva::kFleetCombatFlagOff) != 0);

    const bool has_extra_flag = (((*reinterpret_cast<const uint32_t*>(ship_size_b + 0x100u)) >> 14) & 1u) != 0u;

    // Resolve system validity & predicate upfront so we know whether mod_id 0x1f7 is needed
    const uint8_t* gal_pool = read_global_ptr(s4_daily_rva::kGalObjPoolPtr);
    void*          null_gal = read_global_voidp(s4_daily_rva::kNullGalObjPtr);
    const uint32_t sys_h    = *reinterpret_cast<const uint32_t*>(fleet + s4_daily_rva::kFleetSysHandleOff);
    void* sys = resolve_pool_obj<s4_daily_rva::kGalObjHandleOff>(gal_pool, null_gal, sys_h);

    bool apply_sys_penalty = false;
    {
        void** svt = *reinterpret_cast<void***>(sys);
        if (reinterpret_cast<BoolVfn0Fn>(svt[1])(sys) != 0u) {
            uint8_t* sys_adj = static_cast<uint8_t*>(sys) + static_cast<ptrdiff_t>(desc->sys_this_adj);
            if (desc->sys_pred_fn(sys_adj) != 0u) {
                apply_sys_penalty = true;
            }
        }
    }

    // Single-pass AVX2 lookup for all modifier IDs in `mod`!
    // Slot layout (10 targets max):
    //   [0,1] = flat (id1, id2)
    //   [2,3] = pct  (id1, id2)
    //   [4,5] = mult (id1, id2)
    //   [6,7] = post (id1, id2)
    //   [8]   = extra_pct (if has_extra_flag)
    //   [9]   = 0x1f7     (if apply_sys_penalty)
    int64_t vals_out[10] = {};
    const int32_t mod_cnt = mod ? *reinterpret_cast<const int32_t*>(mod + s4_daily_rva::kModCountOff) : 0;

    if (mod_cnt > 0) {
        int32_t targets[10];
        targets[0] = desc->mod_id_flat;
        targets[1] = g_s4d.fn_map_ship_mod(ship_size, desc->mod_id_flat);
        targets[2] = desc->mod_id_pct;
        targets[3] = g_s4d.fn_map_ship_mod(ship_size, desc->mod_id_pct);
        targets[4] = desc->mod_id_mult;
        targets[5] = g_s4d.fn_map_ship_mod(ship_size, desc->mod_id_mult);
        targets[6] = desc->mod_id_post;
        targets[7] = g_s4d.fn_map_ship_mod(ship_size, desc->mod_id_post);
        targets[8] = has_extra_flag    ? desc->mod_id_extra_pct : -1;
        targets[9] = apply_sys_penalty ? 0x1f7                  : -1;

        const int32_t* ids  = *reinterpret_cast<const int32_t* const*>(mod + s4_daily_rva::kModIdsPtrOff);
        const int64_t* mval = *reinterpret_cast<const int64_t* const*>(mod + s4_daily_rva::kModValsPtrOff);
        const uint8_t* defs = read_global_ptr(s4_daily_rva::kModDefsTablePtr);
        s4_mod_lookup_multi_avx2(ids, mval, mod_cnt, targets, vals_out, 10u, defs, g_s4d.has_avx2);
    }

    const int64_t flat_val = desc->base_flat + vals_out[0] + vals_out[1];
    int64_t       pct_val  = desc->base_pct  + vals_out[2] + vals_out[3];
    if (has_extra_flag) {
        const int64_t size_scale = *reinterpret_cast<const int64_t*>(ship_size_b + 0x6a8u);
        pct_val += s4_fixed_mul_exact(size_scale, vals_out[8]);
    }

    int64_t mult_mod = vals_out[4] + vals_out[5];
    const int64_t min_clamp = *reinterpret_cast<const int64_t*>(g_s4d.exe_base + s4_daily_rva::kShipRegenClampMinGlobal);
    if (mult_mod < min_clamp) mult_mod = min_clamp;
    const int64_t mult_total = mult_mod + (in_combat ? s4_daily_rva::kFixedPointOne : desc->base_mult_ooc);

    const int64_t scaled_flat = s4_fixed_mul_exact(mult_total, flat_val);
    const int64_t scaled_pct  = s4_fixed_mul_exact(mult_total, pct_val);

    int64_t result = 0;
    g_s4d.fn_regen_combine(&result, desc->base_combine, scaled_flat, scaled_pct);

    const int64_t post_mod = vals_out[6] + vals_out[7];
    if (post_mod != 0 && result > 0) {
        const int64_t prod = s4_fixed_mul_exact(result, post_mod + s4_daily_rva::kFixedPointOne);
        result = (prod < 0) ? 0 : prod;
    }

    if (apply_sys_penalty) {
        result = s4_fixed_mul_exact(result, s4_daily_rva::kFixedPointOne - vals_out[9]);
    }

    ++st->ship_regen_fast;

    if (g_s4d.verify_enabled) {
        int64_t van_val = 0;
        g_s4d.orig_ship_regen(ship, &van_val, desc_raw);
        ++st->verify_checks;
        if (van_val != result) {
            ++st->verify_mismatches;
            if (g_s4d.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4d_logf("OPT_S4_DAILY VERIFY MISMATCH [S4D6 ship_regen]: fast=%lld van=%lld",
                         static_cast<long long>(result), static_cast<long long>(van_val));
            }
        }
    }

    *out_val = result;
    return out_val;
}

// ============================================================================
// Mid-Function Patch Installers (S4D3e @ 0x007beefa & S4D4a @ 0x00d7f180)
// ============================================================================
bool install_s4d3e_explored_patch(uintptr_t exe_base) {
    const uintptr_t patch_addr  = exe_base + s4_daily_rva::kSensorVisExploredPatch;
    const uintptr_t resume_addr = exe_base + s4_daily_rva::kSensorVisExploredResume;

    auto* stub = static_cast<uint8_t*>(mts_alloc_near_exec(patch_addr, 64u));
    if (!stub) return false;

    const uintptr_t stub_addr = reinterpret_cast<uintptr_t>(stub);
    const int64_t rel_to_stub = static_cast<int64_t>(stub_addr) - static_cast<int64_t>(patch_addr + 5u);
    if (rel_to_stub < INT32_MIN || rel_to_stub > INT32_MAX) return false;

    // Assemble exact x64 stub:
    //   push r10                       ; 41 52
    //   push r11                       ; 41 53
    //   sub  rsp, 0x20                 ; 48 83 ec 20  (16B-aligned + 32B shadow space)
    //   mov  rcx, [r15 + 0x18]         ; 49 8b 4f 18  (CCountry*)
    //   mov  edx, [rbx + 0x08]         ; 8b 53 08     (sys_handle)
    //   mov  rax, imm64(&s4_sensor_is_explored) ; 48 b8 <8B>
    //   call rax                       ; ff d0
    //   add  rsp, 0x20                 ; 48 83 c4 20
    //   pop  r11                       ; 41 5b
    //   pop  r10                       ; 41 5a
    //   test al, al                    ; 84 c0
    //   je   +5                        ; 74 05
    //   mov  byte ptr [r11 + rdi], 1   ; 41 c6 04 3b 01
    //   jmp  rel32(resume_addr)        ; e9 <4B>
    size_t p = 0;
    auto emit = [&](std::initializer_list<uint8_t> bs) {
        for (uint8_t b : bs) stub[p++] = b;
    };
    const uint64_t fn_addr = reinterpret_cast<uint64_t>(&s4_sensor_is_explored);
    emit({ 0x41, 0x52 });
    emit({ 0x41, 0x53 });
    emit({ 0x48, 0x83, 0xec, 0x20 });
    emit({ 0x49, 0x8b, 0x4f, 0x18 });
    emit({ 0x8b, 0x53, 0x08 });
    emit({ 0x48, 0xb8 });
    std::memcpy(stub + p, &fn_addr, 8u);
    p += 8u;
    emit({ 0xff, 0xd0 });
    emit({ 0x48, 0x83, 0xc4, 0x20 });
    emit({ 0x41, 0x5b });
    emit({ 0x41, 0x5a });
    emit({ 0x84, 0xc0 });
    emit({ 0x74, 0x05 });
    emit({ 0x41, 0xc6, 0x04, 0x3b, 0x01 });

    const int64_t rel_resume = static_cast<int64_t>(resume_addr) - static_cast<int64_t>(stub_addr + p + 5u);
    if (rel_resume < INT32_MIN || rel_resume > INT32_MAX) return false;
    stub[p++] = 0xe9;
    const int32_t rel_resume32 = static_cast<int32_t>(rel_resume);
    std::memcpy(stub + p, &rel_resume32, 4u);
    p += 4u;
    FlushInstructionCache(GetCurrentProcess(), stub, p);

    uint8_t patch[12];
    patch[0] = 0xe9;
    const int32_t rel_stub32 = static_cast<int32_t>(rel_to_stub);
    std::memcpy(patch + 1, &rel_stub32, 4u);
    for (size_t i = 5; i < sizeof(patch); ++i) patch[i] = 0x90;

    return mts_apply_code_patch(
        "S4D3e_SensorVisExploredPatch",
        patch_addr,
        kSigSensorVisExploredPatch,
        patch,
        sizeof(patch));
}

bool install_s4d4a_fleet_origin_patch(uintptr_t exe_base) {
    const uintptr_t patch_addr = exe_base + s4_daily_rva::kFleetOriginReorderPatch;
    const uintptr_t call_addr  = patch_addr + 3u; // after `48 8b cf` (mov rcx, rdi)

    auto* stub = static_cast<uint8_t*>(mts_alloc_near_exec(call_addr, 16u));
    if (!stub) return false;

    const uintptr_t stub_addr = reinterpret_cast<uintptr_t>(stub);
    const int64_t rel_to_stub = static_cast<int64_t>(stub_addr) - static_cast<int64_t>(call_addr + 5u);
    if (rel_to_stub < INT32_MIN || rel_to_stub > INT32_MAX) return false;

    // 14B absolute indirect jump: ff 25 00 00 00 00 <imm64>
    stub[0] = 0xff;
    stub[1] = 0x25;
    stub[2] = 0x00;
    stub[3] = 0x00;
    stub[4] = 0x00;
    stub[5] = 0x00;
    const uint64_t fn_addr = reinterpret_cast<uint64_t>(&s4_fleet_skip_origin_check);
    std::memcpy(stub + 6, &fn_addr, 8u);
    FlushInstructionCache(GetCurrentProcess(), stub, 14u);

    uint8_t patch[8] = { 0x48, 0x8b, 0xcf, 0xe8, 0x00, 0x00, 0x00, 0x00 };
    const int32_t rel_stub32 = static_cast<int32_t>(rel_to_stub);
    std::memcpy(patch + 4, &rel_stub32, 4u);

    return mts_apply_code_patch(
        "S4D4a_FleetOriginPatch",
        patch_addr,
        kSigFleetOriginReorderPatch,
        patch,
        sizeof(patch));
}

} // namespace

// ============================================================================
// Pure Core Exported Implementations (shared with mt/test/test_s4_daily.cpp)
// ============================================================================

bool s4_daily_cpu_supports_avx2() {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = (info[2] & (1 << 27)) != 0;
    const bool avx     = (info[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
}

size_t s4_robinhood_drain_u32(
    uint8_t*  buckets,
    int32_t*  count_ptr,
    uint32_t  mask,
    uint8_t   max_psl,
    uint32_t* out_keys,
    size_t    out_cap,
    bool      use_avx2)
{
    if (!buckets || !count_ptr) return 0u;
    const int32_t target_cnt = *count_ptr;
    if (target_cnt <= 0) return 0u;

    const int64_t total_slots = static_cast<int64_t>(static_cast<int32_t>(mask + 1u + static_cast<uint32_t>(max_psl)));
    if (total_slots <= 0) {
        *count_ptr = 0;
        return 0u;
    }

    size_t extracted = 0;
    int32_t remaining = target_cnt;
    int64_t i = 0;

    if (use_avx2 && total_slots >= 4) {
        const __m256i vzero = _mm256_setzero_si256();
        const int64_t limit = total_slots - 3;
        for (; i < limit && remaining > 0; i += 4) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buckets + i * 8));
            const uint32_t eq_zero = static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, vzero)));
            // Bit 0, 8, 16, 24 correspond to byte 0 (PSL) of buckets i+0..i+3
            uint32_t occupied = (~eq_zero) & 0x01010101u;
            while (occupied != 0u && remaining > 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, occupied);
                occupied &= (occupied - 1u);
                const int64_t slot = i + static_cast<int64_t>(bit >> 3);
                uint8_t* b = buckets + slot * 8;
                b[0] = 0u;
                if (out_keys && extracted < out_cap) {
                    out_keys[extracted] = *reinterpret_cast<const uint32_t*>(b + 4);
                }
                ++extracted;
                --remaining;
            }
        }
        _mm256_zeroupper();
    }

    for (; i < total_slots && remaining > 0; ++i) {
        uint8_t* b = buckets + i * 8;
        if (b[0] != 0u) {
            b[0] = 0u;
            if (out_keys && extracted < out_cap) {
                out_keys[extracted] = *reinterpret_cast<const uint32_t*>(b + 4);
            }
            ++extracted;
            --remaining;
        }
    }

    *count_ptr = remaining;
    return extracted;
}

bool s4_robinhood_contains_u32(
    const uint8_t* buckets,
    uint32_t       mask,
    uint8_t        max_psl,
    uint32_t       key) noexcept
{
    if (!buckets) return false;
    const uint32_t h   = s4_fnv1a_u32(key);
    const int64_t  idx = static_cast<int64_t>(static_cast<int32_t>(h)) & static_cast<int64_t>(static_cast<int32_t>(mask));
    const uint8_t* b   = buckets + idx * 8;
    uint32_t psl = 1u;
    if (b[0] < psl || b[0] == 0xFFu) return false;
    const uint32_t limit_psl = static_cast<uint32_t>(max_psl) + 1u;
    for (;;) {
        if (*reinterpret_cast<const uint32_t*>(b + 4) == key) {
            return true;
        }
        b += 8;
        ++psl;
        const uint8_t cur_psl = b[0];
        if (cur_psl == 0xFFu || psl > cur_psl || psl > limit_psl) break;
    }
    return false;
}

int64_t s4_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kBias = 0xb504f333ULL;    // 3037000499
    constexpr uint64_t kSpan = 0x16a09e666ULL;   // 2 * 3037000499
    const uint64_t ua = static_cast<uint64_t>(a) + kBias;
    const uint64_t ub = static_cast<uint64_t>(b) + kBias;
    if (ua <= kSpan && ub <= kSpan) {
        return (a * b) / s4_daily_rva::kFixedPointOne;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / s4_daily_rva::kFixedPointOne;
    const int64_t r  = hi - q * s4_daily_rva::kFixedPointOne;
    return (r * lo) / s4_daily_rva::kFixedPointOne + q * lo;
}

void s4_mod_lookup_multi_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    const int32_t* target_ids,
    int64_t*       out_vals,
    size_t         num_targets,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept
{
    if (num_targets == 0u) return;
    if (num_targets > 10u) num_targets = 10u;

    int32_t found[10];
    uint32_t pending_mask = 0u;
    for (size_t t = 0; t < num_targets; ++t) {
        out_vals[t] = 0;
        found[t]    = -1;
        if (target_ids[t] >= 0) {
            pending_mask |= (1u << t);
        }
    }
    if (count <= 0 || pending_mask == 0u || !ids || !vals_stride16_qwords) return;

    int32_t i = 0;
    if (use_avx2 && count >= 8) {
        __m256i vt[10];
        for (size_t t = 0; t < num_targets; ++t) {
            vt[t] = _mm256_set1_epi32(target_ids[t]);
        }

        const int32_t limit = count - 7;
        for (; i < limit && pending_mask != 0u; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            uint32_t pm = pending_mask;
            while (pm != 0u) {
                unsigned long t = 0;
                _BitScanForward(&t, pm);
                pm &= (pm - 1u);
                const int m = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vt[t]));
                if (m != 0) {
                    unsigned long bit = 0;
                    _BitScanForward(&bit, static_cast<unsigned long>(m));
                    found[t] = i + static_cast<int32_t>(bit >> 2);
                    pending_mask &= ~(1u << t);
                }
            }
        }
        _mm256_zeroupper();
    }

    if (pending_mask != 0u) {
        for (; i < count && pending_mask != 0u; ++i) {
            const int32_t cur = ids[i];
            uint32_t pm = pending_mask;
            while (pm != 0u) {
                unsigned long t = 0;
                _BitScanForward(&t, pm);
                pm &= (pm - 1u);
                if (cur == target_ids[t]) {
                    found[t] = i;
                    pending_mask &= ~(1u << t);
                }
            }
        }
    }

    for (size_t t = 0; t < num_targets; ++t) {
        if (found[t] >= 0) {
            const int64_t raw = vals_stride16_qwords[static_cast<size_t>(found[t]) * 2u];
            out_vals[t] = clamp_mod_val_s4(raw, target_ids[t], mod_defs_base);
        }
    }
}

size_t s4_sector_build_reach_set(
    const S4SectorEnv& env,
    const void*        capital,
    uint32_t           country_id,
    uint32_t           sector_id,
    uint16_t           max_jumps,
    uint32_t*          reach_gen,
    int32_t            num_sys,
    uint32_t           gen)
{
    if (!env.gal_pool || !capital || !reach_gen || num_sys <= 0) return 0u;

    const auto* cap_b = static_cast<const uint8_t*>(capital);
    const uint32_t cap_h   = *reinterpret_cast<const uint32_t*>(cap_b + s4_daily_rva::kGalObjHandleOff);
    const uint32_t cap_idx = cap_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(cap_idx) >= num_sys) return 0u;

    struct QItem {
        const void* sys;
        uint16_t    dist;
    };
    static thread_local std::vector<QItem> t_bfs_q;
    t_bfs_q.clear();
    if (t_bfs_q.capacity() < 128u) t_bfs_q.reserve(128u);

    reach_gen[cap_idx] = gen;
    t_bfs_q.push_back({ capital, 0u });
    size_t reached = 1u;

    const uint32_t pool_cap   = *reinterpret_cast<const uint32_t*>(env.gal_pool + s4_daily_rva::kPoolCapOff);
    const uint8_t* pool_slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + s4_daily_rva::kPoolSlotsOff);

    size_t head = 0;
    while (head < t_bfs_q.size()) {
        const QItem cur = t_bfs_q[head++];
        // Expand edges only while cur.dist < max_jumps (so neighbors have dist <= max_jumps,
        // matching 0x00a58f63: cmp ax, r14w; ja reject).
        if (cur.dist >= max_jumps) continue;

        const auto* cur_b = static_cast<const uint8_t*>(cur.sys);
        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(cur_b + s4_daily_rva::kGalObjHyperlanesCountOff);
        if (edge_cnt <= 0) continue;
        const uint8_t* edge_base = *reinterpret_cast<const uint8_t* const*>(cur_b + s4_daily_rva::kGalObjHyperlanesDataOff);
        const uint16_t next_d = static_cast<uint16_t>(cur.dist + 1u);

        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint32_t nb_h = *reinterpret_cast<const uint32_t*>(
                edge_base + static_cast<size_t>(e) * s4_daily_rva::kHyperlaneStride + s4_daily_rva::kHyperlaneTargetOff);
            const int16_t nb_s16 = static_cast<int16_t>(nb_h & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;
            const uint32_t nb_idx = static_cast<uint32_t>(static_cast<int32_t>(nb_s16));
            if (reach_gen[nb_idx] == gen) continue;

            const void* nb_obj = env.null_gal;
            const uint32_t pidx = nb_h & 0x00FFFFFFu;
            if (pidx < pool_cap && pool_slots) {
                const void* cand = *reinterpret_cast<const void* const*>(
                    pool_slots + static_cast<size_t>(pidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(cand) + s4_daily_rva::kGalObjHandleOff) == nb_h) {
                    nb_obj = cand;
                }
            }

            const auto* nb_b = static_cast<const uint8_t*>(nb_obj);
            const uint32_t nb_owner = *reinterpret_cast<const uint32_t*>(nb_b + s4_daily_rva::kGalObjOwnerHandleOff);
            if (nb_owner != country_id) continue;
            const uint32_t nb_sec = *reinterpret_cast<const uint32_t*>(nb_b + s4_daily_rva::kGalObjSectorOff);
            if (nb_sec != sector_id && nb_sec != 0xFFFFFFFFu) continue;

            reach_gen[nb_idx] = gen;
            ++reached;
            if (next_d < max_jumps) {
                t_bfs_q.push_back({ nb_obj, next_d });
            }
        }
    }

    return reached;
}

bool run_s4_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    S4DailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0, true);

    struct TestJob {
        std::vector<std::atomic<uint32_t>>* hits;
        std::atomic<uint32_t>               next{0};
        std::atomic<uint32_t>               found{0};
        uint32_t                            count      = 0;
        uint32_t                            target_idx = UINT32_MAX;
    };

    auto worker = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* j = static_cast<TestJob*>(raw);
        for (;;) {
            if (j->found.load(std::memory_order_relaxed) != 0u) break;
            const uint32_t base = j->next.fetch_add(4u, std::memory_order_relaxed);
            if (base >= j->count) break;
            const uint32_t end = (base + 4u < j->count) ? (base + 4u) : j->count;
            for (uint32_t i = base; i < end; ++i) {
                if (j->found.load(std::memory_order_relaxed) != 0u) break;
                (*j->hits)[i].fetch_add(1u, std::memory_order_relaxed);
                if (i == j->target_idx) {
                    j->found.store(1u, std::memory_order_relaxed);
                    break;
                }
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        if (!test_pool.try_acquire_dispatch()) {
            ok = false;
            break;
        }
        // Confirm nested try_acquire returns false while held!
        if (test_pool.try_acquire_dispatch()) {
            ok = false;
        }

        std::vector<std::atomic<uint32_t>> hits(items_per_batch);
        for (uint32_t i = 0; i < items_per_batch; ++i) hits[i].store(0u, std::memory_order_relaxed);

        TestJob job{};
        job.hits       = &hits;
        job.count      = items_per_batch;
        job.target_idx = (b % 3u == 0u) ? (items_per_batch / 2u) : UINT32_MAX;

        // Exercise alternating worker counts (2..num_threads) to verify zero stale-gen races
        const uint32_t widths[] = { 2u, num_threads, 3u, num_threads, 4u, 2u, num_threads, 5u };
        uint32_t req_w = widths[b % _countof(widths)];
        if (req_w > num_threads) req_w = num_threads;
        if (b == 2u) Sleep(2); // force spin->CV sleep->wake cycle
        test_pool.run_parallel_locked(worker, &job, req_w);
        test_pool.release_dispatch();
        // Zero ctx pointers immediately after return (matches stack pop in detour_any_relation_trigger)
        job.hits  = nullptr;
        job.count = 0u;

        if (job.target_idx == UINT32_MAX) {
            if (job.found.load() != 0u) ok = false;
            for (uint32_t i = 0; i < items_per_batch; ++i) {
                if (hits[i].load() != 1u) ok = false;
            }
        } else {
            if (job.found.load() != 1u) ok = false;
            for (uint32_t i = 0; i < items_per_batch; ++i) {
                if (hits[i].load() > 1u) ok = false;
            }
        }
    }

    test_pool.shutdown(false);
    return ok;
}

// ============================================================================
// Module Lifecycle & Telemetry
// ============================================================================

size_t get_s4_daily_verify_table(const S4DailyVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kS4DailyVerifyTable;
    return _countof(kS4DailyVerifyTable);
}

S4DailyStatsSnapshot get_opt_s4_daily_stats() {
    S4DailyStatsSnapshot s{};
    s.enabled        = g_s4d.enabled;
    s.installed      = g_s4d.installed;
    s.hooks_ok       = g_s4d.hooks_ok;
    s.hooks_failed   = g_s4d.hooks_failed;
    s.worker_threads = g_s4d.pool.total_threads();
    s.has_avx2       = g_s4d.has_avx2;
    s.verify_enabled = g_s4d.verify_enabled;

    uint32_t n = g_tls_stats_count.load(std::memory_order_relaxed);
    if (n > kMaxStatThreads) n = static_cast<uint32_t>(kMaxStatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        const auto& t = g_tls_stats_slots[i];
        s.anyrel_calls             += t.anyrel_calls;
        s.anyrel_parallel          += t.anyrel_parallel;
        s.anyrel_inline            += t.anyrel_inline;
        s.anyrel_rels_eval         += t.anyrel_rels_eval;
        s.anyrel_early_hits        += t.anyrel_early_hits;

        s.modnode_calls            += t.modnode_calls;
        s.modnode_empty_tls_skips  += t.modnode_empty_tls_skips;
        s.modnode_empty_main_skips += t.modnode_empty_main_skips;
        s.modnode_nodes_collected  += t.modnode_nodes_collected;

        s.sensor_pass_batches      += t.sensor_pass_batches;
        s.sys_blocks_cache_hits    += t.sys_blocks_cache_hits;
        s.sys_blocks_cache_misses  += t.sys_blocks_cache_misses;
        s.cansee_calls             += t.cansee_calls;
        s.cansee_noncloak_fast     += t.cansee_noncloak_fast;
        s.cansee_cloak_slow        += t.cansee_cloak_slow;
        s.explored_o1_hits         += t.explored_o1_hits;
        s.explored_fallback        += t.explored_fallback;

        s.fleet_origin_fast_skips  += t.fleet_origin_fast_skips;
        s.fleet_origin_slow_checks += t.fleet_origin_slow_checks;
        s.timed_mod_loops          += t.timed_mod_loops;
        s.timed_mod_fast_skips     += t.timed_mod_fast_skips;
        s.timed_mod_eval_calls     += t.timed_mod_eval_calls;

        s.sector_country_passes    += t.sector_country_passes;
        s.sector_find_calls        += t.sector_find_calls;
        s.sector_cache_rejects     += t.sector_cache_rejects;
        s.sector_cache_fallbacks   += t.sector_cache_fallbacks;
        s.sector_cache_builds      += t.sector_cache_builds;
        s.sector_cache_invalidates += t.sector_cache_invalidates;

        s.ship_regen_calls         += t.ship_regen_calls;
        s.ship_regen_fast          += t.ship_regen_fast;
        s.ship_regen_fallback      += t.ship_regen_fallback;

        s.verify_checks            += t.verify_checks;
        s.verify_mismatches        += t.verify_mismatches;
    }
    return s;
}

OptModuleResult init_opt_s4_daily(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s4_daily";

    const bool master = mts_env_bool(L"MTS_OPT_S4_DAILY", false);
    if (!master) {
        g_s4d.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S4_DAILY=0)");
        return res;
    }

    g_s4d.enabled          = true;
    g_s4d.exe_base         = ctx.exe_base;
    g_s4d.log_fn           = ctx.log_fn;
    g_s4d.has_avx2         = s4_daily_cpu_supports_avx2();
    g_s4d.verify_enabled   = mts_env_bool(L"MTS_S4_DAILY_VERIFY", false);

    g_s4d.enable_anyrel    = mts_env_bool(L"MTS_OPT_S4_DAILY_ANYREL",    true);
    g_s4d.enable_modnode   = mts_env_bool(L"MTS_OPT_S4_DAILY_MODNODE",   true);
    g_s4d.enable_sensor    = mts_env_bool(L"MTS_OPT_S4_DAILY_SENSOR",    true);
    g_s4d.enable_fleet     = mts_env_bool(L"MTS_OPT_S4_DAILY_FLEET",     true);
    g_s4d.enable_sector    = mts_env_bool(L"MTS_OPT_S4_DAILY_SECTOR",    true);
    g_s4d.enable_shipregen = mts_env_bool(L"MTS_OPT_S4_DAILY_SHIPREGEN", true);

    // Worker pool sizing: CCD0-pinned, default min(phys/ccd0, 8)
    int req_threads = mts_env_int(L"MTS_OPT_S4_DAILY_THREADS", 0);
    uint32_t pool_threads = 0;
    uint64_t pool_mask    = 0;
    if (ctx.is_asymmetric_vcache && ctx.vcache_ccd_mask != 0) {
        pool_mask = ctx.vcache_ccd_mask;
        const uint32_t ccd0_lp = count_bits64(ctx.vcache_ccd_mask);
        pool_threads = (ccd0_lp > 8u) ? 8u : (ccd0_lp > 0u ? ccd0_lp : 4u);
    } else {
        const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
        pool_threads = (phys > 8u) ? 8u : phys;
    }
    pool_threads = mts_cap_helper_pool_threads(pool_threads);
    if (req_threads > 0) {
        pool_threads = static_cast<uint32_t>(req_threads > 16 ? 16 : req_threads);
    }
    g_s4d.pool.configure(pool_threads, pool_mask, ctx.is_amd_cpu);

    // Resolve audited internal game helper addresses
    const uintptr_t base = ctx.exe_base;
    g_s4d.fn_scope_country  = reinterpret_cast<ScopeGetCountryFn>(base + s4_daily_rva::kScopeGetCountry);
    g_s4d.fn_fill_rels      = reinterpret_cast<FillRelHandlesFn>(base + s4_daily_rva::kFillRelationsHandles);
    g_s4d.fn_scope_copy     = reinterpret_cast<ScopeCopyTargetsFn>(base + s4_daily_rva::kScopeCopyTargets);
    g_s4d.fn_scope_valid_c  = reinterpret_cast<ScopeValidateCountryFn>(base + s4_daily_rva::kScopeValidateCountry);
    g_s4d.fn_scope_vec_dtor = reinterpret_cast<ScopeVecDestroyFn>(base + s4_daily_rva::kScopeVecDestroy);
    g_s4d.fn_scope_empty    = reinterpret_cast<ScopeGetEmptyDataFn>(base + s4_daily_rva::kScopeGetEmptyData);
    g_s4d.fn_scope_map_clr  = reinterpret_cast<ScopeMapClearFn>(base + s4_daily_rva::kScopeMapClear);
    g_s4d.fn_crt_free       = reinterpret_cast<CrtFreeFn>(base + s4_daily_rva::kCrtFree);
    g_s4d.fn_mod_dirty_ins  = reinterpret_cast<ModDirtySetInsertFn>(base + s4_daily_rva::kModDirtySetInsert);
    g_s4d.fn_rel_flags      = reinterpret_cast<CountryRelFlagsFn>(base + s4_daily_rva::kCountryRelFlags);
    g_s4d.fn_cansee_sys     = reinterpret_cast<CountryCanSeeSysFn>(base + s4_daily_rva::kCountryCanSeeFleetSys);
    g_s4d.fn_get_sys_vis    = reinterpret_cast<CountryGetSysVisFn>(base + s4_daily_rva::kCountryGetSysVis);
    g_s4d.fn_fleet_sys_h    = reinterpret_cast<FleetGetSysHandleFn>(base + s4_daily_rva::kFleetGetSystemHandle);
    g_s4d.fn_cloak_det      = reinterpret_cast<CountryCloakDetFn>(base + s4_daily_rva::kCountryGetCloakDetect);
    g_s4d.fn_fleet_cloaked  = reinterpret_cast<FleetIsCloakedDetFn>(base + s4_daily_rva::kFleetIsCloakedWithDetect);
    g_s4d.fn_fleet_special  = reinterpret_cast<FleetHasSpecialShipFn>(base + s4_daily_rva::kFleetHasSpecialShip);
    g_s4d.fn_origin_valid   = reinterpret_cast<OriginIsValidFn>(base + s4_daily_rva::kOriginIsValid);
    g_s4d.fn_timed_eval     = reinterpret_cast<TimedModEvalTrigFn>(base + s4_daily_rva::kTimedModEvalTrigger);
    g_s4d.fn_timed_push     = reinterpret_cast<TimedModPushPendFn>(base + s4_daily_rva::kTimedModPushPending);
    g_s4d.fn_timed_erase    = reinterpret_cast<TimedModSwapEraseFn>(base + s4_daily_rva::kTimedModSwapErase);
    g_s4d.fn_planet_coord   = reinterpret_cast<PlanetGetCoordObjFn>(base + s4_daily_rva::kPlanetGetCoordObj);
    g_s4d.fn_map_ship_mod   = reinterpret_cast<MapShipSizeModIdFn>(base + s4_daily_rva::kMapShipSizeModId);
    g_s4d.fn_regen_combine  = reinterpret_cast<ShipRegenCombineFn>(base + s4_daily_rva::kShipRegenCombineHelper);

    g_s4d.hooks_ok     = 0u;
    g_s4d.hooks_failed = 0u;
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_detour_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const auto& e = kS4DailyVerifyTable[idx];
        if (mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.len)) {
            ++g_s4d.hooks_ok;
            return true;
        }
        ++g_s4d.hooks_failed;
        return false;
    };

    // S4D1: Parallel any_relation
    if (g_s4d.enable_anyrel) {
        install_detour_idx(0, reinterpret_cast<void*>(&detour_any_relation_trigger),
                           reinterpret_cast<void**>(&g_s4d.orig_anyrel));
    }

    // S4D2: CModifierNodeManager::CollectDirtyNodesForType
    if (g_s4d.enable_modnode) {
        install_detour_idx(1, reinterpret_cast<void*>(&detour_modnode_collect_dirty),
                           reinterpret_cast<void**>(&g_s4d.orig_modnode));
    }

    // S4D3: Sensor & Visibility Pipeline (5 sites: 4 detours + 1 mid-fn patch)
    if (g_s4d.enable_sensor) {
        install_detour_idx(2, reinterpret_cast<void*>(&detour_sensor_pass_wrapper),
                           reinterpret_cast<void**>(&g_s4d.orig_sensor_wrap));
        install_detour_idx(3, reinterpret_cast<void*>(&detour_sys_blocks_sensors),
                           reinterpret_cast<void**>(&g_s4d.orig_sys_blocks));
        install_detour_idx(4, reinterpret_cast<void*>(&detour_country_can_see_fleet),
                           reinterpret_cast<void**>(&g_s4d.orig_cansee_fleet));
        const bool ok_outer = install_detour_idx(5, reinterpret_cast<void*>(&detour_sensor_vis_outer),
                                                 reinterpret_cast<void**>(&g_s4d.orig_sensor_vis));
        if (ok_outer) {
            if (install_s4d3e_explored_patch(base)) {
                ++g_s4d.hooks_ok;
            } else {
                ++g_s4d.hooks_failed;
            }
        }
    }

    // S4D4: Fleet Origin Reorder (mid-fn patch) + TimedMod Fast-Reject
    if (g_s4d.enable_fleet) {
        if (install_s4d4a_fleet_origin_patch(base)) {
            ++g_s4d.hooks_ok;
        } else {
            ++g_s4d.hooks_failed;
        }
        install_detour_idx(8, reinterpret_cast<void*>(&detour_timed_mod_loop),
                           reinterpret_cast<void**>(&g_s4d.orig_timed_mod));
    }

    // S4D5: Sector Multi-Destination BFS Cache
    if (g_s4d.enable_sector) {
        const bool ok_upd  = install_detour_idx(9, reinterpret_cast<void*>(&detour_sector_update_country),
                                                reinterpret_cast<void**>(&g_s4d.orig_sector_upd));
        const bool ok_find = install_detour_idx(10, reinterpret_cast<void*>(&detour_sector_find_best),
                                                reinterpret_cast<void**>(&g_s4d.orig_sector_find));
        if (!(ok_upd && ok_find)) {
            g_s4d.enable_sector = false;
        }
    }

    // S4D6: Ship CalcRegenStats Single-Pass Multi-ID AVX2
    if (g_s4d.enable_shipregen) {
        install_detour_idx(11, reinterpret_cast<void*>(&detour_ship_calc_regen_stats),
                           reinterpret_cast<void**>(&g_s4d.orig_ship_regen));
    }

    if (g_s4d.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s4d.orig_anyrel       = nullptr;
        g_s4d.orig_modnode      = nullptr;
        g_s4d.orig_sensor_wrap  = nullptr;
        g_s4d.orig_sys_blocks   = nullptr;
        g_s4d.orig_cansee_fleet = nullptr;
        g_s4d.orig_sensor_vis   = nullptr;
        g_s4d.orig_timed_mod    = nullptr;
        g_s4d.orig_sector_upd   = nullptr;
        g_s4d.orig_sector_find  = nullptr;
        g_s4d.orig_ship_regen   = nullptr;
        g_s4d.enable_anyrel     = false;
        g_s4d.enable_modnode    = false;
        g_s4d.enable_sensor     = false;
        g_s4d.enable_fleet      = false;
        g_s4d.enable_sector     = false;
        g_s4d.enable_shipregen  = false;
        g_s4d.hooks_ok          = 0u;
    }

    g_s4d.installed  = (g_s4d.hooks_ok > 0u && g_s4d.hooks_failed == 0u);
    res.enabled      = true;
    res.installed    = g_s4d.installed;
    res.hooks_ok     = g_s4d.hooks_ok;
    res.hooks_failed = g_s4d.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "S4D1=%d S4D2=%d S4D3=%d S4D4=%d S4D5=%d S4D6=%d(avx2=%d) thr=%u ver=%d",
        g_s4d.enable_anyrel    ? 1 : 0,
        g_s4d.enable_modnode   ? 1 : 0,
        g_s4d.enable_sensor    ? 1 : 0,
        g_s4d.enable_fleet     ? 1 : 0,
        g_s4d.enable_sector    ? 1 : 0,
        g_s4d.enable_shipregen ? 1 : 0,
        g_s4d.has_avx2         ? 1 : 0,
        g_s4d.pool.total_threads(),
        g_s4d.verify_enabled   ? 1 : 0);
    return res;
}

void shutdown_opt_s4_daily(bool process_terminating) {
    if (!g_s4d.enabled) return;
    g_s4d.sys_blocks_cache_active.store(false, std::memory_order_release);
    g_s4d.pool.shutdown(process_terminating);
    if (!process_terminating) {
        delete[] g_s4d.sys_blocks_states;
        g_s4d.sys_blocks_states = nullptr;
        g_s4d.sys_blocks_cap    = 0;
    }
}

void append_opt_s4_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    const S4DailyStatsSnapshot s = get_opt_s4_daily_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"has_avx2\": %s, "
        "\"verify_enabled\": %s, "
        "\"anyrel_calls\": %llu, "
        "\"anyrel_parallel\": %llu, "
        "\"anyrel_inline\": %llu, "
        "\"anyrel_rels_eval\": %llu, "
        "\"anyrel_early_hits\": %llu, "
        "\"modnode_calls\": %llu, "
        "\"modnode_empty_tls_skips\": %llu, "
        "\"modnode_empty_main_skips\": %llu, "
        "\"modnode_nodes_collected\": %llu, "
        "\"sensor_pass_batches\": %llu, "
        "\"sys_blocks_cache_hits\": %llu, "
        "\"sys_blocks_cache_misses\": %llu, "
        "\"cansee_calls\": %llu, "
        "\"cansee_noncloak_fast\": %llu, "
        "\"cansee_cloak_slow\": %llu, "
        "\"explored_o1_hits\": %llu, "
        "\"explored_fallback\": %llu, "
        "\"fleet_origin_fast_skips\": %llu, "
        "\"fleet_origin_slow_checks\": %llu, "
        "\"timed_mod_loops\": %llu, "
        "\"timed_mod_fast_skips\": %llu, "
        "\"timed_mod_eval_calls\": %llu, "
        "\"sector_country_passes\": %llu, "
        "\"sector_find_calls\": %llu, "
        "\"sector_cache_rejects\": %llu, "
        "\"sector_cache_fallbacks\": %llu, "
        "\"sector_cache_builds\": %llu, "
        "\"sector_cache_invalidates\": %llu, "
        "\"ship_regen_calls\": %llu, "
        "\"ship_regen_fast\": %llu, "
        "\"ship_regen_fallback\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.has_avx2 ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        static_cast<unsigned long long>(s.anyrel_calls),
        static_cast<unsigned long long>(s.anyrel_parallel),
        static_cast<unsigned long long>(s.anyrel_inline),
        static_cast<unsigned long long>(s.anyrel_rels_eval),
        static_cast<unsigned long long>(s.anyrel_early_hits),
        static_cast<unsigned long long>(s.modnode_calls),
        static_cast<unsigned long long>(s.modnode_empty_tls_skips),
        static_cast<unsigned long long>(s.modnode_empty_main_skips),
        static_cast<unsigned long long>(s.modnode_nodes_collected),
        static_cast<unsigned long long>(s.sensor_pass_batches),
        static_cast<unsigned long long>(s.sys_blocks_cache_hits),
        static_cast<unsigned long long>(s.sys_blocks_cache_misses),
        static_cast<unsigned long long>(s.cansee_calls),
        static_cast<unsigned long long>(s.cansee_noncloak_fast),
        static_cast<unsigned long long>(s.cansee_cloak_slow),
        static_cast<unsigned long long>(s.explored_o1_hits),
        static_cast<unsigned long long>(s.explored_fallback),
        static_cast<unsigned long long>(s.fleet_origin_fast_skips),
        static_cast<unsigned long long>(s.fleet_origin_slow_checks),
        static_cast<unsigned long long>(s.timed_mod_loops),
        static_cast<unsigned long long>(s.timed_mod_fast_skips),
        static_cast<unsigned long long>(s.timed_mod_eval_calls),
        static_cast<unsigned long long>(s.sector_country_passes),
        static_cast<unsigned long long>(s.sector_find_calls),
        static_cast<unsigned long long>(s.sector_cache_rejects),
        static_cast<unsigned long long>(s.sector_cache_fallbacks),
        static_cast<unsigned long long>(s.sector_cache_builds),
        static_cast<unsigned long long>(s.sector_cache_invalidates),
        static_cast<unsigned long long>(s.ship_regen_calls),
        static_cast<unsigned long long>(s.ship_regen_fast),
        static_cast<unsigned long long>(s.ship_regen_fallback),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
