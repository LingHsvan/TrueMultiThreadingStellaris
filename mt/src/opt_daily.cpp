#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_daily.h"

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
// Audited Hook Specification Table (10 clean RVAs, 0 collisions w/ existing 52)
// ============================================================================
// Every single RVA verified against D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// v4.6.2 (9281): pdata=True, clean 5-byte stolen prologue, zero short branches/rets.
constexpr DailyHookSpec kDailyHookSpecs[] = {
    { "SectorHopBFS_AllowUnassigned", 0x00a5be60u, {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "SectorHopBFS_StrictSector",    0x00a5b4c0u, {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "ShipDailyPForPreHook",         0x0034b040u, {0x48,0x89,0x5c,0x24,0x18,0x44,0x89,0x4c,0x24,0x20,0x89,0x54}, 12 },
    { "ShipDailyRecalcStats",         0x00dd9060u, {0x48,0x89,0x4c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "ShipDailyPostLoopFlush",       0x00345760u, {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b}, 12 },
    { "ShipModDualLookup",            0x00e49a80u, {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89}, 12 },
    { "ModifierValueLookup",          0x002d4bc0u, {0x48,0x89,0x5c,0x24,0x08,0x33,0xc0,0x4c,0x8b,0xda,0x8b,0x51}, 12 },
    { "ShipCanRegenHull",             0x00dd3c80u, {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48}, 12 },
    { "CountrySystemAccessCache",     0x00823bc0u, {0x40,0x53,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "CountryFocusDailyUpdate",      0x00a7c560u, {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x48,0x89}, 12 },
};

static_assert(kDailyHookSpecs[0].rva == daily_rva::kSectorHopAllowUnassigned, "D1a RVA mismatch");
static_assert(kDailyHookSpecs[1].rva == daily_rva::kSectorHopStrictSector,    "D1b RVA mismatch");
static_assert(kDailyHookSpecs[2].rva == daily_rva::kShipDailyPForPreHook,     "D2a RVA mismatch");
static_assert(kDailyHookSpecs[3].rva == daily_rva::kShipRecalcStats,          "D2b RVA mismatch");
static_assert(kDailyHookSpecs[4].rva == daily_rva::kShipDailyPostLoopFlush,   "D2c RVA mismatch");
static_assert(kDailyHookSpecs[5].rva == daily_rva::kShipModDualLookup,        "D3a RVA mismatch");
static_assert(kDailyHookSpecs[6].rva == daily_rva::kModifierValueLookup,      "D3b RVA mismatch");
static_assert(kDailyHookSpecs[7].rva == daily_rva::kShipCanRegenHull,         "D3c RVA mismatch");
static_assert(kDailyHookSpecs[8].rva == daily_rva::kCountrySystemAccessCache, "D4 RVA mismatch");
static_assert(kDailyHookSpecs[9].rva == daily_rva::kCountryFocusDailyUpdate,  "D5 RVA mismatch");

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using SectorHopFn          = uint16_t (__fastcall*)(void* src, void* dst, uint16_t* out_err,
                                                    const uint32_t* p_country_id, void* const* pp_sector,
                                                    const uint16_t* p_max_jumps);
using ShipPForPreFn        = void (__fastcall*)(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val);
using ShipRecalcStatsFn    = void (__fastcall*)(void* ship, uint8_t autogen_design);
using ShipPostLoopFlushFn  = void (__fastcall*)(void* arr);
using ShipModDualLookupFn  = int64_t* (__fastcall*)(void* ship_size, int64_t* out_val, const void* mod, int32_t mod_id);
using ModValueLookupFn     = int64_t* (__fastcall*)(const void* mod, int64_t* out_val, int32_t mod_id);
using ShipCanRegenHullFn   = uint8_t (__fastcall*)(void* ship);
using CountrySysAccessFn   = void (__fastcall*)(void* country);
using CountryFocusDailyFn  = void (__fastcall*)(void* focus_mgr);

using MapShipSizeModIdFn   = int32_t (__fastcall*)(void* ship_size, int32_t mod_id);
using ReserveUint16ArrFn   = void (__fastcall*)(void* arr, int32_t new_cap);
using CountryGetSysVisFn   = uint8_t (__fastcall*)(void* country, void* sys);
using CountryCloakDetFn    = int32_t (__fastcall*)(void* cloak_mgr, uint32_t sys_handle);
using FleetIsCloakedToFn   = uint8_t (__fastcall*)(void* fleet, void* country);
using CountryIsHostileFn   = uint8_t (__fastcall*)(void* country_a, void* country_b);
using CountryCheckAllyFn   = uint8_t (__fastcall*)(void* country_a, void* country_b);
using CountryGetRelTypeFn  = int32_t (__fastcall*)(void* country_a, void* country_b);
using GalObjGetOwnerFn     = void* (__fastcall*)(void* sys);
using CountryGetIntelFn    = void* (__fastcall*)(void* country, void* sys);
using CountryHasAccessFn   = uint8_t (__fastcall*)(void* country, int32_t access_type, void* owner, void* out_reason);
using GalObjIsValidFn      = uint8_t (__fastcall*)(void* sys);
using FleetIsValidFn       = uint8_t (__fastcall*)(void* fleet_iface);
using TriggerEvalFn        = uint8_t (__fastcall*)(void* trigger, void* scope);
using ScopeVecDestroyFn    = void (__fastcall*)(void* vec);
using ScopeGetEmptyDataFn  = void* (__fastcall*)();
using ScopeMapClearFn      = void (__fastcall*)(void* map);
using CrtFreeFn            = void (__fastcall*)(void* ptr);
using VirtualDeleteFn      = void (__fastcall*)(void* obj, uint32_t flags);

// Exact 16-byte NativeOpinionCache read by 0x01b1b7c0 (opinion_level trigger) via PE TLS+0x10628
struct NativeOpinionCache {
    uint32_t dim;
    uint32_t pad;
    int32_t* matrix;
};
static_assert(sizeof(NativeOpinionCache) == 16, "NativeOpinionCache must be 16 bytes");

// Exact CPdxArray<uint16_t> layout at [CCountry + 0x1f8]
struct PdxUint16ArrayRaw {
    void*     vtable;
    uint16_t* data;
    int32_t   capacity;
    int32_t   size;
};
static_assert(sizeof(PdxUint16ArrayRaw) == 24, "CPdxArray<uint16_t> must be 24 bytes");

// ============================================================================
// Lightweight Persistent CreateThread Worker Pool (PE TLS Initialized)
// ============================================================================
// Lazily spawned ONLY when D2 or D5 runs; parks on SleepConditionVariableSRW
// with 0% CPU when idle; brief user-mode PAUSE spin between consecutive tasks
// within the same DailyUpdate for sub-microsecond wakeup latency.
// Main thread participates as worker 0 so zero thread is wasted.
class DailyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 16u ? 16u : total_threads);
        affinity_mask_ = affinity_mask;
        is_amd_        = is_amd;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{this, i + 1u};
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 0, &DailyWorkerPool::thread_proc, arg, 0, nullptr);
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

    // Synchronously dispatch `fn(ctx, worker_idx, active_workers)` across up to `max_workers`
    // threads (main thread runs index 0; background workers run 1..active-1).
    void run_parallel(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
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

        // Publish job: ALWAYS wait for ALL (active_total_ - 1) workers to observe gen_
        // so a preempted idle worker from a smaller-n dispatch can never race into the next gen!
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg_all, std::memory_order_release);

        // Bump generation and wake sleeping workers
        {
            AcquireSRWLockExclusive(&lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
                WakeAllConditionVariable(&cv_);
            }
            ReleaseSRWLockExclusive(&lock_);
        }

        // Main thread executes slice 0
        fn(ctx, 0u, n);

        // Wait for background workers to complete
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
        if (process_terminating) {
            // Never wait on threads inside DllMain(DLL_PROCESS_DETACH) during ExitProcess.
            return;
        }
        std::vector<HANDLE> to_join;
        {
            AcquireSRWLockExclusive(&lock_);
            stopping_ = true;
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
        DailyWorkerPool* pool;
        uint32_t         idx;
    };

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* arg = static_cast<WorkerArg*>(param);
        DailyWorkerPool* const pool = arg->pool;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen_gen = 0;
        const uint32_t idle_spin_limit = pool->is_amd_ ? 2400u : 1200u;

        for (;;) {
            // Brief spin to catch back-to-back dispatches (e.g. D5 across countries) with <1 us latency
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
                while ((cur_gen = pool->gen_.load(std::memory_order_acquire)) == seen_gen && !pool->stopping_) {
                    SleepConditionVariableSRW(&pool->cv_, &pool->lock_, INFINITE, 0);
                }
                pool->sleeping_count_.fetch_sub(1u, std::memory_order_acq_rel);
                const bool stop_now = pool->stopping_;
                ReleaseSRWLockExclusive(&pool->lock_);
                if (stop_now) break;
            }

            if (pool->stopping_) break;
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
    bool                  stopping_        = false;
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
struct DailyState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      enable_sector    = false;
    bool      enable_ship      = false;
    bool      enable_modavx2   = false;
    bool      enable_access    = false;
    bool      enable_focus     = false;
    bool      has_avx2         = false;
    bool      verify_enabled   = false;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;
    uintptr_t exe_base         = 0;
    MtLogFn   log_fn           = nullptr;

    DailyWorkerPool pool;

    // Original trampolines for the 10 hooks
    SectorHopFn         orig_sector_allow     = nullptr;
    SectorHopFn         orig_sector_strict    = nullptr;
    ShipPForPreFn       orig_ship_pfor_pre    = nullptr;
    ShipRecalcStatsFn   orig_ship_recalc      = nullptr;
    ShipPostLoopFlushFn orig_ship_post_flush  = nullptr;
    ShipModDualLookupFn orig_mod_dual         = nullptr;
    ModValueLookupFn    orig_mod_single       = nullptr;
    ShipCanRegenHullFn  orig_ship_can_regen   = nullptr;
    CountrySysAccessFn  orig_country_access   = nullptr;
    CountryFocusDailyFn orig_focus_daily      = nullptr;

    // Resolved internal game helpers
    MapShipSizeModIdFn  fn_map_ship_mod       = nullptr;
    ReserveUint16ArrFn  fn_reserve_u16        = nullptr;
    CountryGetSysVisFn  fn_country_vis        = nullptr;
    CountryCloakDetFn   fn_country_cloak_det  = nullptr;
    FleetIsCloakedToFn  fn_fleet_cloaked      = nullptr;
    CountryIsHostileFn  fn_country_hostile    = nullptr;
    CountryCheckAllyFn  fn_country_ally       = nullptr;
    CountryGetRelTypeFn fn_country_rel_type   = nullptr;
    GalObjGetOwnerFn    fn_galobj_owner       = nullptr;
    CountryGetIntelFn   fn_country_intel      = nullptr;
    CountryHasAccessFn  fn_country_has_access = nullptr;
    ScopeVecDestroyFn   fn_scope_vec_dtor     = nullptr;
    ScopeGetEmptyDataFn fn_scope_empty_data   = nullptr;
    ScopeMapClearFn     fn_scope_map_clear    = nullptr;
    CrtFreeFn           fn_crt_free           = nullptr;

    // D2 Ship batch state (accessed exclusively on main thread during DailyUpdate)
    // Stores uint32_t handles (not raw CShip* pointers) and re-resolves safely at flush to prevent UAF!
    bool                  ship_defer_active = false;
    DWORD                 ship_defer_tid    = 0;
    std::vector<uint32_t> deferred_ship_handles;
    std::vector<void*>    resolved_ships;

    // Shadow-verify counters (cold: only touched when MTS_DAILY_VERIFY=1)
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<uint32_t> verify_logs_emitted{0};
};

static DailyState g_daily{};

// ============================================================================
// Zero-Contention Cache-Line-Padded Per-Thread Telemetry Counters
// ============================================================================
// Avoids ~1.02B/yr cross-core LOCK XADD false-sharing stalls on Zen L3 / IF
// across D3 (mod_dual/mod_single/hull_regen), D1 (sector), D2 (ship), D4, D5.
constexpr uint32_t kMaxDailyStatSlots = 128u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) DailyThreadStats {
    uint64_t mod_dual_calls           = 0;
    uint64_t mod_single_calls         = 0;
    uint64_t hull_regen_calls         = 0;
    uint64_t hull_regen_early_false   = 0;
    uint64_t sector_calls             = 0;
    uint64_t sector_self_hits         = 0;
    uint64_t sector_pred_rejects      = 0;
    uint64_t sector_hop_lb_rejects    = 0;
    uint64_t sector_bfs_runs          = 0;
    uint64_t sector_bfs_nodes_visited = 0;
    uint64_t ship_batches             = 0;
    uint64_t ship_deferred            = 0;
    uint64_t ship_inline_repairing    = 0;
    uint64_t ship_parallel_us         = 0;
    uint64_t access_calls             = 0;
    uint64_t access_owner_cache_hits  = 0;
    uint64_t access_owner_cache_miss  = 0;
    uint64_t focus_calls              = 0;
    uint64_t focus_parallel_fast      = 0;
    uint64_t focus_fallback_finished  = 0;
    uint64_t focus_cards_evaluated    = 0;
    uint64_t _pad[3]                  = {}; // 24 * 8 = 192B (3 exact 64B cache lines)
};
#pragma warning(pop)
static_assert(sizeof(DailyThreadStats) == 192, "DailyThreadStats must span exact 64B cache lines");

static DailyThreadStats      g_daily_thread_stats[kMaxDailyStatSlots] = {};
static std::atomic<uint32_t> g_daily_stat_slot_count{0};
static thread_local DailyThreadStats* tl_daily_stats = nullptr;

static __forceinline DailyThreadStats* get_daily_thread_stats() noexcept {
    DailyThreadStats* s = tl_daily_stats;
    if (s == nullptr) {
        const uint32_t idx = g_daily_stat_slot_count.fetch_add(1u, std::memory_order_relaxed) & (kMaxDailyStatSlots - 1u);
        s = &g_daily_thread_stats[idx];
        tl_daily_stats = s;
    }
    return s;
}

inline void daily_logf(const char* fmt, ...) {
    if (!g_daily.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_daily.log_fn("%s", buf);
}

inline uint64_t qpc_now() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

inline uint64_t qpc_freq() noexcept {
    static const uint64_t f = []() -> uint64_t {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        return li.QuadPart > 0 ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
    }();
    return f;
}

// ============================================================================
// Exact Stellaris CEntityPool Lookup Helpers
// ============================================================================
template <size_t HandleOffset>
inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + daily_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + daily_rva::kPoolSlotsOff);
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

inline uint8_t* read_global_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<uint8_t* const*>(g_daily.exe_base + rva);
}

inline void* read_global_voidp(uint32_t rva) noexcept {
    return *reinterpret_cast<void* const*>(g_daily.exe_base + rva);
}

inline uint32_t count_bits64(uint64_t v) noexcept {
    uint32_t c = 0;
    while (v) {
        v &= (v - 1u);
        ++c;
    }
    return c;
}

// ============================================================================
// D1: Sector Hop-Distance O(1) Reject + Generation-Stamped BFS
// ============================================================================
struct SectorBfsTlsScratch {
    std::vector<uint32_t> visit_gen;
    uint32_t              cur_gen = 0;

    struct QueueItem {
        const void* sys;
        uint16_t    dist;
    };
    std::vector<QueueItem> queue;

    void prepare(int32_t num_systems) {
        const size_t need = static_cast<size_t>(num_systems);
        if (visit_gen.size() < need) {
            visit_gen.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(visit_gen.begin(), visit_gen.end(), 0u);
                cur_gen = 1u;
            }
        }
        queue.clear();
        if (queue.capacity() < 256u) {
            queue.reserve(256u);
        }
    }
};

thread_local SectorBfsTlsScratch t_sector_bfs;

inline bool system_passes_sector_pred(
    const uint8_t* sys,
    uint32_t       country_id,
    uint32_t       allowed_sector_id,
    bool           allow_unassigned) noexcept
{
    const uint32_t owner = *reinterpret_cast<const uint32_t*>(sys + daily_rva::kGalObjOwnerHandleOff);
    if (owner != country_id) return false;
    const uint32_t sec = *reinterpret_cast<const uint32_t*>(sys + daily_rva::kGalObjSectorOff);
    if (sec == allowed_sector_id) return true;
    return allow_unassigned && (sec == 0xFFFFFFFFu);
}

template <bool AllowUnassigned>
uint16_t __fastcall detour_sector_hop(
    void*           src,
    void*           dst,
    uint16_t*       out_err,
    const uint32_t* p_country_id,
    void* const*    pp_sector,
    const uint16_t* p_max_jumps)
{
    DailyThreadStats* const ts = get_daily_thread_stats();
    ++ts->sector_calls;

    const uint8_t* gal_pool = read_global_ptr(daily_rva::kGalObjPoolPtr);
    const void*    null_gal = read_global_voidp(daily_rva::kNullGalObjPtr);
    if (!gal_pool || !src || !dst || !out_err || !p_country_id || !pp_sector || !p_max_jumps) {
        SectorHopFn orig = AllowUnassigned ? g_daily.orig_sector_allow : g_daily.orig_sector_strict;
        return orig(src, dst, out_err, p_country_id, pp_sector, p_max_jumps);
    }

    const int32_t max_id = *reinterpret_cast<const int32_t*>(gal_pool + daily_rva::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;
    // Vanilla uses signed int16_t node IDs (0..32767); fall back if ever exceeded.
    if (num_sys <= 0 || num_sys > 32767) {
        SectorHopFn orig = AllowUnassigned ? g_daily.orig_sector_allow : g_daily.orig_sector_strict;
        return orig(src, dst, out_err, p_country_id, pp_sector, p_max_jumps);
    }

    const void* sector_obj = *pp_sector;
    const uint32_t allowed_sector_id = sector_obj
        ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sector_obj) + 0x08u)
        : 0xFFFFFFFFu;
    const uint32_t country_id = *p_country_id;
    const uint16_t max_jumps  = *p_max_jumps;

    SectorBfsEnv env{};
    env.gal_pool             = gal_pool;
    env.null_gal             = null_gal;
    env.hop_values           = *reinterpret_cast<const uint16_t* const*>(g_daily.exe_base + daily_rva::kGlobalHopValuesPtr);
    env.hop_row_offsets      = *reinterpret_cast<const uint32_t* const*>(g_daily.exe_base + daily_rva::kGlobalHopRowOffPtr);
    env.hop_row_offsets_size = *reinterpret_cast<const int32_t*>(g_daily.exe_base + daily_rva::kGlobalHopRowOffSize);

    uint64_t s_self = 0, s_pred = 0, s_lb = 0, s_bfs = 0, s_nodes = 0;
    uint16_t out_err_fast = *out_err;
    const uint16_t fast_res = sector_hop_bfs_core(
        env, src, dst, &out_err_fast, country_id, allowed_sector_id, max_jumps, AllowUnassigned,
        &s_self, &s_pred, &s_lb, &s_bfs, &s_nodes);

    ts->sector_self_hits         += s_self;
    ts->sector_pred_rejects      += s_pred;
    ts->sector_hop_lb_rejects    += s_lb;
    ts->sector_bfs_runs          += s_bfs;
    ts->sector_bfs_nodes_visited += s_nodes;

    if (g_daily.verify_enabled) {
        uint16_t out_err_van = *out_err;
        SectorHopFn orig = AllowUnassigned ? g_daily.orig_sector_allow : g_daily.orig_sector_strict;
        const uint16_t van_res = orig(src, dst, &out_err_van, p_country_id, pp_sector, p_max_jumps);
        g_daily.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (fast_res != van_res || out_err_fast != out_err_van) {
            g_daily.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_daily.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                daily_logf("OPT_DAILY VERIFY MISMATCH [D1 %s]: fast=(%u,out=%u) van=(%u,out=%u) max_jumps=%u country=0x%x sec=0x%x",
                           AllowUnassigned ? "AllowUnassigned" : "Strict",
                           fast_res, out_err_fast, van_res, out_err_van, max_jumps, country_id, allowed_sector_id);
            }
        }
    }

    *out_err = out_err_fast;
    return fast_res;
}

// ============================================================================
// D2: Parallel CShip::RecalculateStats Batch (0x0034b040 -> 0x00dd9060 -> 0x00345760)
// ============================================================================
struct ShipBatchJobCtx {
    void* const*          ships;
    size_t                count;
    ShipRecalcStatsFn     orig_recalc;
    std::atomic<size_t>   next_idx{0};
};

void ship_recalc_worker_fn(void* raw_ctx, uint32_t /*worker_idx*/, uint32_t /*num_workers*/) {
    auto* ctx = static_cast<ShipBatchJobCtx*>(raw_ctx);
    constexpr size_t kChunk = 32u;
    void* const* const ships = ctx->ships;
    const size_t total = ctx->count;
    const ShipRecalcStatsFn fn = ctx->orig_recalc;

    for (;;) {
        const size_t start = ctx->next_idx.fetch_add(kChunk, std::memory_order_relaxed);
        if (start >= total) break;
        const size_t end = (start + kChunk < total) ? (start + kChunk) : total;
        for (size_t i = start; i < end; ++i) {
            if (i + 4u < end) {
                const char* pf = static_cast<const char*>(ships[i + 4u]);
                _mm_prefetch(pf + 0x40,   _MM_HINT_T0); // modifier node iface
                _mm_prefetch(pf + 0x518,  _MM_HINT_T0); // design/section iface
                _mm_prefetch(pf + 0xa58,  _MM_HINT_T0); // fleet handle & sections
                _mm_prefetch(pf + 0xfb8,  _MM_HINT_T0); // hull/shield/armor/regen stats
            }
            fn(ships[i], 0u);
        }
    }
}

void flush_deferred_ships() noexcept {
    g_daily.ship_defer_active = false;
    const size_t raw_n = g_daily.deferred_ship_handles.size();
    if (raw_n == 0u) return;

    // Re-resolve every deferred ship handle through CEntityPool<CShip> to skip any ship
    // destroyed/freed later during the serial 0x002fc400 CShip::DailyUpdate loop (prevents UAF @ 0x00bb4b5a!).
    const uint8_t* const ship_pool = read_global_ptr(daily_rva::kShipPoolPtr);
    void* const          null_ship = read_global_voidp(daily_rva::kNullShipPtr);
    g_daily.resolved_ships.clear();
    if (g_daily.resolved_ships.capacity() < raw_n) {
        g_daily.resolved_ships.reserve(raw_n);
    }
    using ShipIsValidFn = uint8_t (__fastcall*)(void*);
    for (size_t i = 0; i < raw_n; ++i) {
        void* const s = resolve_pool_obj<daily_rva::kShipHandleOff>(
            ship_pool, null_ship, g_daily.deferred_ship_handles[i]);
        if (s != nullptr && s != null_ship) {
            auto* const vtbl = *reinterpret_cast<void* const* const*>(s);
            if (vtbl != nullptr && reinterpret_cast<ShipIsValidFn>(vtbl[4])(s) != 0u) {
                g_daily.resolved_ships.push_back(s);
            }
        }
    }
    g_daily.deferred_ship_handles.clear();

    const size_t n = g_daily.resolved_ships.size();
    if (n == 0u) return;

    DailyThreadStats* const ts = get_daily_thread_stats();
    ++ts->ship_batches;
    ts->ship_deferred += n;

    const uint64_t t0 = qpc_now();
    if (n < 64u) {
        // Small batch: run inline with prefetching to avoid synchronization overhead
        void* const* const ships = g_daily.resolved_ships.data();
        for (size_t i = 0; i < n; ++i) {
            if (i + 4u < n) {
                _mm_prefetch(static_cast<const char*>(ships[i + 4u]) + 0x518, _MM_HINT_T0);
            }
            g_daily.orig_ship_recalc(ships[i], 0u);
        }
    } else {
        ShipBatchJobCtx job{};
        job.ships       = g_daily.resolved_ships.data();
        job.count       = n;
        job.orig_recalc = g_daily.orig_ship_recalc;
        const uint32_t want_workers = static_cast<uint32_t>((n + 31u) / 32u);
        g_daily.pool.run_parallel(&ship_recalc_worker_fn, &job, want_workers);
    }
    const uint64_t dt_us = (qpc_now() - t0) * 1000000ULL / qpc_freq();
    ts->ship_parallel_us += dt_us;
    g_daily.resolved_ships.clear();
}

void __fastcall detour_ship_pfor_pre(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val) {
    // Self-healing safety guard if a previous ship loop ever exited abnormally
    if (g_daily.ship_defer_active) {
        flush_deferred_ships();
    }

    // Run vanilla parallel ship pre-pass first
    g_daily.orig_ship_pfor_pre(ctx, edx_val, count, r9_val);

    // 0x0034b040 has exactly 1 caller (0x002fc3cc, immediately before the 0x002fc400 serial ship loop).
    // Open the defer window for CShip::DailyUpdate -> 0x00dd9060(ship, 0) calls.
    if (g_daily.enable_ship) {
        g_daily.deferred_ship_handles.clear();
        if (count > 0u && g_daily.deferred_ship_handles.capacity() < count) {
            g_daily.deferred_ship_handles.reserve(count);
        }
        g_daily.ship_defer_tid    = GetCurrentThreadId();
        g_daily.ship_defer_active = true;
    }
}

void __fastcall detour_ship_recalc(void* ship, uint8_t autogen_design) {
    if (g_daily.ship_defer_active && autogen_design == 0u &&
        GetCurrentThreadId() == g_daily.ship_defer_tid)
    {
        const uintptr_t ret_rva = reinterpret_cast<uintptr_t>(_ReturnAddress()) - g_daily.exe_base;
        if (ret_rva == daily_rva::kRetAddrShipDailyRecalc && ship != nullptr) {
            // Exact safety gate: if the ship's fleet has bit 18 set in [fleet+0x1268]
            // (repairing fleet, which queries fleet->GetHullRatio/GetArmorRatio across sibling ships
            // during CShip::DailyRegenImpl @ 0x00dbb985), run inline for 100% bit-exactness.
            const uint8_t* fleet_pool = read_global_ptr(daily_rva::kFleetPoolPtr);
            void*          null_fleet = read_global_voidp(daily_rva::kNullFleetPtr);
            const uint32_t fleet_h    = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(ship) + daily_rva::kShipFleetHandleOff);
            const uint8_t* fleet = static_cast<const uint8_t*>(
                resolve_pool_obj<daily_rva::kFleetHandleOff>(fleet_pool, null_fleet, fleet_h));
            const bool fleet_repairing = (fleet != nullptr) &&
                (((*reinterpret_cast<const uint32_t*>(fleet + daily_rva::kFleetFlagsOff)) & (1u << 18)) != 0u);
            if (!fleet_repairing) {
                const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(
                    static_cast<const uint8_t*>(ship) + daily_rva::kShipHandleOff);
                g_daily.deferred_ship_handles.push_back(ship_h);
                return;
            }
            ++get_daily_thread_stats()->ship_inline_repairing;
        }
    }
    g_daily.orig_ship_recalc(ship, autogen_design);
}

void __fastcall detour_ship_post_flush(void* arr) {
    mts_poll_periodic_maint();
    if (g_daily.ship_defer_active && GetCurrentThreadId() == g_daily.ship_defer_tid) {
        const uintptr_t ret_rva = reinterpret_cast<uintptr_t>(_ReturnAddress()) - g_daily.exe_base;
        if (ret_rva == daily_rva::kRetAddrShipLoopEnd) {
            flush_deferred_ships();
        }
    }
    g_daily.orig_ship_post_flush(arr);
}

// ============================================================================
// D3: AVX2 Dual-ID & Single-ID Modifier Scans + Hull-Regen Early-Out
// ============================================================================
inline int64_t clamp_mod_val(int64_t val, int32_t mod_id, const uint8_t* mod_defs_base) noexcept {
    if (mod_defs_base && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            mod_defs_base + static_cast<size_t>(mod_id) * daily_rva::kModDefStride + daily_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > daily_rva::kFixedPointOne) return daily_rva::kFixedPointOne;
        }
    }
    return val;
}

int64_t* __fastcall detour_mod_dual(void* ship_size, int64_t* out_val, const void* mod, int32_t mod_id) {
    ++get_daily_thread_stats()->mod_dual_calls;
    const auto* m = static_cast<const uint8_t*>(mod);
    const int32_t count = *reinterpret_cast<const int32_t*>(m + daily_rva::kModCountOff);

    int64_t fast_sum = 0;
    if (count > 0) {
        const int32_t id2 = g_daily.fn_map_ship_mod(ship_size, mod_id);
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(m + daily_rva::kModIdsPtrOff);
        const int64_t* vals = *reinterpret_cast<const int64_t* const*>(m + daily_rva::kModValsPtrOff);
        const uint8_t* defs = read_global_ptr(daily_rva::kModDefsTablePtr);
        fast_sum = mod_lookup_dual_avx2(ids, vals, count, mod_id, id2, defs, g_daily.has_avx2);
    }

    if (g_daily.verify_enabled) {
        int64_t van_val = 0;
        g_daily.orig_mod_dual(ship_size, &van_val, mod, mod_id);
        g_daily.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (van_val != fast_sum) {
            g_daily.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_daily.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                daily_logf("OPT_DAILY VERIFY MISMATCH [D3 dual]: fast=%lld van=%lld mod_id=%d count=%d",
                           static_cast<long long>(fast_sum), static_cast<long long>(van_val), mod_id, count);
            }
        }
    }

    *out_val = fast_sum;
    return out_val;
}

int64_t* __fastcall detour_mod_single(const void* mod, int64_t* out_val, int32_t mod_id) {
    ++get_daily_thread_stats()->mod_single_calls;
    const auto* m = static_cast<const uint8_t*>(mod);
    const int32_t count = *reinterpret_cast<const int32_t*>(m + daily_rva::kModCountOff);

    int64_t fast_val = 0;
    if (count > 0) {
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(m + daily_rva::kModIdsPtrOff);
        const int64_t* vals = *reinterpret_cast<const int64_t* const*>(m + daily_rva::kModValsPtrOff);
        const uint8_t* defs = read_global_ptr(daily_rva::kModDefsTablePtr);
        fast_val = mod_lookup_single_avx2(ids, vals, count, mod_id, defs, g_daily.has_avx2);
    }

    if (g_daily.verify_enabled) {
        int64_t van_val = 0;
        g_daily.orig_mod_single(mod, &van_val, mod_id);
        g_daily.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (van_val != fast_val) {
            g_daily.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_daily.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                daily_logf("OPT_DAILY VERIFY MISMATCH [D3 single]: fast=%lld van=%lld mod_id=%d count=%d",
                           static_cast<long long>(fast_val), static_cast<long long>(van_val), mod_id, count);
            }
        }
    }

    *out_val = fast_val;
    return out_val;
}

uint8_t __fastcall detour_ship_can_regen_hull(void* ship) {
    DailyThreadStats* const ts = get_daily_thread_stats();
    ++ts->hull_regen_calls;
    if (ship) {
        const auto* s = static_cast<const uint8_t*>(ship);
        const int64_t rate = *reinterpret_cast<const int64_t*>(s + daily_rva::kShipHullRegenOff);
        const int64_t maxh = *reinterpret_cast<const int64_t*>(s + daily_rva::kShipMaxHullOff);
        const int64_t curh = *reinterpret_cast<const int64_t*>(s + daily_rva::kShipCurHullOff);
        if (!ship_can_regen_hull_quick_check(rate, maxh, curh)) {
            ++ts->hull_regen_early_false;
            if (g_daily.verify_enabled) {
                const uint8_t van = g_daily.orig_ship_can_regen(ship);
                g_daily.verify_checks.fetch_add(1u, std::memory_order_relaxed);
                if (van != 0u) {
                    g_daily.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    if (g_daily.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        daily_logf("OPT_DAILY VERIFY MISMATCH [D3 hull_regen]: fast=0 van=%u rate=%lld max=%lld cur=%lld",
                                   van, static_cast<long long>(rate), static_cast<long long>(maxh), static_cast<long long>(curh));
                    }
                }
            }
            return 0u;
        }
    }
    return g_daily.orig_ship_can_regen(ship);
}

// ============================================================================
// D4: CCountry::UpdateSystemAccessCache (0x00823bc0) Memoization & Bitsets
// ============================================================================
// Per-call stack cache for owner -> 6-bit HasAccessTo mask (eliminates ~98% of
// 5.6M/day calls to 0x007ef7c0) + thread-local bitsets for [country+0x2c10] and [country+0xe0].
struct AccessOwnerCache {
    static constexpr size_t kCap  = 512u; // power of 2, handles up to 384+ distinct owners cleanly
    static constexpr size_t kMask = kCap - 1u;

    void*   keys[kCap];
    uint8_t masks[kCap];
    uint8_t used[kCap];

    void clear() noexcept {
        std::memset(used, 0, sizeof(used));
    }

    inline bool lookup(void* owner, uint8_t* out_mask) const noexcept {
        size_t slot = (reinterpret_cast<uintptr_t>(owner) * 11400714819323198485ULL) >> (64 - 9);
        for (size_t probe = 0; probe < 16u; ++probe) {
            const size_t idx = (slot + probe) & kMask;
            if (!used[idx]) return false;
            if (keys[idx] == owner) {
                *out_mask = masks[idx];
                return true;
            }
        }
        return false;
    }

    inline void insert(void* owner, uint8_t mask) noexcept {
        size_t slot = (reinterpret_cast<uintptr_t>(owner) * 11400714819323198485ULL) >> (64 - 9);
        for (size_t probe = 0; probe < 16u; ++probe) {
            const size_t idx = (slot + probe) & kMask;
            if (!used[idx] || keys[idx] == owner) {
                keys[idx]  = owner;
                masks[idx] = mask;
                used[idx]  = 1u;
                return;
            }
        }
    }
};

struct AccessTlsBitsets {
    std::vector<uint32_t> blocked_gen;
    std::vector<uint32_t> restricted_gen;
    uint32_t              cur_gen = 0;

    void prepare(int32_t dim) {
        const size_t need = static_cast<size_t>(dim > 0 ? dim : 1);
        if (blocked_gen.size() < need) {
            blocked_gen.assign(need, 0u);
            restricted_gen.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(blocked_gen.begin(), blocked_gen.end(), 0u);
                std::fill(restricted_gen.begin(), restricted_gen.end(), 0u);
                cur_gen = 1u;
            }
        }
    }
};

thread_local AccessTlsBitsets t_access_bits;

inline bool fleet_passes_hostile_filter(
    const uint8_t* fleet,
    void*          country,
    int32_t        cloak_detect) noexcept
{
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + daily_rva::kFleetShipCountOff);
    const int32_t disabled = *reinterpret_cast<const int32_t*>(fleet + daily_rva::kFleetDisabledCountOff);
    if (ship_cnt != 0) {
        const int32_t alive = ship_cnt - disabled;
        const int32_t mia   = *reinterpret_cast<const int32_t*>(fleet + daily_rva::kFleetMiaCountOff);
        if (mia > 0 && mia >= alive) return false;
    }
    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fleet + daily_rva::kFleetFlagsOff);
    if ((fflags & 0x28u) != 0u) return false;
    if (disabled >= ship_cnt) return false;

    if ((fflags >> 13) & 1u) {
        if (g_daily.fn_fleet_cloaked(const_cast<uint8_t*>(fleet), country)) {
            const uint8_t* cloak_obj = *reinterpret_cast<const uint8_t* const*>(fleet + daily_rva::kFleetCloakPtrOff);
            if (cloak_obj && cloak_detect < *reinterpret_cast<const int32_t*>(cloak_obj + 0x08u)) {
                return false;
            }
        }
    }

    const uint8_t state = *reinterpret_cast<const uint8_t*>(fleet + daily_rva::kFleetStateByteOff);
    if (!((fflags >> 4) & 1u)) {
        if (state != 0u) return false;
    }
    if ((fflags >> 10) & 1u) {
        if ((fflags >> 1) & 1u) {
            if (state == 10u) {
                if (!((fflags >> 9) & 1u)) return false;
                const int64_t power = *reinterpret_cast<const int64_t*>(fleet + daily_rva::kFleetPowerOff);
                if (power <= 0) return false;
            } else {
                if (state != 0u) return false;
            }
        } else {
            if (state == 4u) return false;
            const int64_t power = *reinterpret_cast<const int64_t*>(fleet + daily_rva::kFleetPowerOff);
            if (power <= 0 && state != 0u) return false;
        }
    } else {
        if (state != 0u) return false;
    }
    return true;
}

inline bool galobj_is_valid(void* sys) noexcept {
    void** vt = *reinterpret_cast<void***>(sys);
    return reinterpret_cast<GalObjIsValidFn>(vt[1])(sys) != 0u;
}

inline bool fleet_is_valid(void* fleet) noexcept {
    uint8_t* iface = static_cast<uint8_t*>(fleet) + 0x18u;
    void** vt = *reinterpret_cast<void***>(iface);
    return reinterpret_cast<FleetIsValidFn>(vt[4])(iface) != 0u; // vfn + 0x20
}

void __fastcall detour_country_sys_access(void* country) {
    DailyThreadStats* const ts = get_daily_thread_stats();
    ++ts->access_calls;
    if (!country) {
        g_daily.orig_country_access(country);
        return;
    }

    const uint8_t* gamestate = read_global_ptr(daily_rva::kGameStatePtr);
    if (!gamestate) {
        g_daily.orig_country_access(country);
        return;
    }

    auto* const c_bytes = static_cast<uint8_t*>(country);
    auto* const out_arr = reinterpret_cast<PdxUint16ArrayRaw*>(c_bytes + daily_rva::kCountrySysAccessArrOff);

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(gamestate + 0x750u);
    if (!gal_mgr) {
        g_daily.orig_country_access(country);
        return;
    }
    const int32_t  dim     = *reinterpret_cast<const int32_t*>(gal_mgr + 0x10dcu) + 1;

    // Exact resize + zeroing matching 0x00823bf5..0x00823c2c
    out_arr->size = 0;
    if (dim > 0) {
        g_daily.fn_reserve_u16(out_arr, dim);
        if (out_arr->data) {
            std::memset(out_arr->data, 0, static_cast<size_t>(dim) * sizeof(uint16_t));
        }
        out_arr->size = dim;
    } else {
        out_arr->size = dim;
    }

    const uint32_t* sys_handles = *reinterpret_cast<const uint32_t* const*>(gamestate + 0x380u);
    const int32_t   sys_count   = *reinterpret_cast<const int32_t*>(gamestate + 0x38cu);
    if (sys_count <= 0 || !sys_handles || dim <= 0 || !out_arr->data) {
        return;
    }

    const uint8_t* gal_pool     = read_global_ptr(daily_rva::kGalObjPoolPtr);
    void*          null_gal     = read_global_voidp(daily_rva::kNullGalObjPtr);
    const uint8_t* fleet_pool   = read_global_ptr(daily_rva::kFleetPoolPtr);
    void*          null_fleet   = read_global_voidp(daily_rva::kNullFleetPtr);
    const uint8_t* country_pool = read_global_ptr(daily_rva::kCountryPoolPtr);
    void*          null_country = read_global_voidp(daily_rva::kNullCountryPtr);
    const uint8_t* sb_pool      = read_global_ptr(daily_rva::kStarbasePoolPtr);
    void*          null_sb      = read_global_voidp(daily_rva::kNullStarbasePtr);

    // Pre-index [country+0x2c10] (blocked systems, 0x00823680) and [country+0xe0] (restricted systems)
    // into O(1) generation-stamped lookup arrays, verifying exact 32-bit handle equality!
    t_access_bits.prepare(dim);
    const uint32_t gen = t_access_bits.cur_gen;

    const int32_t blocked_cnt = *reinterpret_cast<const int32_t*>(c_bytes + daily_rva::kCountryBlockedCountOff);
    if (blocked_cnt > 0) {
        const uint32_t* blocked_ptr = *reinterpret_cast<const uint32_t* const*>(c_bytes + daily_rva::kCountryBlockedDataOff);
        if (blocked_ptr) {
            for (int32_t i = 0; i < blocked_cnt; ++i) {
                const uint32_t h   = blocked_ptr[i];
                const uint32_t idx = h & 0x00FFFFFFu;
                if (idx < static_cast<uint32_t>(dim)) {
                    void* obj = resolve_pool_obj<daily_rva::kGalObjHandleOff>(gal_pool, null_gal, h);
                    if (obj != null_gal && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(obj) + daily_rva::kGalObjHandleOff) == h) {
                        t_access_bits.blocked_gen[idx] = gen;
                    }
                }
            }
        }
    }

    const int32_t restrict_cnt = *reinterpret_cast<const int32_t*>(c_bytes + daily_rva::kCountryRestrictCountOff);
    if (restrict_cnt > 0) {
        const uint32_t* restrict_ptr = *reinterpret_cast<const uint32_t* const*>(c_bytes + daily_rva::kCountryRestrictDataOff);
        if (restrict_ptr) {
            for (int32_t i = 0; i < restrict_cnt; ++i) {
                const uint32_t h   = restrict_ptr[i];
                const uint32_t idx = h & 0x00FFFFFFu;
                if (idx < static_cast<uint32_t>(dim)) {
                    void* obj = resolve_pool_obj<daily_rva::kGalObjHandleOff>(gal_pool, null_gal, h);
                    if (obj != null_gal && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(obj) + daily_rva::kGalObjHandleOff) == h) {
                        t_access_bits.restricted_gen[idx] = gen;
                    }
                }
            }
        }
    }

    // Per-call stack cache mapping owner CCountry* -> 6-bit HasAccessTo mask
    AccessOwnerCache owner_cache;
    owner_cache.clear();
    uint64_t local_hits   = 0;
    uint64_t local_misses = 0;

    const bool has_sensors = (*reinterpret_cast<const int32_t*>(c_bytes + daily_rva::kCountrySensorCountOff) != 0);
    const bool fow_mode    = (*reinterpret_cast<const int32_t*>(g_daily.exe_base + daily_rva::kGlobalFowFlag) == 1);
    const bool has_players = (*reinterpret_cast<const int32_t*>(c_bytes + daily_rva::kCountryPlayerCountOff) != 0);
    const bool ai_obs_flag = (*reinterpret_cast<const uint8_t*>(g_daily.exe_base + daily_rva::kGlobalAiObserveFlag) != 0u);

    uint16_t* const out_data = out_arr->data;

    for (int32_t i = 0; i < sys_count; ++i) {
        // Software prefetch CGalacticObject (5,592 B stride > 4 KB) 4 systems ahead
        if (i + 4 < sys_count) {
            const uint32_t pf_h = sys_handles[i + 4];
            void* pf_sys = resolve_pool_obj<daily_rva::kGalObjHandleOff>(gal_pool, null_gal, pf_h);
            if (pf_sys) {
                const char* p = static_cast<const char*>(pf_sys);
                _mm_prefetch(p,          _MM_HINT_T0); // vtable + handle
                _mm_prefetch(p + 0x1268, _MM_HINT_T0); // fleets array
                _mm_prefetch(p + 0x12f8, _MM_HINT_T0); // starbase handle
                _mm_prefetch(p + 0x1598, _MM_HINT_T0); // owner handle
            }
        }

        void* sys = resolve_pool_obj<daily_rva::kGalObjHandleOff>(gal_pool, null_gal, sys_handles[i]);
        if (!galobj_is_valid(sys)) continue;

        auto* const s_bytes = static_cast<uint8_t*>(sys);
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(s_bytes + daily_rva::kGalObjHandleOff);
        const int32_t  sys_idx    = static_cast<int32_t>(sys_handle & 0x00FFFFFFu);
        if (sys_idx > dim) continue; // exact `cmp eax, edi; jg skip` @ 0x00823cbd
        // Note: vanilla checks `sys_idx > dim` (though out_arr has size `dim`, real valid IDs are < dim)
        if (sys_idx < 0 || sys_idx >= dim) continue;

        // Bit 0: exact 0x00823680(country, sys)
        uint16_t flags = 0;
        const uint32_t sys_owner_h = *reinterpret_cast<const uint32_t*>(s_bytes + daily_rva::kGalObjOwnerHandleOff);
        void* sys_owner_resolved = resolve_pool_obj<daily_rva::kCountryHandleOff>(country_pool, null_country, sys_owner_h);
        if (sys_owner_resolved != country && t_access_bits.blocked_gen[sys_idx] == gen) {
            flags |= 1u;
        }

        // Compute visibility once if needed by Bit 1 or Bit 2
        uint8_t vis = 0;
        bool vis_computed = false;
        void* cached_get_owner = nullptr;
        bool  get_owner_computed = false;

        // Bit 1: hostile presence check (0x00823cd4..0x008240c4)
        if (has_sensors) {
            vis = g_daily.fn_country_vis(country, sys);
            vis_computed = true;

            if (vis >= 3u) {
                const int32_t cloak_det = g_daily.fn_country_cloak_det(c_bytes + daily_rva::kCountryCloakDetectOff, sys_handle);
                const uint32_t* f_arr = *reinterpret_cast<const uint32_t* const*>(s_bytes + daily_rva::kGalObjFleetsDataOff);
                const int32_t   f_cnt = *reinterpret_cast<const int32_t*>(s_bytes + daily_rva::kGalObjFleetsCountOff);
                void* found_fleet = null_fleet;
                for (int32_t fi = 0; fi < f_cnt; ++fi) {
                    void* flt = resolve_pool_obj<daily_rva::kFleetHandleOff>(fleet_pool, null_fleet, f_arr[fi]);
                    const auto* fb = static_cast<const uint8_t*>(flt);
                    if (!fleet_passes_hostile_filter(fb, country, cloak_det)) continue;
                    const uint32_t fo_h = *reinterpret_cast<const uint32_t*>(fb + daily_rva::kFleetOwnerHandleOff);
                    void* fowner = resolve_pool_obj<daily_rva::kCountryHandleOff>(country_pool, null_country, fo_h);
                    if (fowner == country) continue;
                    if (g_daily.fn_country_hostile(fowner, country)) {
                        found_fleet = flt;
                        break;
                    }
                    g_daily.fn_country_ally(fowner, country);
                }
                if (fleet_is_valid(found_fleet)) {
                    flags |= 2u;
                }
            } else if (vis >= 1u) {
                cached_get_owner   = g_daily.fn_galobj_owner(sys);
                get_owner_computed = true;
                if (g_daily.fn_country_hostile(cached_get_owner, country)) {
                    flags |= 2u;
                } else if (has_players && !ai_obs_flag) {
                    const uint8_t* intel = static_cast<const uint8_t*>(g_daily.fn_country_intel(country, sys));
                    if (intel && *reinterpret_cast<const int32_t*>(intel + 0x24u) != 0) {
                        flags |= 2u;
                    }
                } else {
                    const int32_t cloak_det = g_daily.fn_country_cloak_det(c_bytes + daily_rva::kCountryCloakDetectOff, sys_handle);
                    const uint32_t* f_arr = *reinterpret_cast<const uint32_t* const*>(s_bytes + daily_rva::kGalObjFleetsDataOff);
                    const int32_t   f_cnt = *reinterpret_cast<const int32_t*>(s_bytes + daily_rva::kGalObjFleetsCountOff);
                    void* found_fleet = null_fleet;
                    for (int32_t fi = 0; fi < f_cnt; ++fi) {
                        void* flt = resolve_pool_obj<daily_rva::kFleetHandleOff>(fleet_pool, null_fleet, f_arr[fi]);
                        const auto* fb = static_cast<const uint8_t*>(flt);
                        if (!fleet_passes_hostile_filter(fb, country, cloak_det)) continue;
                        const uint32_t fo_h = *reinterpret_cast<const uint32_t*>(fb + daily_rva::kFleetOwnerHandleOff);
                        void* fowner = resolve_pool_obj<daily_rva::kCountryHandleOff>(country_pool, null_country, fo_h);
                        if (g_daily.fn_country_rel_type(fowner, country) == 3) {
                            found_fleet = flt;
                            break;
                        }
                    }
                    if (fleet_is_valid(found_fleet)) {
                        flags |= 2u;
                    }
                }
            }
        }

        // Bit 2: FOW unseen system check (0x008240c4..0x008240e1)
        if (fow_mode) {
            if (!vis_computed) {
                vis = g_daily.fn_country_vis(country, sys);
            }
            if (vis < 1u) {
                flags |= 4u;
            }
        }

        // Bit 3: restricted system check via O(1) bitset (0x008240e1..0x00824120)
        if (t_access_bits.restricted_gen[sys_idx] == gen) {
            flags |= 8u;
        }

        // Bit 4: starbase type flag bit 3 (0x00824120..0x0082417b)
        const uint32_t sb_h = *reinterpret_cast<const uint32_t*>(s_bytes + daily_rva::kGalObjStarbaseHandleOff);
        const uint8_t* sb = static_cast<const uint8_t*>(
            resolve_pool_obj<0x20u>(sb_pool, null_sb, sb_h));
        if (sb) {
            const uint8_t* sb_type = *reinterpret_cast<const uint8_t* const*>(sb + 0x338u);
            if (sb_type && ((*reinterpret_cast<const uint32_t*>(sb_type + 0x80u) >> 3) & 1u)) {
                flags |= 0x10u;
            }
        }

        // Bits 8..13: memoized 6x HasAccessTo(country, 0..5, owner, nullptr) (0x0082417b..0x008241b6)
        void* owner = get_owner_computed ? cached_get_owner : g_daily.fn_galobj_owner(sys);
        uint8_t access_mask = 0;
        if (owner_cache.lookup(owner, &access_mask)) {
            ++local_hits;
        } else {
            ++local_misses;
            for (int32_t b = 0; b < 6; ++b) {
                if (g_daily.fn_country_has_access(country, b, owner, nullptr)) {
                    access_mask |= static_cast<uint8_t>(1u << b);
                }
            }
            owner_cache.insert(owner, access_mask);
        }
        flags |= static_cast<uint16_t>(static_cast<uint16_t>(access_mask) << 8);

        out_data[sys_idx] = flags;
    }

    ts->access_owner_cache_hits += local_hits;
    ts->access_owner_cache_miss += local_misses;

    // Optional byte-exact shadow verification against vanilla 0x00823bc0
    if (g_daily.verify_enabled) {
        std::vector<uint16_t> fast_snap(out_data, out_data + dim);
        g_daily.orig_country_access(country);
        g_daily.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        const int32_t van_sz = out_arr->size;
        uint32_t diffs = 0;
        if (van_sz != dim) {
            diffs = 1u;
        } else if (out_arr->data) {
            for (int32_t k = 0; k < dim; ++k) {
                if (fast_snap[k] != out_arr->data[k]) {
                    ++diffs;
                    if (g_daily.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        daily_logf("OPT_DAILY VERIFY MISMATCH [D4 access]: sys_idx=%d fast=0x%04x van=0x%04x",
                                   k, fast_snap[k], out_arr->data[k]);
                    }
                    break;
                }
            }
        }
        if (diffs > 0u) {
            g_daily.verify_mismatches.fetch_add(diffs, std::memory_order_relaxed);
        }
    }
}

// ============================================================================
// D5: Parallel Country Focus Card Trigger Eval + NativeOpinionCache (0x00a7c560)
// ============================================================================
// Exact binary-compatible stack CEventScope built identically to 0x00a7c58a..0x00a7c702.
struct alignas(16) CountryEventScopeRaw {
    uint8_t bytes[0x180];

    void init_for_country(uintptr_t exe_base, uint32_t country_handle) noexcept {
        std::memset(bytes, 0, sizeof(bytes));
        const uintptr_t scope_vt = exe_base + daily_rva::kScopeVtable;
        const uintptr_t vec_vt   = exe_base + daily_rva::kScopeVecVtable;

        *reinterpret_cast<uintptr_t*>(bytes + 0x00u) = scope_vt;
        *reinterpret_cast<uint64_t*>(bytes + 0x08u)  = 4ULL;           // COUNTRY scope type
        *reinterpret_cast<uint32_t*>(bytes + 0x10u)  = country_handle; // country handle
        *reinterpret_cast<uint32_t*>(bytes + 0x24u)  = 0xFFFFFFFFu;
        *reinterpret_cast<void**>(bytes + 0x30u)     = bytes;          // root = this
        *reinterpret_cast<void**>(bytes + 0x38u)     = bytes;          // from = this
        *reinterpret_cast<void**>(bytes + 0x40u)     = bytes;          // prev = this
        // +0x48, +0x50, +0x58, +0x60 = nullptr (already 0)
        *reinterpret_cast<uint32_t*>(bytes + 0x68u)  = 0xede419c6u;    // scope tag
        // +0x70 = small saved-target vector (inline buffer at +0x88, cap = 4, size = 0)
        *reinterpret_cast<uintptr_t*>(bytes + 0x70u) = vec_vt;
        *reinterpret_cast<void**>(bytes + 0x78u)     = bytes + 0x88u;
        *reinterpret_cast<uint64_t*>(bytes + 0x80u)  = 4ULL;           // cap=4, size=0
    }

    void destroy(uintptr_t exe_base) noexcept {
        g_daily.fn_scope_vec_dtor(bytes + 0x70u);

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
            if (d40 != g_daily.fn_scope_empty_data()) {
                g_daily.fn_crt_free(d40);
            }
            const uintptr_t map_vt = exe_base + daily_rva::kScopeMapVtable;
            *reinterpret_cast<uintptr_t*>(extra + 0x18u) = map_vt;
            g_daily.fn_scope_map_clear(extra + 0x18u);
            if (void* p20 = *reinterpret_cast<void**>(extra + 0x20u)) {
                g_daily.fn_crt_free(p20);
            }
            *reinterpret_cast<uintptr_t*>(extra + 0x00u) = map_vt;
            g_daily.fn_scope_map_clear(extra + 0x00u);
            if (void* p08 = *reinterpret_cast<void**>(extra + 0x08u)) {
                g_daily.fn_crt_free(p08);
            }
            g_daily.fn_crt_free(extra);
        }
    }
};

// Thread-local NativeOpinionCache bound into stellaris.exe's PE TLS+0x10628
// during read-only CCountryFocusManager trigger evaluation (eliminating redundant
// 0x007d7010 -> 0x007d7540 opinion recalculations inside opinion_level triggers!).
struct ThreadOpinionCacheBuf {
    std::vector<int32_t> matrix;
    NativeOpinionCache   hdr{0, 0, nullptr};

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

thread_local ThreadOpinionCacheBuf t_opinion_cache;

class ScopedTlsOpinionCache {
public:
    ScopedTlsOpinionCache(uintptr_t exe_base, uint32_t country_dim) noexcept {
        if (!t_opinion_cache.prepare(country_dim)) return;
        const uint32_t tls_idx = *reinterpret_cast<const uint32_t*>(exe_base + daily_rva::kPeTlsIndex);
        auto** tls_arr = reinterpret_cast<uint8_t**>(__readgsqword(0x58));
        if (!tls_arr) return;
        uint8_t* exe_tls = tls_arr[tls_idx];
        if (!exe_tls) return;

        // Only bind if no opinion cache is already active on this thread
        const uint32_t init_bits = *reinterpret_cast<const uint32_t*>(exe_tls + daily_rva::kPeTlsOpinionInitOff);
        const uint8_t  use_glob  = *reinterpret_cast<const uint8_t*>(exe_tls + daily_rva::kPeTlsOpinionUseGlobOff);
        void* const    cur_ptr   = *reinterpret_cast<void* const*>(exe_tls + daily_rva::kPeTlsOpinionCachePtrOff);
        if (cur_ptr != nullptr) return;
        if ((init_bits & 1u) != 0u && use_glob != 0u &&
            *reinterpret_cast<void* const*>(exe_base + daily_rva::kGlobalOpinionCachePtr) != nullptr) {
            return;
        }

        exe_tls_   = exe_tls;
        old_init_  = init_bits;
        old_flag_  = use_glob;
        old_ptr_   = cur_ptr;
        active_    = true;

        *reinterpret_cast<uint32_t*>(exe_tls + daily_rva::kPeTlsOpinionInitOff)     = (init_bits | 1u);
        *reinterpret_cast<uint8_t*>(exe_tls + daily_rva::kPeTlsOpinionUseGlobOff)   = 0u;
        *reinterpret_cast<void**>(exe_tls + daily_rva::kPeTlsOpinionCachePtrOff)    = &t_opinion_cache.hdr;
    }

    ~ScopedTlsOpinionCache() noexcept {
        if (active_ && exe_tls_) {
            *reinterpret_cast<void**>(exe_tls_ + daily_rva::kPeTlsOpinionCachePtrOff)  = old_ptr_;
            *reinterpret_cast<uint8_t*>(exe_tls_ + daily_rva::kPeTlsOpinionUseGlobOff) = old_flag_;
            *reinterpret_cast<uint32_t*>(exe_tls_ + daily_rva::kPeTlsOpinionInitOff)   = old_init_;
        }
    }

private:
    uint8_t* exe_tls_  = nullptr;
    uint32_t old_init_ = 0;
    uint8_t  old_flag_ = 0;
    void*    old_ptr_  = nullptr;
    bool     active_   = false;
};

struct FocusEvalJobCtx {
    void* const*          triggers;
    uint32_t              count;
    uint32_t              country_handle;
    uint32_t              country_dim;
    uintptr_t             exe_base;
    std::atomic<uint32_t> next_idx{0};
    std::atomic<uint32_t> any_true{0};
};

void focus_eval_worker_fn(void* raw_ctx, uint32_t /*worker_idx*/, uint32_t /*num_workers*/) {
    auto* ctx = static_cast<FocusEvalJobCtx*>(raw_ctx);

    // Bind per-worker NativeOpinionCache for the duration of this country's read-only card evals
    ScopedTlsOpinionCache opt_cache(ctx->exe_base, ctx->country_dim);

    CountryEventScopeRaw scope{};
    scope.init_for_country(ctx->exe_base, ctx->country_handle);

    for (;;) {
        const uint32_t idx = ctx->next_idx.fetch_add(1u, std::memory_order_relaxed);
        if (idx >= ctx->count) break;
        void* trigger = ctx->triggers[idx];
        if (!trigger) continue;
        void** vt = *reinterpret_cast<void***>(trigger);
        auto eval_fn = reinterpret_cast<TriggerEvalFn>(vt[3]); // vfn + 0x18
        if (eval_fn(trigger, scope.bytes) != 0u) {
            ctx->any_true.store(1u, std::memory_order_relaxed);
        }
    }

    scope.destroy(ctx->exe_base);
}

void __fastcall detour_focus_daily(void* focus_mgr) {
    DailyThreadStats* const ts = get_daily_thread_stats();
    ++ts->focus_calls;
    if (!focus_mgr) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    // Never parallelize if script_profiler is enabled (profiler touches tls+0x338)
    const uint8_t script_prof = *reinterpret_cast<const uint8_t*>(g_daily.exe_base + daily_rva::kScriptProfilerFlag);
    if (script_prof != 0u) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    const auto* mgr = static_cast<const uint8_t*>(focus_mgr);
    const int32_t active_cnt  = *reinterpret_cast<const int32_t*>(mgr + daily_rva::kFocusMgrActiveCountOff);
    const int32_t dismiss_cnt = *reinterpret_cast<const int32_t*>(mgr + daily_rva::kFocusMgrDismissCountOff);
    const uint8_t* country    = *reinterpret_cast<const uint8_t* const*>(mgr + daily_rva::kFocusMgrCountryPtrOff);

    if (active_cnt <= 0 || !country) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    const uint8_t* card_pool = read_global_ptr(daily_rva::kFocusCardPoolPtr);
    void*          null_card = read_global_voidp(daily_rva::kNullFocusCardPtr);
    const uint32_t* handles  = *reinterpret_cast<const uint32_t* const*>(mgr + daily_rva::kFocusMgrActiveDataOff);
    if (!handles) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    // Gather non-completed card triggers
    void*    triggers_stack[64];
    uint32_t trig_count = 0;
    bool     any_already_completed = false;

    if (active_cnt > 64) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    for (int32_t i = 0; i < active_cnt; ++i) {
        const uint8_t* card = static_cast<const uint8_t*>(
            resolve_pool_obj<daily_rva::kFocusCardHandleOff>(card_pool, null_card, handles[i]));
        if (!card) continue;
        const uint8_t comp = *reinterpret_cast<const uint8_t*>(card + daily_rva::kFocusCardCompletedOff);
        if (comp != 0u) {
            // Note: vanilla skips cards with comp != 0 (0x00a7c761: cmp byte [rdi+0x20], 0; jne next)
            continue;
        }
        const uint8_t* card_type = *reinterpret_cast<const uint8_t* const*>(card + daily_rva::kFocusCardTypePtrOff);
        if (!card_type) {
            any_already_completed = true;
            break;
        }
        void* trigger = *reinterpret_cast<void* const*>(card_type + daily_rva::kFocusCardTypeTriggerOff);
        if (!trigger) {
            any_already_completed = true;
            break;
        }
        triggers_stack[trig_count++] = trigger;
    }

    if (any_already_completed || trig_count == 0u) {
        g_daily.orig_focus_daily(focus_mgr);
        return;
    }

    const uint8_t* country_pool = read_global_ptr(daily_rva::kCountryPoolPtr);
    uint32_t country_dim = 0;
    if (country_pool) {
        const int32_t max_c = *reinterpret_cast<const int32_t*>(country_pool + daily_rva::kPoolMaxIdOff);
        if (max_c >= 0 && max_c < 512) {
            country_dim = static_cast<uint32_t>(max_c + 1);
        }
    }

    const uint32_t country_handle = *reinterpret_cast<const uint32_t*>(country + daily_rva::kCountryHandleOff);
    ts->focus_cards_evaluated += trig_count;

    FocusEvalJobCtx job{};
    job.triggers       = triggers_stack;
    job.count          = trig_count;
    job.country_handle = country_handle;
    job.country_dim    = country_dim;
    job.exe_base       = g_daily.exe_base;

    // Parallelize across persistent worker pool when >= 2 cards; single card still benefits from
    // NativeOpinionCache bound on main thread!
    g_daily.pool.run_parallel(&focus_eval_worker_fn, &job, trig_count);

    // If ZERO cards evaluated true AND dismiss list is empty (~99.5% of calls),
    // 0x00a7c560 has zero mutations to perform and we return immediately (100% bit-exact!).
    if (job.any_true.load(std::memory_order_relaxed) == 0u && dismiss_cnt == 0) {
        ++ts->focus_parallel_fast;
        return;
    }

    // Rare path (<0.5%): at least one card finished (or dismissed cards need freeing) ->
    // run vanilla 0x00a7c560 on main thread for 100% exact card completion, events, and pool cleanup!
    ++ts->focus_fallback_finished;
    g_daily.orig_focus_daily(focus_mgr);
}

} // namespace

// ============================================================================
// Pure Core Exported Implementations (shared directly with mt/test/test_daily.cpp)
// ============================================================================

bool daily_cpu_supports_avx2() {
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
    return (info[1] & (1 << 5)) != 0; // AVX2
}

uint16_t sector_hop_bfs_core(
    const SectorBfsEnv& env,
    const void*         src,
    const void*         dst,
    uint16_t*           out_err,
    uint32_t            country_id,
    uint32_t            allowed_sector_id,
    uint16_t            max_jumps,
    bool                allow_unassigned,
    uint64_t*           stat_self_hit,
    uint64_t*           stat_pred_reject,
    uint64_t*           stat_lb_reject,
    uint64_t*           stat_bfs_run,
    uint64_t*           stat_nodes_vis)
{
    const int32_t max_id  = *reinterpret_cast<const int32_t*>(env.gal_pool + daily_rva::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;

    const auto* src_b = static_cast<const uint8_t*>(src);
    const auto* dst_b = static_cast<const uint8_t*>(dst);

    const uint32_t src_handle = *reinterpret_cast<const uint32_t*>(src_b + daily_rva::kGalObjHandleOff);
    const uint32_t src_idx    = src_handle & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_idx) >= num_sys) {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }

    // Exact match to 0x00a5c2a2: src == dst returns 0 without modifying *out_err
    if (src == dst) {
        if (stat_self_hit) ++(*stat_self_hit);
        return 0u;
    }

    // Any path src -> ... -> dst (src != dst) must step onto dst as a neighbor,
    // which requires dst to satisfy: (int16_t)(dst_handle & 0xFFFF) >= 0, < num_sys,
    // AND owner/sector predicate. Reject in O(1) if dst fails!
    const uint32_t dst_handle = *reinterpret_cast<const uint32_t*>(dst_b + daily_rva::kGalObjHandleOff);
    const int16_t  dst_s16    = static_cast<int16_t>(dst_handle & 0xFFFFu);
    if (dst_s16 < 0 || static_cast<int32_t>(dst_s16) >= num_sys ||
        !system_passes_sector_pred(dst_b, country_id, allowed_sector_id, allow_unassigned))
    {
        if (stat_pred_reject) ++(*stat_pred_reject);
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }

    // Exact 100% admissible disconnected-component reject via global hyperlane hop matrix (0x02a7dac8):
    // hop_values[u, v] == 0xFFFF iff u and v have NO hyperlane path of any length in the galaxy.
    const uint32_t dst_idx = dst_handle & 0x00FFFFFFu;
    if (env.hop_values && env.hop_row_offsets && env.hop_row_offsets_size > 0) {
        const uint32_t hop_dim = static_cast<uint32_t>(env.hop_row_offsets_size + 1);
        if (src_idx < hop_dim && dst_idx < hop_dim && src_idx != dst_idx) {
            const uint32_t u = (src_idx < dst_idx) ? src_idx : dst_idx;
            const uint32_t v = (src_idx < dst_idx) ? dst_idx : src_idx;
            const uint32_t flat = env.hop_row_offsets[u] + (v - u - 1u);
            if (env.hop_values[flat] == daily_rva::kUnreachableHops) {
                if (stat_lb_reject) ++(*stat_lb_reject);
                if (out_err) *out_err = daily_rva::kUnreachableHops;
                return daily_rva::kUnreachableHops;
            }
        }
    }

    // Generation-stamped O(visited) unweighted BFS.
    // Exact vanilla semantics (0x00a5c366): edges from node at depth `cur_g` are expanded
    // iff `cur_g <= max_jumps`, yielding neighbor depth `cur_g + 1` (up to `max_jumps + 1`).
    if (stat_bfs_run) ++(*stat_bfs_run);
    t_sector_bfs.prepare(num_sys);
    uint32_t* const vgen = t_sector_bfs.visit_gen.data();
    const uint32_t  gen  = t_sector_bfs.cur_gen;

    vgen[src_idx] = gen;
    t_sector_bfs.queue.push_back({src, 0u});

    const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(env.gal_pool + daily_rva::kPoolCapOff);
    const uint8_t* pool_slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + daily_rva::kPoolSlotsOff);
    uint64_t visited_cnt = 1u;

    size_t head = 0;
    while (head < t_sector_bfs.queue.size()) {
        const auto cur = t_sector_bfs.queue[head++];
        const uint16_t cur_g = cur.dist;
        // Never expand edges if cur_g > max_jumps (matches 0x00a5c366: cmp di, [r14]; ja skip)
        if (cur_g > max_jumps) continue;

        const auto* cur_b = static_cast<const uint8_t*>(cur.sys);
        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(cur_b + daily_rva::kGalObjHyperlanesCountOff);
        if (edge_cnt <= 0) continue;
        const uint8_t* edge_base = *reinterpret_cast<const uint8_t* const*>(cur_b + daily_rva::kGalObjHyperlanesDataOff);

        const uint16_t next_g = static_cast<uint16_t>(cur_g + 1u);

        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint32_t nb_handle = *reinterpret_cast<const uint32_t*>(
                edge_base + static_cast<size_t>(e) * daily_rva::kHyperlaneStride + daily_rva::kHyperlaneTargetOff);
            const int16_t nb_s16 = static_cast<int16_t>(nb_handle & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;

            const uint32_t nb_idx_s16 = static_cast<uint32_t>(static_cast<int32_t>(nb_s16));
            if (vgen[nb_idx_s16] == gen) continue;

            // Resolve neighbor CGalacticObject* identically to 0x00a5c30b..0x00a5c33a
            const void* nb_obj = env.null_gal;
            const uint32_t pool_idx = nb_handle & 0x00FFFFFFu;
            if (pool_idx < pool_cap && pool_slots) {
                const void* cand = *reinterpret_cast<const void* const*>(
                    pool_slots + static_cast<size_t>(pool_idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(cand) + daily_rva::kGalObjHandleOff) == nb_handle) {
                    nb_obj = cand;
                }
            }

            // Mark visited (both admissible and inadmissible nodes are marked closed in vanilla 0x00a5c761!)
            vgen[nb_idx_s16] = gen;
            ++visited_cnt;

            const auto* nb_b = static_cast<const uint8_t*>(nb_obj);
            if (!system_passes_sector_pred(nb_b, country_id, allowed_sector_id, allow_unassigned)) {
                continue;
            }

            if (nb_obj == dst) {
                if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
                return next_g;
            }

            // Only enqueue if next_g <= max_jumps (otherwise its own edges can never be expanded!)
            if (next_g <= max_jumps) {
                t_sector_bfs.queue.push_back({nb_obj, next_g});
            }
        }
    }

    if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
    if (out_err) *out_err = daily_rva::kUnreachableHops;
    return daily_rva::kUnreachableHops;
}

int64_t mod_lookup_single_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        target_id,
    const uint8_t* mod_defs_base,
    bool           use_avx2)
{
    int32_t found = -1;
    int32_t i = 0;

    if (use_avx2 && count >= 8) {
        const __m256i vtarget = _mm256_set1_epi32(target_id);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const int mask  = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vtarget));
            if (mask != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(mask));
                found = i + static_cast<int32_t>(bit >> 2);
                break;
            }
        }
        _mm256_zeroupper();
    }

    if (found < 0) {
        for (; i < count; ++i) {
            if (ids[i] == target_id) {
                found = i;
                break;
            }
        }
    }

    if (found < 0) return 0;
    const int64_t raw = vals_stride16_qwords[static_cast<size_t>(found) * 2u];
    return clamp_mod_val(raw, target_id, mod_defs_base);
}

int64_t mod_lookup_dual_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id1,
    int32_t        id2,
    const uint8_t* mod_defs_base,
    bool           use_avx2)
{
    int32_t found1 = -1;
    int32_t found2 = -1;
    int32_t i = 0;

    if (use_avx2 && count >= 8) {
        const __m256i v1 = _mm256_set1_epi32(id1);
        const __m256i v2 = _mm256_set1_epi32(id2);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i c1 = _mm256_cmpeq_epi32(v, v1);
            const __m256i c2 = _mm256_cmpeq_epi32(v, v2);
            const int combined = _mm256_movemask_epi8(_mm256_or_si256(c1, c2));
            if (combined != 0) {
                if (found1 < 0) {
                    const int m1 = _mm256_movemask_epi8(c1);
                    if (m1 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m1));
                        found1 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (found2 < 0) {
                    const int m2 = _mm256_movemask_epi8(c2);
                    if (m2 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m2));
                        found2 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (found1 >= 0 && found2 >= 0) break;
            }
        }
        _mm256_zeroupper();
    }

    if (found1 < 0 || found2 < 0) {
        for (; i < count; ++i) {
            const int32_t cur = ids[i];
            if (found1 < 0 && cur == id1) found1 = i;
            if (found2 < 0 && cur == id2) found2 = i;
            if (found1 >= 0 && found2 >= 0) break;
        }
    }

    int64_t sum = 0;
    if (found1 >= 0) {
        sum += clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(found1) * 2u], id1, mod_defs_base);
    }
    if (found2 >= 0) {
        sum += clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(found2) * 2u], id2, mod_defs_base);
    }
    return sum;
}

bool run_daily_worker_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    DailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0, true);

    struct SelftestJob {
        std::vector<std::atomic<uint32_t>>* hits;
        std::atomic<uint32_t>               next{0};
        uint32_t                            count = 0;
    };

    auto worker = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* j = static_cast<SelftestJob*>(raw);
        for (;;) {
            const uint32_t base = j->next.fetch_add(16u, std::memory_order_relaxed);
            if (base >= j->count) break;
            const uint32_t end = (base + 16u < j->count) ? (base + 16u) : j->count;
            for (uint32_t i = base; i < end; ++i) {
                (*j->hits)[i].fetch_add(1u, std::memory_order_relaxed);
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        const uint32_t cur_items = (b % 4u == 0u) ? 3u : items_per_batch;
        std::vector<std::atomic<uint32_t>> hits(cur_items);
        for (uint32_t i = 0; i < cur_items; ++i) {
            hits[i].store(0u, std::memory_order_relaxed);
        }
        SelftestJob job{};
        job.hits  = &hits;
        job.count = cur_items;

        // Sleep briefly on batch 3 to force workers from spin -> SleepConditionVariableSRW -> wake!
        if (b == 3u) {
            Sleep(2);
        }
        test_pool.run_parallel(worker, &job, (b % 4u == 0u) ? 3u : num_threads);

        for (uint32_t i = 0; i < cur_items; ++i) {
            if (hits[i].load(std::memory_order_relaxed) != 1u) {
                ok = false;
            }
        }
    }

    test_pool.shutdown(false);
    return ok;
}

// ============================================================================
// Module Lifecycle (MtModule Interface)
// ============================================================================

const DailyHookSpec* get_stellaris_daily_hook_specs(size_t* out_count) {
    if (out_count) *out_count = _countof(kDailyHookSpecs);
    return kDailyHookSpecs;
}

DailyStatsSnapshot get_opt_daily_stats() {
    DailyStatsSnapshot s{};
    s.enabled                 = g_daily.enabled;
    s.installed               = g_daily.installed;
    s.hooks_ok                = g_daily.hooks_ok;
    s.hooks_failed            = g_daily.hooks_failed;
    s.worker_threads          = g_daily.pool.total_threads();
    s.has_avx2                = g_daily.has_avx2;
    s.verify_enabled          = g_daily.verify_enabled;

    const uint32_t nslots = std::min<uint32_t>(
        g_daily_stat_slot_count.load(std::memory_order_relaxed), kMaxDailyStatSlots);
    for (uint32_t i = 0; i < nslots; ++i) {
        const DailyThreadStats& ts = g_daily_thread_stats[i];
        s.sector_calls             += ts.sector_calls;
        s.sector_self_hits         += ts.sector_self_hits;
        s.sector_pred_rejects      += ts.sector_pred_rejects;
        s.sector_hop_lb_rejects    += ts.sector_hop_lb_rejects;
        s.sector_bfs_runs          += ts.sector_bfs_runs;
        s.sector_bfs_nodes_visited += ts.sector_bfs_nodes_visited;
        s.ship_batches             += ts.ship_batches;
        s.ship_deferred            += ts.ship_deferred;
        s.ship_inline_repairing    += ts.ship_inline_repairing;
        s.ship_parallel_us         += ts.ship_parallel_us;
        s.mod_dual_calls           += ts.mod_dual_calls;
        s.mod_single_calls         += ts.mod_single_calls;
        s.hull_regen_calls         += ts.hull_regen_calls;
        s.hull_regen_early_false   += ts.hull_regen_early_false;
        s.access_calls             += ts.access_calls;
        s.access_owner_cache_hits  += ts.access_owner_cache_hits;
        s.access_owner_cache_miss  += ts.access_owner_cache_miss;
        s.focus_calls              += ts.focus_calls;
        s.focus_parallel_fast      += ts.focus_parallel_fast;
        s.focus_fallback_finished  += ts.focus_fallback_finished;
        s.focus_cards_evaluated    += ts.focus_cards_evaluated;
    }

    s.verify_checks            = g_daily.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches        = g_daily.verify_mismatches.load(std::memory_order_relaxed);
    return s;
}

OptModuleResult init_opt_daily(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "daily";

    const bool master = mts_env_bool(L"MTS_OPT_DAILY", false);
    if (!master) {
        g_daily.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_DAILY=0)");
        return res;
    }

    g_daily.enabled        = true;
    g_daily.exe_base       = ctx.exe_base;
    g_daily.log_fn         = ctx.log_fn;
    g_daily.has_avx2       = daily_cpu_supports_avx2();
    g_daily.verify_enabled = mts_env_bool(L"MTS_DAILY_VERIFY", false);

    g_daily.enable_sector  = mts_env_bool(L"MTS_OPT_DAILY_SECTOR", true);
    g_daily.enable_ship    = mts_env_bool(L"MTS_OPT_DAILY_SHIP",   true);
    g_daily.enable_modavx2 = mts_env_bool(L"MTS_OPT_DAILY_MODAVX2", true);
    g_daily.enable_access  = mts_env_bool(L"MTS_OPT_DAILY_ACCESS", true);
    g_daily.enable_focus   = mts_env_bool(L"MTS_OPT_DAILY_FOCUS",  true);

    // Worker pool sizing: modest (default min(physical_cores, 8) or CCD0 core count; respects MTS_OPT_DAILY_THREADS)
    int req_threads = mts_env_int(L"MTS_OPT_DAILY_THREADS", 0);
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
    g_daily.pool.configure(pool_threads, pool_mask, ctx.is_amd_cpu);

    // Resolve audited internal game helper addresses
    const uintptr_t base = ctx.exe_base;
    g_daily.fn_map_ship_mod       = reinterpret_cast<MapShipSizeModIdFn>(base + daily_rva::kMapShipSizeModId);
    g_daily.fn_reserve_u16        = reinterpret_cast<ReserveUint16ArrFn>(base + daily_rva::kReserveUint16Array);
    g_daily.fn_country_vis        = reinterpret_cast<CountryGetSysVisFn>(base + daily_rva::kCountryGetSysVis);
    g_daily.fn_country_cloak_det  = reinterpret_cast<CountryCloakDetFn>(base + daily_rva::kCountryGetCloakDetect);
    g_daily.fn_fleet_cloaked      = reinterpret_cast<FleetIsCloakedToFn>(base + daily_rva::kFleetIsCloakedTo);
    g_daily.fn_country_hostile    = reinterpret_cast<CountryIsHostileFn>(base + daily_rva::kCountryIsHostileTo);
    g_daily.fn_country_ally       = reinterpret_cast<CountryCheckAllyFn>(base + daily_rva::kCountryCheckAllyHelper);
    g_daily.fn_country_rel_type   = reinterpret_cast<CountryGetRelTypeFn>(base + daily_rva::kCountryGetRelationType);
    g_daily.fn_galobj_owner       = reinterpret_cast<GalObjGetOwnerFn>(base + daily_rva::kGalObjGetOwner);
    g_daily.fn_country_intel      = reinterpret_cast<CountryGetIntelFn>(base + daily_rva::kCountryGetIntelEntry);
    g_daily.fn_country_has_access = reinterpret_cast<CountryHasAccessFn>(base + daily_rva::kCountryHasAccessTo);
    g_daily.fn_scope_vec_dtor     = reinterpret_cast<ScopeVecDestroyFn>(base + daily_rva::kScopeVecDestroy);
    g_daily.fn_scope_empty_data   = reinterpret_cast<ScopeGetEmptyDataFn>(base + daily_rva::kScopeGetEmptyData);
    g_daily.fn_scope_map_clear    = reinterpret_cast<ScopeMapClearFn>(base + daily_rva::kScopeMapClear);
    g_daily.fn_crt_free           = reinterpret_cast<CrtFreeFn>(base + daily_rva::kCrtFree);

    g_daily.hooks_ok     = 0u;
    g_daily.hooks_failed = 0u;
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const auto& sp = kDailyHookSpecs[idx];
        if (mts_install_detour(sp.name, base + sp.rva, detour_fn, out_orig, sp.expected_sig, sp.sig_len)) {
            ++g_daily.hooks_ok;
            return true;
        }
        ++g_daily.hooks_failed;
        return false;
    };

    // D1: Sector Hop BFS
    if (g_daily.enable_sector) {
        install_idx(0, reinterpret_cast<void*>(&detour_sector_hop<true>),
                    reinterpret_cast<void**>(&g_daily.orig_sector_allow));
        install_idx(1, reinterpret_cast<void*>(&detour_sector_hop<false>),
                    reinterpret_cast<void**>(&g_daily.orig_sector_strict));
    }

    // D2: Parallel CShip::RecalculateStats Batch (requires all 3 hooks; rollback & disable if any fails)
    if (g_daily.enable_ship) {
        const HookTxMark d2_tx = mts_hook_tx_begin();
        const uint32_t ok_before = g_daily.hooks_ok;
        const bool ok_pre   = install_idx(2, reinterpret_cast<void*>(&detour_ship_pfor_pre),
                                          reinterpret_cast<void**>(&g_daily.orig_ship_pfor_pre));
        const bool ok_rec   = install_idx(3, reinterpret_cast<void*>(&detour_ship_recalc),
                                          reinterpret_cast<void**>(&g_daily.orig_ship_recalc));
        const bool ok_flush = install_idx(4, reinterpret_cast<void*>(&detour_ship_post_flush),
                                          reinterpret_cast<void**>(&g_daily.orig_ship_post_flush));
        if (!(ok_pre && ok_rec && ok_flush)) {
            mts_hook_tx_rollback(d2_tx);
            g_daily.hooks_ok             = ok_before;
            g_daily.orig_ship_pfor_pre   = nullptr;
            g_daily.orig_ship_recalc     = nullptr;
            g_daily.orig_ship_post_flush = nullptr;
            g_daily.enable_ship          = false;
            daily_logf("OPT_DAILY: D2 ship batch disabled & rolled back because one of 3 bracket hooks failed");
        }
    }

    // D3: AVX2 Modifier Scans + Hull Regen Early-Out
    if (g_daily.enable_modavx2) {
        install_idx(5, reinterpret_cast<void*>(&detour_mod_dual),
                    reinterpret_cast<void**>(&g_daily.orig_mod_dual));
        install_idx(6, reinterpret_cast<void*>(&detour_mod_single),
                    reinterpret_cast<void**>(&g_daily.orig_mod_single));
        install_idx(7, reinterpret_cast<void*>(&detour_ship_can_regen_hull),
                    reinterpret_cast<void**>(&g_daily.orig_ship_can_regen));
    }

    // D4: CCountry::UpdateSystemAccessCache Memoization
    if (g_daily.enable_access) {
        install_idx(8, reinterpret_cast<void*>(&detour_country_sys_access),
                    reinterpret_cast<void**>(&g_daily.orig_country_access));
    }

    // D5: Parallel Country Focus Card Evaluation + NativeOpinionCache
    if (g_daily.enable_focus) {
        install_idx(9, reinterpret_cast<void*>(&detour_focus_daily),
                    reinterpret_cast<void**>(&g_daily.orig_focus_daily));
    }

    if (g_daily.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_daily.orig_sector_allow    = nullptr;
        g_daily.orig_sector_strict   = nullptr;
        g_daily.orig_ship_pfor_pre   = nullptr;
        g_daily.orig_ship_recalc     = nullptr;
        g_daily.orig_ship_post_flush = nullptr;
        g_daily.orig_mod_dual        = nullptr;
        g_daily.orig_mod_single      = nullptr;
        g_daily.orig_ship_can_regen  = nullptr;
        g_daily.orig_country_access  = nullptr;
        g_daily.orig_focus_daily     = nullptr;
        g_daily.enable_sector        = false;
        g_daily.enable_ship          = false;
        g_daily.enable_modavx2       = false;
        g_daily.enable_access        = false;
        g_daily.enable_focus         = false;
        g_daily.hooks_ok             = 0u;
    }

    g_daily.installed = (g_daily.hooks_ok > 0u && g_daily.hooks_failed == 0u);
    res.enabled       = true;
    res.installed     = g_daily.installed;
    res.hooks_ok      = g_daily.hooks_ok;
    res.hooks_failed  = g_daily.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "D1=%d D2=%d D3=%d(avx2=%d) D4=%d D5=%d threads=%u verify=%d",
        g_daily.enable_sector  ? 1 : 0,
        g_daily.enable_ship    ? 1 : 0,
        g_daily.enable_modavx2 ? 1 : 0,
        g_daily.has_avx2       ? 1 : 0,
        g_daily.enable_access  ? 1 : 0,
        g_daily.enable_focus   ? 1 : 0,
        g_daily.pool.total_threads(),
        g_daily.verify_enabled ? 1 : 0);
    return res;
}

void shutdown_opt_daily(bool process_terminating) {
    if (!g_daily.enabled) return;
    g_daily.ship_defer_active = false;
    g_daily.pool.shutdown(process_terminating);
}

void append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    const DailyStatsSnapshot s = get_opt_daily_stats();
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
        "\"sector_calls\": %llu, "
        "\"sector_self_hits\": %llu, "
        "\"sector_pred_rejects\": %llu, "
        "\"sector_hop_lb_rejects\": %llu, "
        "\"sector_bfs_runs\": %llu, "
        "\"sector_bfs_nodes_visited\": %llu, "
        "\"ship_batches\": %llu, "
        "\"ship_deferred\": %llu, "
        "\"ship_inline_repairing\": %llu, "
        "\"ship_parallel_ms\": %.3f, "
        "\"mod_dual_calls\": %llu, "
        "\"mod_single_calls\": %llu, "
        "\"hull_regen_calls\": %llu, "
        "\"hull_regen_early_false\": %llu, "
        "\"access_calls\": %llu, "
        "\"access_owner_cache_hits\": %llu, "
        "\"access_owner_cache_miss\": %llu, "
        "\"focus_calls\": %llu, "
        "\"focus_parallel_fast\": %llu, "
        "\"focus_fallback_finished\": %llu, "
        "\"focus_cards_evaluated\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.has_avx2 ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        static_cast<unsigned long long>(s.sector_calls),
        static_cast<unsigned long long>(s.sector_self_hits),
        static_cast<unsigned long long>(s.sector_pred_rejects),
        static_cast<unsigned long long>(s.sector_hop_lb_rejects),
        static_cast<unsigned long long>(s.sector_bfs_runs),
        static_cast<unsigned long long>(s.sector_bfs_nodes_visited),
        static_cast<unsigned long long>(s.ship_batches),
        static_cast<unsigned long long>(s.ship_deferred),
        static_cast<unsigned long long>(s.ship_inline_repairing),
        static_cast<double>(s.ship_parallel_us) / 1000.0,
        static_cast<unsigned long long>(s.mod_dual_calls),
        static_cast<unsigned long long>(s.mod_single_calls),
        static_cast<unsigned long long>(s.hull_regen_calls),
        static_cast<unsigned long long>(s.hull_regen_early_false),
        static_cast<unsigned long long>(s.access_calls),
        static_cast<unsigned long long>(s.access_owner_cache_hits),
        static_cast<unsigned long long>(s.access_owner_cache_miss),
        static_cast<unsigned long long>(s.focus_calls),
        static_cast<unsigned long long>(s.focus_parallel_fast),
        static_cast<unsigned long long>(s.focus_fallback_finished),
        static_cast<unsigned long long>(s.focus_cards_evaluated),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
