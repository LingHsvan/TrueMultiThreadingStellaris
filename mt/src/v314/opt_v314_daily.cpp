#include "opt_v314_daily.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <immintrin.h>
#include <intrin.h>
#include <limits>
#include <memory>
#include <vector>

namespace mts::v314 {

namespace {

// ============================================================================
// Exact 12-Byte Prologue Signatures (stellaris.exe v3.14.1592653, 0x67e6baf7)
// ============================================================================
constexpr uint8_t kSigSectorHopAllow[12]      = {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigSectorHopStrict[12]     = {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigShipDailyPreHook[12]    = {0x48,0x89,0x5c,0x24,0x08,0x89,0x54,0x24,0x10,0x55,0x56,0x57};
constexpr uint8_t kSigShipRecalcStats[12]     = {0x48,0x89,0x5c,0x24,0x18,0x55,0x56,0x57,0x41,0x54,0x41,0x55};
constexpr uint8_t kSigShipPostLoopFlush[12]   = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b};
constexpr uint8_t kSigModNodeGetVal[12]       = {0x48,0x89,0x5c,0x24,0x08,0x4c,0x63,0x49,0x2c,0x33,0xc0,0x4c};
constexpr uint8_t kSigModApplyMult[12]        = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigCountrySysAccess[12]    = {0x40,0x53,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41};
constexpr uint8_t kSigAnyRelationEval[12]     = {0x40,0x55,0x41,0x56,0x41,0x57,0x48,0x81,0xec,0xb0,0x00,0x00};
constexpr uint8_t kSigSensorPass2Wrap[12]     = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x18,0x44,0x89};
constexpr uint8_t kSigRuleCanSeeFleets[12]    = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigCountryCanSeeFleet[12]  = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x20,0x44,0x88};
constexpr uint8_t kSigModNodeMgrUpdate[12]    = {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x74,0x24,0x20,0x88,0x54};
constexpr uint8_t kSigFleetUpdateStats[12]    = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigModAddUnscaled[12]      = {0x48,0x89,0x5c,0x24,0x10,0x57,0x48,0x83,0xec,0x20,0x48,0x8b};
constexpr uint8_t kSigModAddScaled[12]        = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x57,0x48};
constexpr uint8_t kSigModNodeMarkDirty[12]    = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b};
constexpr uint8_t kSigModNodeEnsureUp[12]     = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigModNodeMergeParent[12]  = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};

// Pattern A2 table automatically discovered by mt/verify_all.py
const DailyHookVerifyEntry kDailyVerifyTable[] = {
    { "D1a_SectorHopAllowUnassigned", daily_rva::kSectorHopAllowUnassigned, kSigSectorHopAllow,     sizeof(kSigSectorHopAllow),     false },
    { "D1b_SectorHopStrictSector",    daily_rva::kSectorHopStrictSector,    kSigSectorHopStrict,    sizeof(kSigSectorHopStrict),    false },
    { "D2a_ShipDailyPForPreHook",     daily_rva::kShipDailyPForPreHook,     kSigShipDailyPreHook,   sizeof(kSigShipDailyPreHook),   false },
    { "D2b_CShipRecalculateStats",    daily_rva::kShipRecalcStats,          kSigShipRecalcStats,    sizeof(kSigShipRecalcStats),    false },
    { "D2c_ShipDailyPostLoopFlush",   daily_rva::kShipDailyPostLoopFlush,   kSigShipPostLoopFlush,  sizeof(kSigShipPostLoopFlush),  false },
    { "D3a_CModNodeGetModifierValue", daily_rva::kModNodeGetModifierValue,  kSigModNodeGetVal,      sizeof(kSigModNodeGetVal),      false },
    { "D3b_CModApplyMultModifier",    daily_rva::kModApplyMultModifier,     kSigModApplyMult,       sizeof(kSigModApplyMult),       false },
    { "D4_CountryUpdateSysAccess",    daily_rva::kCountrySystemAccessCache, kSigCountrySysAccess,   sizeof(kSigCountrySysAccess),   false },
    { "S4D1_AnyRelationTriggerEval",  daily_rva::kAnyRelationTriggerEval,   kSigAnyRelationEval,    sizeof(kSigAnyRelationEval),    false },
    { "S4D3a_SensorPass2Wrapper",     daily_rva::kSensorPass2Wrapper,       kSigSensorPass2Wrap,    sizeof(kSigSensorPass2Wrap),    false },
    { "S4D3b_RuleCanSeeFleetsInSys",  daily_rva::kRuleCanSeeFleetsInSystem, kSigRuleCanSeeFleets,   sizeof(kSigRuleCanSeeFleets),   false },
    { "S4D3c_CountryCanSeeFleet",     daily_rva::kCountryCanSeeFleet,       kSigCountryCanSeeFleet, sizeof(kSigCountryCanSeeFleet), false },
    { "S5C1_CModNodeMgrUpdate",       daily_rva::kModNodeMgrUpdate,         kSigModNodeMgrUpdate,   sizeof(kSigModNodeMgrUpdate),   false },
    { "S5C3_CFleetUpdateShipStats",   daily_rva::kFleetUpdateShipStats,     kSigFleetUpdateStats,   sizeof(kSigFleetUpdateStats),   false },
    { "S5D1_CModAddEntryUnscaled",    daily_rva::kModAddEntryUnscaled,      kSigModAddUnscaled,     sizeof(kSigModAddUnscaled),     false },
    { "S5D2_CModAddEntryScaled",      daily_rva::kModAddEntryScaled,        kSigModAddScaled,       sizeof(kSigModAddScaled),       false },
    { "S5D6_CModNodeMarkDirtyEntry",  daily_rva::kModNodeMarkDirtyEntry,    kSigModNodeMarkDirty,   sizeof(kSigModNodeMarkDirty),   false },
    { "S5D7_CModNodeEnsureUpToDate",  daily_rva::kModNodeEnsureUpToDate,    kSigModNodeEnsureUp,    sizeof(kSigModNodeEnsureUp),    false },
    { "S5D8_CModNodeMergeParent",     daily_rva::kModNodeMergeParent,       kSigModNodeMergeParent, sizeof(kSigModNodeMergeParent), false },
};

// ============================================================================
// Function Pointer Typedefs (Verified v3.14 ABIs)
// ============================================================================
using SectorHopBfsFn         = uint16_t (__fastcall*)(void* src, void* dst, uint16_t* out_err,
                                                      const uint32_t* p_country_id,
                                                      void* const* pp_sector,
                                                      const uint16_t* p_max_jumps);
using ShipDailyPreHookFn     = void     (__fastcall*)(void* a1, int32_t a2, int32_t a3, int32_t a4);
using ShipRecalcStatsFn      = void     (__fastcall*)(void* ship); // 1-arg in v3.14!
using ShipPostLoopFlushFn    = void     (__fastcall*)(void* a1);
using ModNodeGetValFn        = int64_t* (__fastcall*)(const void* mod_node, int64_t* out_val, int32_t mod_id);
using ModApplyMultFn         = int64_t* (__fastcall*)(int64_t* out_val, const int64_t* min_clamp_ptr,
                                                      const void* mod, int32_t mod_id, uint8_t subtract_mode);
using CountrySysAccessFn     = void     (__fastcall*)(void* country);
using AnyRelationEvalFn      = bool     (__fastcall*)(const void* trigger, void* parent_scope);
using SensorPass2WrapFn      = void     (__fastcall*)(void* a1, int32_t a2, uint8_t a3, void* a4,
                                                      const int32_t* a5, const int32_t* a6, const int32_t* a7);
using RuleCanSeeFleetsFn     = bool     (__fastcall*)(void* rule_mgr, void* sys);
using CountryCanSeeFleetFn   = bool     (__fastcall*)(void* country, const void* fleet, uint8_t med_intel);
using ModNodeMgrUpdateFn     = void     (__fastcall*)(void* mgr, uint8_t flag); // 2-arg in v3.14!
using FleetUpdateShipStatsFn = void     (__fastcall*)(void* fleet, uint8_t skip_recalc); // 2-arg in v3.14!
using ModAddUnscaledFn       = void     (__fastcall*)(void* dst_mod, const void* entry);
using ModAddScaledFn         = void     (__fastcall*)(void* dst_mod, const void* entry, int64_t scale);
using ModNodeMarkDirtyFn     = void     (__fastcall*)(void* mod_node);
using ModNodeEnsureUpFn      = void*    (__fastcall*)(void* mod_node);
using ModNodeMergeParentFn   = int32_t  (__fastcall*)(void* dst_node, void* src_node, const int64_t* scale_ptr, uint32_t cat_mask);

using ModAddModifierFn       = void     (__fastcall*)(void* dst_mod, const void* src_mod, int64_t scale,
                                                      uint32_t cat_mask, uint32_t excl_mask, void* extra);
using ModChildrenInsertAtFn  = void     (__fastcall*)(void* children_vec, int32_t idx, const int32_t* id_ptr);
using CrtMtxLockFn           = int32_t  (__fastcall*)(void* mtx);
using CrtMtxUnlockFn         = int32_t  (__fastcall*)(void* mtx);
using CrtThrowCErrorFn       = void     (__fastcall*)(int32_t code);

// Direct game helper typedefs
using ReserveU16ArrFn        = void     (__fastcall*)(void* arr, int32_t cap);
using CountryGetSysVisFn     = int32_t  (__fastcall*)(void* country, void* sys);
using CloakGetDetectFn       = int32_t  (__fastcall*)(void* cloak_mgr, uint32_t sys_handle);
using FleetCloakedOwnerFn    = bool     (__fastcall*)(const void* fleet, void* country);
using FleetIsCloakedToFn     = bool     (__fastcall*)(const void* fleet, void* country, int32_t detect_str);
using CountryGetRelTypeFn    = int32_t  (__fastcall*)(void* other_country, void* country);
using GalObjGetOwnerFn       = void*    (__fastcall*)(void* sys);
using CountryIsHostileFn     = bool     (__fastcall*)(void* owner, void* country);
using CountryGetIntelEntryFn = void*    (__fastcall*)(void* country, void* sys);
using GalObjSensorHelperFn   = bool     (__fastcall*)(void* sys, void* country, void* a3, uint8_t a4);
using CountryHasAccessToFn   = bool     (__fastcall*)(void* country, int32_t access_type, void* owner);
using CountryGetRelFlagsFn   = const uint32_t* (__fastcall*)(void* owner, void* out_tmp, void* country);
using FleetGetSystemFn       = void*    (__fastcall*)(const void* fleet);
using CountryCanSeeSysOfFltFn= bool     (__fastcall*)(void* country, const void* fleet, uint8_t med_intel);
using FleetGetSysHandleFn    = uint32_t*(__fastcall*)(uint32_t* out_h, const void* fleet);
using ModIdsPushBackFn       = void     (__fastcall*)(void* ids_arr, const int32_t* id_ptr);
using ModValsInsertAtFn      = void     (__fastcall*)(void* vals_arr, int32_t idx, const int32_t* id_ptr, const int64_t* val_ptr);

using ScopeGetCountryFn      = void*    (__fastcall*)(void* scope);
using ScopeCopyTargetsFn     = void     (__fastcall*)(void* dst_scope, const void* src_scope);
using ScopeValidateCountryFn = bool     (__fastcall*)(void* scope);
using ScopeCleanHelperFn     = void     (__fastcall*)(void* ptr);
using OperatorDeleteFn       = void     (__fastcall*)(void* ptr);

// ============================================================================
// Persistent CCD0 Worker Pool (for D2 Parallel Ship Recalc & S4D1 AnyRelation)
// ============================================================================
class DailyWorkerPoolV314 {
public:
    using RangeTaskFn = void (*)(uint32_t worker_id, uint32_t begin, uint32_t end, void* ctx) noexcept;

    bool init(uint32_t num_threads, uint64_t affinity_mask) {
        if (initialized_) return true;
        if (num_threads < 2) num_threads = 2;
        if (num_threads > 16) num_threads = 16;

        num_threads_   = num_threads;
        affinity_mask_ = affinity_mask;
        stop_.store(false, std::memory_order_relaxed);
        gen_.store(0, std::memory_order_relaxed);
        remaining_.store(0, std::memory_order_relaxed);
        dispatch_busy_.store(false, std::memory_order_relaxed);

        InitializeCriticalSectionAndSpinCount(&wake_cs_, 4000);
        InitializeConditionVariable(&wake_cv_);
        cs_init_ = true;

        const uint32_t bg_count = num_threads_ - 1;
        workers_.resize(bg_count);
        for (uint32_t i = 0; i < bg_count; ++i) {
            workers_[i].pool = this;
            workers_[i].id   = i + 1;
            HANDLE h = CreateThread(nullptr, 0, &DailyWorkerPoolV314::thread_proc, &workers_[i], 0, nullptr);
            if (!h) {
                shutdown(false);
                return false;
            }
            if (affinity_mask_ != 0) {
                SetThreadAffinityMask(h, static_cast<DWORD_PTR>(affinity_mask_));
            }
            workers_[i].handle = h;
        }
        initialized_ = true;
        return true;
    }

    void shutdown(bool process_terminating) {
        if (!cs_init_) return;
        if (!process_terminating) {
            EnterCriticalSection(&wake_cs_);
            stop_.store(true, std::memory_order_release);
            gen_.fetch_add(1, std::memory_order_acq_rel);
            WakeAllConditionVariable(&wake_cv_);
            LeaveCriticalSection(&wake_cs_);

            for (auto& w : workers_) {
                if (w.handle) {
                    WaitForSingleObject(w.handle, 2000);
                    CloseHandle(w.handle);
                    w.handle = nullptr;
                }
            }
            workers_.clear();
            DeleteCriticalSection(&wake_cs_);
        }
        cs_init_     = false;
        initialized_ = false;
    }

    bool is_initialized() const noexcept { return initialized_; }
    uint32_t num_threads() const noexcept { return initialized_ ? num_threads_ : 1u; }

    bool try_acquire_dispatch() noexcept {
        bool expected = false;
        return initialized_ &&
               dispatch_busy_.compare_exchange_strong(expected, true, std::memory_order_acquire);
    }

    void release_dispatch() noexcept {
        dispatch_busy_.store(false, std::memory_order_release);
    }

    void run_range_acquired(uint32_t total_items, uint32_t grain, RangeTaskFn fn, void* ctx) noexcept {
        if (!initialized_ || total_items == 0) return;
        if (grain == 0) grain = 1;

        task_fn_     = fn;
        task_ctx_    = ctx;
        total_items_ = total_items;
        grain_       = grain;
        next_idx_.store(0, std::memory_order_relaxed);

        const uint32_t bg_count = num_threads_ - 1;
        remaining_.store(static_cast<int32_t>(bg_count), std::memory_order_release);

        EnterCriticalSection(&wake_cs_);
        gen_.fetch_add(1, std::memory_order_acq_rel);
        WakeAllConditionVariable(&wake_cv_);
        LeaveCriticalSection(&wake_cs_);

        // Worker 0 executes chunks inline on the calling thread
        drain_chunks(0);

        // Spin-poll barrier for background CCD0 workers
        uint32_t spins = 0;
        while (remaining_.load(std::memory_order_acquire) > 0) {
            _mm_pause();
            if (++spins > 4096u) {
                SwitchToThread();
                spins = 2048u;
            }
        }
    }

private:
    struct WorkerSlot {
        DailyWorkerPoolV314* pool   = nullptr;
        uint32_t             id     = 0;
        HANDLE               handle = nullptr;
    };

    void drain_chunks(uint32_t worker_id) noexcept {
        const uint32_t total = total_items_;
        const uint32_t g     = grain_;
        RangeTaskFn    fn    = task_fn_;
        void*          ctx   = task_ctx_;
        for (;;) {
            uint32_t beg = next_idx_.fetch_add(g, std::memory_order_relaxed);
            if (beg >= total) break;
            uint32_t end = beg + g;
            if (end > total) end = total;
            fn(worker_id, beg, end, ctx);
        }
    }

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* slot = static_cast<WorkerSlot*>(param);
        DailyWorkerPoolV314* self = slot->pool;
        uint32_t seen_gen = 0;

        for (;;) {
            // Brief user-mode spin before condvar sleep for low-latency bursts
            bool woke = false;
            for (uint32_t s = 0; s < 512u; ++s) {
                uint32_t cur = self->gen_.load(std::memory_order_acquire);
                if (cur != seen_gen) {
                    seen_gen = cur;
                    woke = true;
                    break;
                }
                _mm_pause();
            }
            if (!woke) {
                EnterCriticalSection(&self->wake_cs_);
                while (self->gen_.load(std::memory_order_acquire) == seen_gen &&
                       !self->stop_.load(std::memory_order_acquire)) {
                    SleepConditionVariableCS(&self->wake_cv_, &self->wake_cs_, INFINITE);
                }
                seen_gen = self->gen_.load(std::memory_order_acquire);
                LeaveCriticalSection(&self->wake_cs_);
            }
            if (self->stop_.load(std::memory_order_acquire)) {
                return 0;
            }

            self->drain_chunks(slot->id);
            self->remaining_.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    bool                       initialized_   = false;
    bool                       cs_init_       = false;
    uint32_t                   num_threads_   = 1;
    uint64_t                   affinity_mask_ = 0;
    CRITICAL_SECTION           wake_cs_       = {};
    CONDITION_VARIABLE         wake_cv_       = {};
    std::vector<WorkerSlot>    workers_;

    std::atomic<bool>          stop_{false};
    std::atomic<bool>          dispatch_busy_{false};
    std::atomic<uint32_t>      gen_{0};
    std::atomic<uint32_t>      next_idx_{0};
    std::atomic<int32_t>       remaining_{0};

    RangeTaskFn                task_fn_       = nullptr;
    void*                      task_ctx_      = nullptr;
    uint32_t                   total_items_   = 0;
    uint32_t                   grain_         = 1;
};

// ============================================================================
// Module State & Telemetry Counters
// ============================================================================
struct DailyStateV314 {
    uintptr_t               exe_base               = 0;
    MtLogFn                 log_fn                 = nullptr;
    DWORD                   main_tid               = 0;
    bool                    enabled                = false;
    bool                    installed              = false;
    bool                    s3b_on                 = false;
    bool                    s4_on                  = false;
    bool                    s5_on                  = false;
    bool                    has_avx2               = false;
    bool                    verify_s3b             = false;
    bool                    verify_s4              = false;
    bool                    verify_s5              = false;
    uint32_t                hooks_ok               = 0;
    uint32_t                hooks_failed           = 0;

    // Original trampolines
    SectorHopBfsFn          orig_sector_hop_allow  = nullptr;
    SectorHopBfsFn          orig_sector_hop_strict = nullptr;
    ShipDailyPreHookFn      orig_ship_prehook      = nullptr;
    ShipRecalcStatsFn       orig_ship_recalc       = nullptr;
    ShipPostLoopFlushFn     orig_ship_post_flush   = nullptr;
    ModNodeGetValFn         orig_mod_node_get_val  = nullptr;
    ModApplyMultFn          orig_mod_apply_mult    = nullptr;
    CountrySysAccessFn      orig_country_sys_acc   = nullptr;
    AnyRelationEvalFn       orig_any_rel_eval      = nullptr;
    SensorPass2WrapFn       orig_sensor_pass2      = nullptr;
    RuleCanSeeFleetsFn      orig_rule_can_see_flt  = nullptr;
    CountryCanSeeFleetFn    orig_country_see_flt   = nullptr;
    ModNodeMgrUpdateFn      orig_mod_mgr_update    = nullptr;
    FleetUpdateShipStatsFn  orig_fleet_upd_stats   = nullptr;
    ModAddUnscaledFn        orig_mod_add_unscaled  = nullptr;
    ModAddScaledFn          orig_mod_add_scaled    = nullptr;
    ModNodeMarkDirtyFn      orig_mod_mark_dirty    = nullptr;
    ModNodeEnsureUpFn       orig_mod_ensure_up     = nullptr;
    ModNodeMergeParentFn    orig_mod_merge_parent  = nullptr;

    DailyWorkerPoolV314     pool;

    // D2 Ship defer batch state (main-thread owned during serial ship loop)
    bool                    in_ship_defer_window   = false;
    std::vector<uint32_t>   deferred_ship_handles;
    std::vector<void*>      resolved_ships_batch;
    std::vector<uint32_t>   defer_seen_stamp;
    uint32_t                defer_cur_stamp        = 1;

    // S4D3 Galaxy-once per-tick SystemBlocksSensors / CanSeeFleetsInSystem cache
    static constexpr size_t kMaxSystems            = 16384u;
    std::atomic<bool>       sys_rule_cache_active{false};
    std::atomic<uint8_t>    sys_rule_cache[kMaxSystems] = {};

    // S5C Modifier epoch & per-ship recalc epoch table
    static constexpr size_t kMaxTrackedShips       = 262144u;
    std::atomic<uint32_t>   mod_epoch{1};
    std::unique_ptr<std::atomic<uint32_t>[]> ship_recalc_epoch;

    // Telemetry
    std::atomic<uint64_t>   d1_calls{0};
    std::atomic<uint64_t>   d1_hop_rejects{0};
    std::atomic<uint64_t>   d1_bfs_hits{0};
    std::atomic<uint64_t>   d1_bfs_misses{0};

    std::atomic<uint64_t>   d2_batches{0};
    std::atomic<uint64_t>   d2_ships_parallel{0};
    std::atomic<uint64_t>   d2_ships_serial{0};

    std::atomic<uint64_t>   d3_get_val_calls{0};
    std::atomic<uint64_t>   d3_apply_mult_calls{0};

    std::atomic<uint64_t>   d4_calls{0};
    std::atomic<uint64_t>   d4_systems{0};
    std::atomic<uint64_t>   d4_owner_cache_hits{0};
    std::atomic<uint64_t>   d4_owner_cache_misses{0};

    std::atomic<uint64_t>   s4d1_calls{0};
    std::atomic<uint64_t>   s4d1_parallel_batches{0};
    std::atomic<uint64_t>   s4d1_relations_scanned{0};

    std::atomic<uint64_t>   s4d3_sys_rule_hits{0};
    std::atomic<uint64_t>   s4d3_sys_rule_misses{0};
    std::atomic<uint64_t>   s4d3_non_cloaked_fast{0};

    std::atomic<uint64_t>   s5c_fleet_update_calls{0};
    std::atomic<uint64_t>   s5c_ship_recalcs_skipped{0};

    std::atomic<uint64_t>   s5d_add_entry_calls{0};
    std::atomic<uint64_t>   s5d_bit29_rfo_avoided{0};
    std::atomic<uint64_t>   s5d_mark_dirty_leaf_skips{0};
    std::atomic<uint64_t>   s5d_ensure_clean_lock_skips{0};
    std::atomic<uint64_t>   s5d_merge_parent_fast_calls{0};

    std::atomic<uint64_t>   verify_checks{0};
    std::atomic<uint64_t>   verify_mismatches{0};
};

DailyStateV314 g_daily;

static bool detect_cpu_avx2() noexcept {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = ((info[2] & (1 << 27)) != 0) && ((info[2] & (1 << 28)) != 0);
    if (!osxsave) return false;
    if ((_xgetbv(0) & 0x6u) != 0x6u) return false;
    int info7[4] = {};
    __cpuidex(info7, 7, 0);
    return (info7[1] & (1 << 5)) != 0;
}

static void record_verify_mismatch(const char* tag) noexcept {
    uint64_t n = g_daily.verify_mismatches.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 16 && g_daily.log_fn) {
        g_daily.log_fn("[v314_daily][VERIFY MISMATCH #%llu] %s",
                       static_cast<unsigned long long>(n), tag);
    }
}

// ============================================================================
// Entity Pool Resolution Helpers (Exact v3.14 Slot Stride 16B & Handle Offsets)
// ============================================================================
static inline void* resolve_pool_entity(
    uintptr_t pool_global_addr,
    uintptr_t null_sentinel_addr,
    uint32_t  handle,
    size_t    entity_handle_off) noexcept
{
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(pool_global_addr);
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + daily_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + daily_rva::kPoolSlotsOff);
            void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
            if (obj && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(obj) + entity_handle_off) == handle) {
                return obj;
            }
        }
    }
    return *reinterpret_cast<void* const*>(null_sentinel_addr);
}

static inline bool call_vfn_bool(void* sub_obj, size_t vtable_byte_off) noexcept {
    auto* vtbl = *reinterpret_cast<uint8_t* const* const*>(sub_obj);
    using VFn = bool (__fastcall*)(void*);
    auto fn = reinterpret_cast<VFn>(*reinterpret_cast<void* const*>(
        reinterpret_cast<const uint8_t*>(vtbl) + vtable_byte_off));
    return fn(sub_obj);
}

// ============================================================================
// D1: Sector Hop-Distance O(1) Destination/Component Reject + TLS Binary-Heap A*
// ============================================================================
struct SectorHeapElem {
    uint16_t f;
    int16_t  idx;
};

struct TlsSectorBfsScratch {
    std::vector<uint32_t>       visit_stamp;
    std::vector<uint8_t>        state;    // valid when visit_stamp[i] == cur_gen: 1=open, 2=closed
    std::vector<int16_t>        heap_pos; // valid when state[i] == 1
    std::vector<uint16_t>       g_cost;
    std::vector<void*>          node_ptr;
    std::vector<SectorHeapElem> heap;
    uint32_t                    cur_gen = 1;

    void prepare(int32_t num_sys) {
        const size_t n = (num_sys > 0) ? static_cast<size_t>(num_sys) : 1u;
        if (visit_stamp.size() < n) {
            visit_stamp.assign(n, 0u);
            state.resize(n);
            heap_pos.resize(n);
            g_cost.resize(n);
            node_ptr.resize(n);
            heap.resize(n);
        }
        if (++cur_gen == 0) {
            std::fill(visit_stamp.begin(), visit_stamp.end(), 0u);
            cur_gen = 1;
        }
    }
};

static inline void sector_heap_sift_up(
    SectorHeapElem* heap,
    int16_t*        heap_pos,
    int32_t         pos) noexcept
{
    while (pos > 0) {
        const int32_t parent = (pos - 1) >> 1;
        if (heap[pos].f >= heap[parent].f) {
            break;
        }
        std::swap(heap[pos], heap[parent]);
        heap_pos[heap[pos].idx]    = static_cast<int16_t>(pos);
        heap_pos[heap[parent].idx] = static_cast<int16_t>(parent);
        pos = parent;
    }
}

static uint16_t run_live_sector_bfs(
    void*           src,
    void*           dst,
    uint16_t*       out_err,
    const uint32_t* p_country_id,
    void* const*    pp_sector,
    const uint16_t* p_max_jumps,
    bool            allow_unassigned) noexcept
{
    g_daily.d1_calls.fetch_add(1, std::memory_order_relaxed);

    if (src == dst) {
        g_daily.d1_bfs_hits.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    const uintptr_t base    = g_daily.exe_base;
    const uint8_t*  gs      = *reinterpret_cast<const uint8_t* const*>(base + daily_rva::kGameStatePtr);
    const int32_t   num_sys = *reinterpret_cast<const int32_t*>(gs + daily_rva::kGameStateActGalCountOff);
    const uint16_t  max_jmp = *p_max_jumps;
    const int32_t   src_idx = *reinterpret_cast<const int16_t*>(static_cast<const uint8_t*>(src) + daily_rva::kGalObjHandleOff);
    const int32_t   dst_idx = *reinterpret_cast<const int16_t*>(static_cast<const uint8_t*>(dst) + daily_rva::kGalObjHandleOff);

    const uintptr_t gal_pool_addr = base + daily_rva::kGalObjPoolPtr;
    const uintptr_t null_gal_addr = base + daily_rva::kNullGalObjPtr;
    const uint8_t*  gal_pool      = *reinterpret_cast<const uint8_t* const*>(gal_pool_addr);
    int32_t         pool_bound    = 0;
    if (gal_pool) {
        const uint32_t cap     = *reinterpret_cast<const uint32_t*>(gal_pool + daily_rva::kPoolCapOff);
        const int32_t  max_id  = *reinterpret_cast<const int32_t*>(gal_pool + daily_rva::kPoolMaxIdOff);
        const uint32_t id_lim  = (max_id >= 0) ? (static_cast<uint32_t>(max_id) + 1u) : 0u;
        const uint32_t bounded = (id_lim > 0u) ? (std::min<uint32_t>)(cap, id_lim) : cap;
        pool_bound = static_cast<int32_t>((std::min<uint32_t>)(bounded, 65536u));
    }

    const uint16_t* hop_vals = *reinterpret_cast<const uint16_t* const*>(base + daily_rva::kGlobalHopValuesPtr);
    const uint32_t* row_offs = *reinterpret_cast<const uint32_t* const*>(base + daily_rva::kGlobalHopRowOffPtr);
    const int32_t   row_sz   = *reinterpret_cast<const int32_t*>(base + daily_rva::kGlobalHopRowOffSize);
    const int32_t   hop_dim  = (row_sz > 0) ? (row_sz + 1) : 0;

    // Sparse CEntityPool<CGalacticObject> handle indices can exceed [gs + 0x544] (active system count).
    // Size scratch to the true handle upper bound, while keeping neighbor v_idx bounded by num_sys
    // to match vanilla 0x00713e8b / 0x0071351b.
    const int32_t handle_bound = (std::min<int32_t>)(
        65536, (std::max<int32_t>)({num_sys, pool_bound, hop_dim}));
    const int32_t nbr_bound = (std::min<int32_t>)(num_sys, handle_bound);

    if (num_sys <= 0 || handle_bound <= 0 ||
        src_idx < 0 || src_idx >= handle_bound)
    {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        g_daily.d1_bfs_misses.fetch_add(1, std::memory_order_relaxed);
        return daily_rva::kUnreachableHops;
    }

    const uint32_t country_id = *p_country_id;
    const void*    sector_obj = pp_sector ? *pp_sector : nullptr;
    const uint32_t want_sec   = sector_obj
        ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sector_obj) + daily_rva::kSectorHandleOff)
        : 0xFFFFFFFFu;

    // 1. O(1) Destination Bounds + Owner + Sector Predicate Reject (src != dst):
    // Any path reaching dst must step onto dst as a neighbor at 0x00713e85..0x00713f36,
    // which requires 0 <= dst_idx < num_sys, dst->owner == country_id, and matching sector.
    const auto*    dst_bytes = static_cast<const uint8_t*>(dst);
    const uint32_t dst_owner = *reinterpret_cast<const uint32_t*>(dst_bytes + daily_rva::kGalObjOwnerHandleOff);
    const uint32_t dst_sec   = *reinterpret_cast<const uint32_t*>(dst_bytes + daily_rva::kGalObjSectorOff);
    const bool     dst_sec_ok = allow_unassigned
        ? (dst_sec == 0xFFFFFFFFu || dst_sec == want_sec)
        : (dst_sec == want_sec);
    if (dst_idx < 0 || dst_idx >= nbr_bound || dst_owner != country_id || !dst_sec_ok) {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        g_daily.d1_hop_rejects.fetch_add(1, std::memory_order_relaxed);
        return daily_rva::kUnreachableHops;
    }

    // 2. O(1) Disconnected Hyperlane Component Reject:
    // Note: g_HopValues stores the hop count along the minimum-Euclidean-weight hyperlane path
    // (NOT unweighted minimum hops), so it may exceed unweighted hop distance by +1..2 on curved
    // constellations; ONLY 0xFFFF (completely disconnected hyperlane component) is a valid reject.
    uint16_t h_src = 0u;
    if (hop_vals && row_offs && row_sz > 0) {
        h_src = lookup_global_hop_v314(src_idx, dst_idx, hop_vals, row_offs, row_sz);
        if (src_idx < hop_dim && dst_idx < hop_dim && h_src == daily_rva::kUnreachableHops) {
            if (out_err) *out_err = daily_rva::kUnreachableHops;
            g_daily.d1_hop_rejects.fetch_add(1, std::memory_order_relaxed);
            return daily_rva::kUnreachableHops;
        }
    }

    // 3. Exact generation-stamped TLS indexed binary min-heap A* matching 0x00713a40 / 0x007130d0
    //    (f = uint16_t(g + h), eliminating 3x _alloca + 32 KB per-call stack zeroing).
    static thread_local TlsSectorBfsScratch tls_bfs;
    tls_bfs.prepare(handle_bound);
    const uint32_t gen = tls_bfs.cur_gen;

    uint32_t* const       vstamp   = tls_bfs.visit_stamp.data();
    uint8_t* const        vstate   = tls_bfs.state.data();
    int16_t* const        hpos     = tls_bfs.heap_pos.data();
    uint16_t* const       gcost    = tls_bfs.g_cost.data();
    void** const          nptr     = tls_bfs.node_ptr.data();
    SectorHeapElem* const heap     = tls_bfs.heap.data();

    vstamp[src_idx] = gen;
    vstate[src_idx] = 0u;
    gcost[src_idx]  = 0u;
    nptr[src_idx]   = src;
    hpos[src_idx]   = 0;
    heap[0]         = SectorHeapElem{ h_src, static_cast<int16_t>(src_idx) };
    int32_t heap_sz = 1;

    while (heap_sz > 0) {
        // Exact std::pop_heap + pop_back order matching 0x00713d40..0x00713e2e
        const int32_t        last   = heap_sz - 1;
        const SectorHeapElem popped = heap[0];
        heap[0]                     = heap[last];
        hpos[heap[0].idx]           = 0;

        int32_t pos = 0;
        for (;;) {
            const int32_t d2    = static_cast<int32_t>(static_cast<int16_t>(pos * 2));
            const int32_t right = d2 + 2;
            const int32_t left  = d2 + 1;
            int32_t       best  = pos;
            if (right < last && heap[right].f < heap[pos].f) {
                best = (heap[left].f < heap[right].f) ? left : right;
            } else if (left < last && heap[left].f < heap[pos].f) {
                best = left;
            } else {
                break;
            }
            std::swap(heap[pos], heap[best]);
            hpos[heap[pos].idx]  = static_cast<int16_t>(pos);
            hpos[heap[best].idx] = static_cast<int16_t>(best);
            pos = best;
        }
        heap_sz = last;

        const int32_t  u_idx  = popped.idx;
        vstate[u_idx]         = 2u;
        void*          u_ptr  = nptr[u_idx];
        const uint16_t u_hops = gcost[u_idx];

        if (u_ptr == dst) {
            g_daily.d1_bfs_hits.fetch_add(1, std::memory_order_relaxed);
            return u_hops;
        }
        if (u_hops > max_jmp) {
            continue;
        }

        const auto*   u_bytes  = static_cast<const uint8_t*>(u_ptr);
        const int32_t hl_count = *reinterpret_cast<const int32_t*>(u_bytes + daily_rva::kGalObjHyperlanesCountOff);
        if (hl_count <= 0) continue;

        const uint8_t* hl_data = *reinterpret_cast<const uint8_t* const*>(u_bytes + daily_rva::kGalObjHyperlanesDataOff);
        const uint16_t next_g  = static_cast<uint16_t>(u_hops + 1u);

        for (int32_t e = 0; e < hl_count; ++e) {
            const uint8_t* hl_entry = hl_data + static_cast<size_t>(e) * daily_rva::kHyperlaneStride;
            const int32_t  v_idx    = *reinterpret_cast<const int16_t*>(hl_entry + daily_rva::kHyperlaneTargetOff);
            if (v_idx < 0 || v_idx >= nbr_bound) continue;

            const uint8_t cur_st = (vstamp[v_idx] == gen) ? vstate[v_idx] : 0u;
            if (cur_st == 2u) continue;

            const uint32_t v_handle = *reinterpret_cast<const uint32_t*>(hl_entry + daily_rva::kHyperlaneTargetOff);
            void* v_ptr = resolve_pool_entity(gal_pool_addr, null_gal_addr, v_handle, daily_rva::kGalObjHandleOff);
            const auto* v_bytes = static_cast<const uint8_t*>(v_ptr);

            const uint32_t v_owner = *reinterpret_cast<const uint32_t*>(v_bytes + daily_rva::kGalObjOwnerHandleOff);
            if (v_owner != country_id) {
                vstamp[v_idx] = gen;
                vstate[v_idx] = 2u;
                continue;
            }
            const uint32_t v_sec = *reinterpret_cast<const uint32_t*>(v_bytes + daily_rva::kGalObjSectorOff);
            if (allow_unassigned) {
                if (v_sec != 0xFFFFFFFFu && v_sec != want_sec) {
                    vstamp[v_idx] = gen;
                    vstate[v_idx] = 2u;
                    continue;
                }
            } else {
                if (v_sec != want_sec) {
                    vstamp[v_idx] = gen;
                    vstate[v_idx] = 2u;
                    continue;
                }
            }

            if (cur_st == 1u) {
                if (next_g < gcost[v_idx]) {
                    gcost[v_idx] = next_g;
                    const uint16_t h_v = (v_ptr == dst)
                        ? 0u
                        : lookup_global_hop_v314(v_idx, dst_idx, hop_vals, row_offs, row_sz);
                    const int32_t v_pos = hpos[v_idx];
                    heap[v_pos].f       = static_cast<uint16_t>(next_g + h_v);
                    sector_heap_sift_up(heap, hpos, v_pos);
                }
            } else {
                vstamp[v_idx] = gen;
                vstate[v_idx] = 1u;
                nptr[v_idx]   = v_ptr;
                gcost[v_idx]  = next_g;
                const uint16_t h_v = (v_ptr == dst)
                    ? 0u
                    : lookup_global_hop_v314(v_idx, dst_idx, hop_vals, row_offs, row_sz);
                const int32_t v_pos = heap_sz++;
                heap[v_pos]         = SectorHeapElem{
                    static_cast<uint16_t>(next_g + h_v),
                    static_cast<int16_t>(v_idx)
                };
                hpos[v_idx] = static_cast<int16_t>(v_pos);
                sector_heap_sift_up(heap, hpos, v_pos);
            }
        }
    }

    if (out_err) *out_err = daily_rva::kUnreachableHops;
    g_daily.d1_bfs_misses.fetch_add(1, std::memory_order_relaxed);
    return daily_rva::kUnreachableHops;
}

static uint16_t __fastcall detour_sector_hop_allow_unassigned(
    void* src, void* dst, uint16_t* out_err,
    const uint32_t* p_country_id, void* const* pp_sector, const uint16_t* p_max_jumps)
{
    if (!g_daily.verify_s3b) {
        return run_live_sector_bfs(src, dst, out_err, p_country_id, pp_sector, p_max_jumps, true);
    }
    uint16_t orig_err = out_err ? *out_err : 0u;
    uint16_t fast_ret = run_live_sector_bfs(src, dst, out_err, p_country_id, pp_sector, p_max_jumps, true);
    uint16_t fast_err = out_err ? *out_err : 0u;
    uint16_t orig_ret = g_daily.orig_sector_hop_allow(src, dst, out_err ? &orig_err : nullptr,
                                                      p_country_id, pp_sector, p_max_jumps);
    g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
    if (fast_ret != orig_ret || fast_err != orig_err) {
        record_verify_mismatch("D1a_SectorHopAllowUnassigned");
        if (out_err) *out_err = orig_err;
        return orig_ret;
    }
    return fast_ret;
}

static uint16_t __fastcall detour_sector_hop_strict_sector(
    void* src, void* dst, uint16_t* out_err,
    const uint32_t* p_country_id, void* const* pp_sector, const uint16_t* p_max_jumps)
{
    if (!g_daily.verify_s3b) {
        return run_live_sector_bfs(src, dst, out_err, p_country_id, pp_sector, p_max_jumps, false);
    }
    uint16_t orig_err = out_err ? *out_err : 0u;
    uint16_t fast_ret = run_live_sector_bfs(src, dst, out_err, p_country_id, pp_sector, p_max_jumps, false);
    uint16_t fast_err = out_err ? *out_err : 0u;
    uint16_t orig_ret = g_daily.orig_sector_hop_strict(src, dst, out_err ? &orig_err : nullptr,
                                                       p_country_id, pp_sector, p_max_jumps);
    g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
    if (fast_ret != orig_ret || fast_err != orig_err) {
        record_verify_mismatch("D1b_SectorHopStrictSector");
        if (out_err) *out_err = orig_err;
        return orig_ret;
    }
    return fast_ret;
}

// ============================================================================
// D2: Parallel CShip::RecalculateStats Batch (1-Arg v3.14 ABI)
// ============================================================================
static inline void stamp_ship_recalc_epoch(const void* ship) noexcept {
    if (!g_daily.ship_recalc_epoch) return;
    const uint32_t sh  = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(ship) + daily_rva::kShipHandleOff);
    const uint32_t idx = sh & 0xFFFFFFu;
    if (idx < DailyStateV314::kMaxTrackedShips) {
        const uint32_t ep = g_daily.mod_epoch.load(std::memory_order_relaxed);
        g_daily.ship_recalc_epoch[idx].store(ep, std::memory_order_relaxed);
    }
}

static void d2_ship_recalc_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* ctx) noexcept {
    auto* ships = static_cast<void* const*>(ctx);
    ShipRecalcStatsFn orig_fn = g_daily.orig_ship_recalc;
    for (uint32_t i = beg; i < end; ++i) {
        if (i + 2 < end) {
            const char* pf = static_cast<const char*>(ships[i + 2]);
            _mm_prefetch(pf, _MM_HINT_T0);
            _mm_prefetch(pf + 0x188, _MM_HINT_T0);
            _mm_prefetch(pf + 0x760, _MM_HINT_T0);
        }
        void* ship = ships[i];
        orig_fn(ship);
        stamp_ship_recalc_epoch(ship);
    }
}

static void __fastcall detour_ship_daily_pfor_prehook(void* a1, int32_t a2, int32_t a3, int32_t a4) {
    g_daily.orig_ship_prehook(a1, a2, a3, a4);
    if (g_daily.s3b_on && GetCurrentThreadId() == g_daily.main_tid) {
        g_daily.deferred_ship_handles.clear();
        if (++g_daily.defer_cur_stamp == 0) {
            std::fill(g_daily.defer_seen_stamp.begin(), g_daily.defer_seen_stamp.end(), 0u);
            g_daily.defer_cur_stamp = 1;
        }
        g_daily.in_ship_defer_window = true;
    }
}

static void __fastcall detour_ship_recalc_stats(void* ship) {
    if (g_daily.in_ship_defer_window &&
        GetCurrentThreadId() == g_daily.main_tid &&
        reinterpret_cast<uintptr_t>(_ReturnAddress()) == g_daily.exe_base + daily_rva::kRetAddrShipDailyRecalc &&
        ship != nullptr)
    {
        const auto*    sb       = static_cast<const uint8_t*>(ship);
        const int64_t  cur_hull = *reinterpret_cast<const int64_t*>(sb + daily_rva::kShipCurHullOff);
        const int64_t  max_hull = *reinterpret_cast<const int64_t*>(sb + daily_rva::kShipMaxHullOff);
        const uint32_t sh       = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kShipHandleOff);
        const uint32_t idx      = sh & 0xFFFFFFu;

        // Only defer alive ships with positive hull/max_hull so 0x00a6d820 immediately
        // after 0x00a58da0 sees identical alive status before parallel flush.
        if (cur_hull > 0 && max_hull > 0 && idx < DailyStateV314::kMaxTrackedShips) {
            if (g_daily.defer_seen_stamp.size() <= idx) {
                g_daily.defer_seen_stamp.resize(static_cast<size_t>(idx) + 1024u, 0u);
            }
            if (g_daily.defer_seen_stamp[idx] != g_daily.defer_cur_stamp) {
                g_daily.defer_seen_stamp[idx] = g_daily.defer_cur_stamp;
                g_daily.deferred_ship_handles.push_back(sh);
            }
            return;
        }
    }

    g_daily.orig_ship_recalc(ship);
    if (ship) {
        stamp_ship_recalc_epoch(ship);
    }
}

static void __fastcall detour_ship_daily_post_loop_flush(void* a1) {
    if (g_daily.in_ship_defer_window &&
        GetCurrentThreadId() == g_daily.main_tid &&
        reinterpret_cast<uintptr_t>(_ReturnAddress()) == g_daily.exe_base + daily_rva::kRetAddrShipLoopEnd)
    {
        g_daily.in_ship_defer_window = false;
        g_daily.resolved_ships_batch.clear();

        const uintptr_t ship_pool_addr = g_daily.exe_base + daily_rva::kShipPoolPtr;
        const uintptr_t null_ship_addr = g_daily.exe_base + daily_rva::kNullShipPtr;
        void* const     null_ship      = *reinterpret_cast<void* const*>(null_ship_addr);

        for (uint32_t sh : g_daily.deferred_ship_handles) {
            void* ship = resolve_pool_entity(ship_pool_addr, null_ship_addr, sh, daily_rva::kShipHandleOff);
            if (!ship || ship == null_ship) continue;
            auto* sb = static_cast<uint8_t*>(ship);
            // Validate (ship + 0x08)->IsValid() [vfn +0x20] and (ship + 0x28)->IsAlive() [vfn +0x68]
            if (!call_vfn_bool(sb + 0x08, 0x20u)) continue;
            if (!call_vfn_bool(sb + 0x28, 0x68u)) continue;
            g_daily.resolved_ships_batch.push_back(ship);
        }
        g_daily.deferred_ship_handles.clear();

        const uint32_t n = static_cast<uint32_t>(g_daily.resolved_ships_batch.size());
        if (n > 0) {
            g_daily.d2_batches.fetch_add(1, std::memory_order_relaxed);
            if (n >= 16u && g_daily.pool.try_acquire_dispatch()) {
                const uint32_t nt    = g_daily.pool.num_threads();
                const uint32_t grain = std::max<uint32_t>(8u, (n + nt * 4u - 1u) / (nt * 4u));
                g_daily.pool.run_range_acquired(n, grain, &d2_ship_recalc_worker,
                                                g_daily.resolved_ships_batch.data());
                g_daily.pool.release_dispatch();
                g_daily.d2_ships_parallel.fetch_add(n, std::memory_order_relaxed);
            } else {
                d2_ship_recalc_worker(0, 0, n, g_daily.resolved_ships_batch.data());
                g_daily.d2_ships_serial.fetch_add(n, std::memory_order_relaxed);
            }
        }
    }

    g_daily.orig_ship_post_flush(a1);
}

// ============================================================================
// D3: AVX2 CModifierNode::GetModifierValue & CModifier::ApplyMultModifier
// ============================================================================
static int64_t* __fastcall detour_mod_node_get_modifier_value(
    const void* mod_node, int64_t* out_val, int32_t mod_id)
{
    g_daily.d3_get_val_calls.fetch_add(1, std::memory_order_relaxed);

    const auto*    nb     = static_cast<const uint8_t*>(mod_node);
    const int32_t  count  = *reinterpret_cast<const int32_t*>(nb + daily_rva::kModNodeCountOff);
    int64_t        result = 0;

    if (count > 0) {
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(nb + daily_rva::kModNodeIdsPtrOff);
        const int32_t  idx = mod_find_id_avx2(ids, count, mod_id, g_daily.has_avx2);
        if (idx >= 0) {
            const int64_t* vals16 = *reinterpret_cast<const int64_t* const*>(nb + daily_rva::kModNodeValsPtrOff);
            const int64_t  raw    = vals16[static_cast<size_t>(idx) * 2u];
            const uint8_t* defs   = *reinterpret_cast<const uint8_t* const*>(g_daily.exe_base + daily_rva::kModDefsTablePtr);
            result = mod_clamp_val_v314(raw, mod_id, defs);
        }
    }

    if (g_daily.verify_s3b) {
        int64_t orig_val = 0;
        g_daily.orig_mod_node_get_val(mod_node, &orig_val, mod_id);
        g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
        if (orig_val != result) {
            record_verify_mismatch("D3a_CModNodeGetModifierValue");
            *out_val = orig_val;
            return out_val;
        }
    }

    *out_val = result;
    return out_val;
}

static int64_t* __fastcall detour_mod_apply_mult_modifier(
    int64_t* out_val, const int64_t* min_clamp_ptr, const void* mod, int32_t mod_id, uint8_t subtract_mode)
{
    g_daily.d3_apply_mult_calls.fetch_add(1, std::memory_order_relaxed);

    const auto*   mb    = static_cast<const uint8_t*>(mod);
    const int32_t count = *reinterpret_cast<const int32_t*>(mb + daily_rva::kModCountOff);
    int64_t       val   = 0;

    if (count > 0) {
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(mb + daily_rva::kModIdsPtrOff);
        const int32_t  idx = mod_find_id_avx2(ids, count, mod_id, g_daily.has_avx2);
        if (idx >= 0) {
            const int64_t* vals16 = *reinterpret_cast<const int64_t* const*>(mb + daily_rva::kModValsPtrOff);
            const int64_t  raw    = vals16[static_cast<size_t>(idx) * 2u];
            const uint8_t* defs   = *reinterpret_cast<const uint8_t* const*>(g_daily.exe_base + daily_rva::kModDefsTablePtr);
            val = mod_clamp_val_v314(raw, mod_id, defs);
        }
    }

    int64_t res = (subtract_mode != 0)
        ? (daily_rva::kFixedPointOne - val)
        : (daily_rva::kFixedPointOne + val);
    if (*min_clamp_ptr > res) {
        res = *min_clamp_ptr;
    }

    if (g_daily.verify_s3b) {
        int64_t orig_val = 0;
        g_daily.orig_mod_apply_mult(&orig_val, min_clamp_ptr, mod, mod_id, subtract_mode);
        g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
        if (orig_val != res) {
            record_verify_mismatch("D3b_CModApplyMultModifier");
            *out_val = orig_val;
            return out_val;
        }
    }

    *out_val = res;
    return out_val;
}

// ============================================================================
// D4: CCountry::UpdateSystemAccessCache (0x0056a270)
// ============================================================================
struct AccessOwnerMemoTable {
    static constexpr size_t kCap  = 2048u; // power of 2 (covers >500 empires at <25% load)
    static constexpr size_t kMask = kCap - 1u;

    struct Slot {
        const void* owner;
        uint32_t    gen;
        uint16_t    access_bits; // bits 8..13
    };

    Slot     slots[kCap] = {};
    uint32_t cur_gen     = 1;

    void begin_country() noexcept {
        if (++cur_gen == 0) {
            std::memset(slots, 0, sizeof(slots));
            cur_gen = 1;
        }
    }

    bool lookup(const void* owner, uint16_t* out_bits) const noexcept {
        size_t h = (reinterpret_cast<uintptr_t>(owner) >> 6) * 0x9E3779B97F4A7C15ULL;
        size_t idx = (h >> 53) & kMask;
        for (size_t step = 0; step < kCap; ++step) {
            const Slot& s = slots[(idx + step) & kMask];
            if (s.gen != cur_gen) return false;
            if (s.owner == owner) {
                *out_bits = s.access_bits;
                return true;
            }
        }
        return false;
    }

    void insert(const void* owner, uint16_t bits) noexcept {
        size_t h = (reinterpret_cast<uintptr_t>(owner) >> 6) * 0x9E3779B97F4A7C15ULL;
        size_t idx = (h >> 53) & kMask;
        for (size_t step = 0; step < kCap; ++step) {
            Slot& s = slots[(idx + step) & kMask];
            if (s.gen != cur_gen || s.owner == owner) {
                s.owner       = owner;
                s.gen         = cur_gen;
                s.access_bits = bits;
                return;
            }
        }
    }
};

struct TlsSysHandleTable {
    struct Entry {
        uint32_t gen;
        uint32_t full_handle;
    };
    std::vector<Entry> blocked;
    std::vector<Entry> restricted;
    uint32_t           cur_gen = 1;

    void populate(int32_t max_len,
                  const uint32_t* blocked_ptr, int32_t blocked_cnt,
                  const uint32_t* restrict_ptr, int32_t restrict_cnt)
    {
        const size_t cap = (max_len > 0) ? static_cast<size_t>(max_len) + 1u : 1u;
        if (blocked.size() < cap)    blocked.assign(cap, Entry{0, 0});
        if (restricted.size() < cap) restricted.assign(cap, Entry{0, 0});
        if (++cur_gen == 0) {
            std::fill(blocked.begin(), blocked.end(), Entry{0, 0});
            std::fill(restricted.begin(), restricted.end(), Entry{0, 0});
            cur_gen = 1;
        }
        for (int32_t i = 0; i < blocked_cnt; ++i) {
            const uint32_t h   = blocked_ptr[i];
            const uint32_t idx = h & 0xFFFFFFu;
            if (idx < blocked.size()) {
                blocked[idx] = Entry{cur_gen, h};
            }
        }
        for (int32_t i = 0; i < restrict_cnt; ++i) {
            const uint32_t h   = restrict_ptr[i];
            const uint32_t idx = h & 0xFFFFFFu;
            if (idx < restricted.size()) {
                restricted[idx] = Entry{cur_gen, h};
            }
        }
    }

    inline bool is_blocked(uint32_t sys_handle) const noexcept {
        const uint32_t idx = sys_handle & 0xFFFFFFu;
        return idx < blocked.size() && blocked[idx].gen == cur_gen && blocked[idx].full_handle == sys_handle;
    }

    inline bool is_restricted(uint32_t sys_handle) const noexcept {
        const uint32_t idx = sys_handle & 0xFFFFFFu;
        return idx < restricted.size() && restricted[idx].gen == cur_gen && restricted[idx].full_handle == sys_handle;
    }
};

static void run_country_update_sys_access(void* country) {
    g_daily.d4_calls.fetch_add(1, std::memory_order_relaxed);

    const uintptr_t base = g_daily.exe_base;
    auto*           cb   = static_cast<uint8_t*>(country);
    uint8_t*        gs   = *reinterpret_cast<uint8_t* const*>(base + daily_rva::kGameStatePtr);
    uint8_t*        arr  = cb + daily_rva::kCountrySysAccessArrOff;

    // 1. Resize & zero country->sys_access_cache [country + 0x1b0]
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
    const uint8_t* galaxy   = *reinterpret_cast<const uint8_t* const*>(gs + daily_rva::kGameStateGalaxyPtrOff);
    const int32_t  target_n = *reinterpret_cast<const int32_t*>(galaxy + daily_rva::kGalaxyMaxSysIdOff) + 1;

    if (target_n > 0) {
        auto reserve_u16 = reinterpret_cast<ReserveU16ArrFn>(base + daily_rva::kReserveUint16Array);
        reserve_u16(arr, target_n);
        uint16_t* data = *reinterpret_cast<uint16_t* const*>(arr + 0x08u);
        int32_t   cur  = *reinterpret_cast<const int32_t*>(arr + 0x14u);
        if (cur < target_n) {
            std::memset(data + cur, 0, static_cast<size_t>(target_n - cur) * sizeof(uint16_t));
            *reinterpret_cast<int32_t*>(arr + 0x14u) = target_n;
        }
    } else {
        *reinterpret_cast<int32_t*>(arr + 0x14u) = target_n;
    }

    const int32_t act_sys_cnt = *reinterpret_cast<const int32_t*>(gs + daily_rva::kGameStateActGalCountOff);
    if (act_sys_cnt <= 0) return;

    g_daily.d4_systems.fetch_add(static_cast<uint64_t>(act_sys_cnt), std::memory_order_relaxed);

    // 2. Build O(1) generation-safe blocked & restricted system tables + lazy owner access memo table
    static thread_local std::unique_ptr<AccessOwnerMemoTable> tls_owner_memo_ptr;
    if (!tls_owner_memo_ptr) {
        tls_owner_memo_ptr = std::make_unique<AccessOwnerMemoTable>();
    }
    AccessOwnerMemoTable& tls_owner_memo = *tls_owner_memo_ptr;
    static thread_local TlsSysHandleTable tls_sys_tbl;
    tls_owner_memo.begin_country();

    const int32_t   blocked_cnt  = *reinterpret_cast<const int32_t*>(cb + daily_rva::kCountryBlockedCountOff);
    const uint32_t* blocked_ptr  = (blocked_cnt > 0)
        ? *reinterpret_cast<const uint32_t* const*>(cb + daily_rva::kCountryBlockedDataOff) : nullptr;
    const int32_t   restrict_cnt = *reinterpret_cast<const int32_t*>(cb + daily_rva::kCountryRestrictCountOff);
    const uint32_t* restrict_ptr = (restrict_cnt > 0)
        ? *reinterpret_cast<const uint32_t* const*>(cb + daily_rva::kCountryRestrictDataOff) : nullptr;
    const uint32_t  arr_len_u32  = static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(arr + 0x14u));

    tls_sys_tbl.populate(static_cast<int32_t>(arr_len_u32), blocked_ptr, blocked_cnt, restrict_ptr, restrict_cnt);

    auto get_sys_vis        = reinterpret_cast<CountryGetSysVisFn>(base + daily_rva::kCountryGetSysVis);
    auto get_cloak_detect   = reinterpret_cast<CloakGetDetectFn>(base + daily_rva::kCountryGetCloakDetect);
    auto flt_cloaked_owner  = reinterpret_cast<FleetCloakedOwnerFn>(base + daily_rva::kFleetIsCloakedOwnerCheck);
    auto get_rel_type       = reinterpret_cast<CountryGetRelTypeFn>(base + daily_rva::kCountryGetRelationType);
    auto gal_get_owner      = reinterpret_cast<GalObjGetOwnerFn>(base + daily_rva::kGalObjGetOwner);
    auto country_is_hostile = reinterpret_cast<CountryIsHostileFn>(base + daily_rva::kCountryIsHostileTo);
    auto get_intel_entry    = reinterpret_cast<CountryGetIntelEntryFn>(base + daily_rva::kCountryGetIntelEntry);
    auto gal_sensor_helper  = reinterpret_cast<GalObjSensorHelperFn>(base + daily_rva::kGalObjCheckSensorHelper);
    auto has_access_to      = reinterpret_cast<CountryHasAccessToFn>(base + daily_rva::kCountryHasAccessTo);

    const uintptr_t gal_pool_addr     = base + daily_rva::kGalObjPoolPtr;
    const uintptr_t null_gal_addr     = base + daily_rva::kNullGalObjPtr;
    const uintptr_t fleet_pool_addr   = base + daily_rva::kFleetPoolPtr;
    const uintptr_t null_fleet_addr   = base + daily_rva::kNullFleetPtr;
    const uintptr_t country_pool_addr = base + daily_rva::kCountryPoolPtr;
    const uintptr_t null_country_addr = base + daily_rva::kNullCountryPtr;
    const uintptr_t sb_pool_addr      = base + daily_rva::kStarbasePoolPtr;
    const uintptr_t null_sb_addr      = base + daily_rva::kNullStarbasePtr;

    const uint32_t* act_sys_handles   = *reinterpret_cast<const uint32_t* const*>(gs + daily_rva::kGameStateActGalDataOff);
    const int32_t   sensor_cnt        = *reinterpret_cast<const int32_t*>(cb + daily_rva::kCountrySensorCountOff);
    const int32_t   player_cnt        = *reinterpret_cast<const int32_t*>(cb + daily_rva::kCountryPlayerCountOff);

    uint64_t local_hits   = 0;
    uint64_t local_misses = 0;

    for (int32_t i = 0; i < act_sys_cnt; ++i) {
        if (i + 2 < act_sys_cnt) {
            void* pf_sys = resolve_pool_entity(gal_pool_addr, null_gal_addr, act_sys_handles[i + 2], daily_rva::kGalObjHandleOff);
            _mm_prefetch(static_cast<const char*>(pf_sys), _MM_HINT_T0);
            _mm_prefetch(static_cast<const char*>(pf_sys) + 0x940, _MM_HINT_T0);
            _mm_prefetch(static_cast<const char*>(pf_sys) + 0xc70, _MM_HINT_T0);
        }

        void* sys = resolve_pool_entity(gal_pool_addr, null_gal_addr, act_sys_handles[i], daily_rva::kGalObjHandleOff);
        if (!call_vfn_bool(sys, 0x08u)) continue;

        auto*          sb         = static_cast<uint8_t*>(sys);
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kGalObjHandleOff);
        const uint32_t sys_id     = sys_handle & 0xFFFFFFu;
        if (sys_id > arr_len_u32) continue;

        // Bit 0: 0x00569ce0 (IsSystemBlocked: owner != country && sys_handle in country->blocked_systems)
        uint16_t flags = 0;
        const uint32_t raw_owner_h = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kGalObjOwnerHandleOff);
        void* direct_owner = resolve_pool_entity(country_pool_addr, null_country_addr, raw_owner_h, daily_rva::kCountryHandleOff);
        if (direct_owner != country && blocked_cnt > 0 && tls_sys_tbl.is_blocked(sys_handle)) {
            flags |= 0x0001u;
        }

        // Bit 1: Hostile presence / visibility check (when country->sensor_count [0x5c] != 0)
        int32_t cached_vis = -1;
        if (sensor_cnt != 0) {
            cached_vis = get_sys_vis(country, sys);
            bool handled_high_vis = false;
            if (cached_vis >= 3 && call_vfn_bool(sys, 0x08u)) {
                handled_high_vis = true;
                const int32_t cloak_det = get_cloak_detect(cb + daily_rva::kCountryCloakDetectOff, sys_handle);
                const int32_t flt_cnt   = *reinterpret_cast<const int32_t*>(sb + daily_rva::kGalObjFleetsCountOff);
                void*         found_flt = *reinterpret_cast<void* const*>(null_fleet_addr);

                if (flt_cnt > 0) {
                    const uint32_t* flt_handles = *reinterpret_cast<const uint32_t* const*>(sb + daily_rva::kGalObjFleetsDataOff);
                    void* const     null_flt    = found_flt;
                    for (int32_t f = 0; f < flt_cnt; ++f) {
                        void* flt = resolve_pool_entity(fleet_pool_addr, null_fleet_addr, flt_handles[f], daily_rva::kFleetHandleOff);
                        auto* fb  = static_cast<uint8_t*>(flt);
                        const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + daily_rva::kFleetShipCountOff);
                        if (ship_cnt != 0) {
                            const int32_t alive_cnt = ship_cnt - *reinterpret_cast<const int32_t*>(fb + daily_rva::kFleetDeadCountOff);
                            const int32_t dis_cnt   = *reinterpret_cast<const int32_t*>(fb + daily_rva::kFleetDisabledTotalOff);
                            if (dis_cnt > 0 && dis_cnt >= alive_cnt) continue;
                        }
                        const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fb + daily_rva::kFleetFlagsOff);
                        if ((fflags & 0x28u) != 0) continue;
                        if (*reinterpret_cast<const int32_t*>(fb + daily_rva::kFleetDeadCountOff) >= ship_cnt) continue;

                        if (fb[daily_rva::kFleetIsCloakedByteOff] != 0) {
                            if (flt_cloaked_owner(flt, country)) {
                                const uint8_t* cdata = *reinterpret_cast<const uint8_t* const*>(fb + daily_rva::kFleetCloakDataPtrOff);
                                if (cloak_det < *reinterpret_cast<const int32_t*>(cdata + 0x08u)) {
                                    continue;
                                }
                            }
                        }

                        const uint8_t state_b = fb[daily_rva::kFleetStateByteOff];
                        if (((fflags >> 4) & 1u) == 0 && state_b != 0) continue;

                        if (((fflags >> 10) & 1u) != 0 && ((fflags >> 1) & 1u) == 0) {
                            if (state_b == 4) continue;
                            if (*reinterpret_cast<const int64_t*>(fb + daily_rva::kFleetPowerOff) <= 0 && state_b != 0) continue;
                        } else {
                            if (state_b != 0) continue;
                        }

                        const uint32_t f_owner_h = *reinterpret_cast<const uint32_t*>(fb + daily_rva::kFleetOwnerHandleOff);
                        void* f_owner = resolve_pool_entity(country_pool_addr, null_country_addr, f_owner_h, daily_rva::kCountryHandleOff);
                        if (get_rel_type(f_owner, country) == 3) {
                            found_flt = flt;
                            break;
                        }
                        (void)null_flt;
                    }
                }
                if (call_vfn_bool(static_cast<uint8_t*>(found_flt) + 0x08u, 0x20u)) {
                    flags |= 0x0002u;
                }
            }

            if (!handled_high_vis) {
                // Vanilla calls 0x00535da0 again at 0x0056a56f; reuse cached_vis (pure read)!
                if (cached_vis >= 1) {
                    void* sys_owner = gal_get_owner(sys);
                    if (country_is_hostile(sys_owner, country)) {
                        flags |= 0x0002u;
                    } else if (player_cnt != 0 && *reinterpret_cast<const uint8_t*>(base + daily_rva::kGlobalAiObserveFlag) == 0) {
                        void* intel = get_intel_entry(country, sys);
                        if (intel && *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(intel) + 0x24u) != 0) {
                            flags |= 0x0002u;
                        }
                    } else {
                        if (gal_sensor_helper(sys, country, nullptr, 0)) {
                            flags |= 0x0002u;
                        }
                    }
                }
            }
        }

        // Bit 2: Fog-of-war unexplored bit
        if (*reinterpret_cast<const int32_t*>(base + daily_rva::kGlobalFowFlag) == 1) {
            const int32_t vis = (cached_vis >= 0) ? cached_vis : get_sys_vis(country, sys);
            if (vis < 1) {
                flags |= 0x0004u;
            }
        }

        // Bit 3: Restricted system bit (O(1) generation-safe handle table)
        if (restrict_cnt > 0 && tls_sys_tbl.is_restricted(sys_handle)) {
            flags |= 0x0008u;
        }

        // Bit 4: Starbase inhibitor bit
        const uint32_t sb_h = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kGalObjStarbaseHandleOff);
        void* starbase = resolve_pool_entity(sb_pool_addr, null_sb_addr, sb_h, daily_rva::kStarbaseHandleOff);
        if (call_vfn_bool(static_cast<uint8_t*>(starbase) + 0x08u, 0x08u)) {
            const uint8_t* sb_sub = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(starbase) + daily_rva::kStarbaseSubPtrOff);
            if (((*reinterpret_cast<const uint32_t*>(sb_sub + 0x38u)) >> 3) & 1u) {
                flags |= 0x0010u;
            }
        }

        // Bits 8..13: Memoized 6x HasAccessTo(country, 0..5, owner) per unique owner pointer!
        void*    owner      = gal_get_owner(sys);
        uint16_t owner_bits = 0;
        if (tls_owner_memo.lookup(owner, &owner_bits)) {
            ++local_hits;
        } else {
            ++local_misses;
            for (int32_t acc = 0; acc < 6; ++acc) {
                if (has_access_to(country, acc, owner)) {
                    owner_bits |= static_cast<uint16_t>(1u << (acc + 8));
                }
            }
            tls_owner_memo.insert(owner, owner_bits);
        }
        flags |= owner_bits;

        uint16_t* out_data = *reinterpret_cast<uint16_t* const*>(arr + 0x08u);
        out_data[sys_id]   = flags;
    }

    g_daily.d4_owner_cache_hits.fetch_add(local_hits, std::memory_order_relaxed);
    g_daily.d4_owner_cache_misses.fetch_add(local_misses, std::memory_order_relaxed);
}

static void __fastcall detour_country_update_sys_access_cache(void* country) {
    if (!g_daily.verify_s3b) {
        run_country_update_sys_access(country);
        return;
    }

    run_country_update_sys_access(country);

    auto*           cb       = static_cast<uint8_t*>(country);
    uint8_t*        arr      = cb + daily_rva::kCountrySysAccessArrOff;
    const int32_t   fast_len = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const uint16_t* fast_ptr = *reinterpret_cast<const uint16_t* const*>(arr + 0x08u);
    std::vector<uint16_t> fast_copy;
    if (fast_len > 0 && fast_ptr) {
        fast_copy.assign(fast_ptr, fast_ptr + fast_len);
    }

    g_daily.orig_country_sys_acc(country);

    const int32_t   orig_len = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const uint16_t* orig_ptr = *reinterpret_cast<const uint16_t* const*>(arr + 0x08u);
    g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
    if (orig_len != fast_len ||
        (orig_len > 0 && std::memcmp(fast_copy.data(), orig_ptr, static_cast<size_t>(orig_len) * sizeof(uint16_t)) != 0))
    {
        record_verify_mismatch("D4_CountryUpdateSysAccess");
    }
}

// ============================================================================
// S4D1: Parallel CAnyRelationTrigger::Evaluate (0x0157baf0)
// ============================================================================
struct alignas(16) EventScopeRawV314 {
    uint8_t bytes[0x90];
};

static void init_child_scope_v314(EventScopeRawV314* out_s, const void* parent_scope) noexcept {
    const uintptr_t base = g_daily.exe_base;
    uint8_t*        p    = out_s->bytes;
    std::memset(p, 0, sizeof(out_s->bytes));

    *reinterpret_cast<uintptr_t*>(p + 0x00u) = base + daily_rva::kScopeVtable;
    *reinterpret_cast<uint32_t*>(p + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(p + 0x30u)     = p;
    *reinterpret_cast<void**>(p + 0x38u)     = p;
    *reinterpret_cast<void**>(p + 0x40u)     = p;
    *reinterpret_cast<uint32_t*>(p + 0x68u)  = 0xE5F10AFAu;
    *reinterpret_cast<uintptr_t*>(p + 0x70u) = base + daily_rva::kScopeVecVtable;

    auto copy_targets = reinterpret_cast<ScopeCopyTargetsFn>(base + daily_rva::kScopeCopyTargets);
    copy_targets(p, parent_scope);

    const auto* pb = static_cast<const uint8_t*>(parent_scope);
    *reinterpret_cast<const void**>(p + 0x30u) = *reinterpret_cast<const void* const*>(pb + 0x30u);
    *reinterpret_cast<const void**>(p + 0x38u) = *reinterpret_cast<const void* const*>(pb + 0x38u);
    *reinterpret_cast<const void**>(p + 0x40u) = parent_scope;
}

static void destroy_child_scope_v314(EventScopeRawV314* s) noexcept {
    const uintptr_t base   = g_daily.exe_base;
    uint8_t*        p      = s->bytes;
    auto vec_destroy       = reinterpret_cast<ScopeCleanHelperFn>(base + daily_rva::kScopeVecDestroy);
    auto extra_str_destroy = reinterpret_cast<ScopeCleanHelperFn>(base + daily_rva::kScopeExtraStrVecDestroy);
    auto map_clear         = reinterpret_cast<ScopeCleanHelperFn>(base + daily_rva::kScopeMapClear);
    auto op_delete         = reinterpret_cast<OperatorDeleteFn>(base + daily_rva::kOperatorDelete);

    *reinterpret_cast<uintptr_t*>(p + 0x70u) = base + daily_rva::kScopeVecVtable;
    vec_destroy(p + 0x70u);
    if (void* buf78 = *reinterpret_cast<void**>(p + 0x78u)) {
        op_delete(buf78);
        *reinterpret_cast<void**>(p + 0x78u) = nullptr;
    }

    for (size_t off : {size_t(0x60u), size_t(0x58u), size_t(0x50u)}) {
        if (void* sub = *reinterpret_cast<void**>(p + off)) {
            auto* vtbl = *reinterpret_cast<void* const* const*>(sub);
            using DtorFn = void (__fastcall*)(void*, uint32_t);
            reinterpret_cast<DtorFn>(vtbl[0])(sub, 1u);
        }
    }

    if (uint8_t* extra = *reinterpret_cast<uint8_t**>(p + 0x48u)) {
        extra_str_destroy(extra + 0x38u);
        const uintptr_t map_vtbl = base + daily_rva::kScopeMapVtable;

        *reinterpret_cast<uintptr_t*>(extra + 0x18u) = map_vtbl;
        map_clear(extra + 0x18u);
        if (void* m20 = *reinterpret_cast<void**>(extra + 0x20u)) {
            op_delete(m20);
            *reinterpret_cast<void**>(extra + 0x20u) = nullptr;
        }

        *reinterpret_cast<uintptr_t*>(extra + 0x00u) = map_vtbl;
        map_clear(extra);
        if (void* m08 = *reinterpret_cast<void**>(extra + 0x08u)) {
            op_delete(m08);
            *reinterpret_cast<void**>(extra + 0x08u) = nullptr;
        }

        op_delete(extra);
    }
}

struct AnyRelTaskCtx {
    const void*           trigger;
    const void*           parent_scope;
    const uint32_t*       rel_handles;
    std::atomic<uint32_t> hit_index;
};

static void s4d1_any_rel_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto* ctx = static_cast<AnyRelTaskCtx*>(raw_ctx);
    if (beg >= ctx->hit_index.load(std::memory_order_acquire)) {
        return;
    }

    EventScopeRawV314 child;
    init_child_scope_v314(&child, ctx->parent_scope);
    uint8_t* p = child.bytes;

    auto validate_country = reinterpret_cast<ScopeValidateCountryFn>(g_daily.exe_base + daily_rva::kScopeValidateCountry);
    auto* trig_vtbl       = *reinterpret_cast<uint8_t* const* const*>(ctx->trigger);
    using EvalChildrenFn  = bool (__fastcall*)(const void*, void*);
    auto eval_children    = reinterpret_cast<EvalChildrenFn>(
        *reinterpret_cast<void* const*>(reinterpret_cast<const uint8_t*>(trig_vtbl) + 0xF8u));

    for (uint32_t i = beg; i < end; ++i) {
        if (i >= ctx->hit_index.load(std::memory_order_relaxed)) {
            break;
        }
        *reinterpret_cast<uint64_t*>(p + 0x08u) = daily_rva::kScopeTypeCountryV314;
        *reinterpret_cast<uint32_t*>(p + 0x10u) = ctx->rel_handles[i];
        *reinterpret_cast<uint64_t*>(p + 0x14u) = 0ULL;
        *reinterpret_cast<uint64_t*>(p + 0x1Cu) = 0ULL;

        if (validate_country(p) && eval_children(ctx->trigger, p)) {
            uint32_t cur = ctx->hit_index.load(std::memory_order_relaxed);
            while (i < cur && !ctx->hit_index.compare_exchange_weak(cur, i, std::memory_order_release, std::memory_order_relaxed)) {
            }
            break;
        }
    }

    destroy_child_scope_v314(&child);
}

static bool __fastcall detour_any_relation_trigger_eval(const void* trigger, void* parent_scope) {
    g_daily.s4d1_calls.fetch_add(1, std::memory_order_relaxed);

    const uintptr_t base = g_daily.exe_base;
    // Fall back to vanilla if script profiler is active
    if (*reinterpret_cast<const uint8_t*>(base + daily_rva::kScriptProfilerFlag) != 0) {
        return g_daily.orig_any_rel_eval(trigger, parent_scope);
    }

    auto get_country = reinterpret_cast<ScopeGetCountryFn>(base + daily_rva::kScopeGetCountry);
    void* country    = get_country(parent_scope);
    const auto* cb   = static_cast<const uint8_t*>(country);
    const int32_t rel_cnt = *reinterpret_cast<const int32_t*>(cb + daily_rva::kCountryRelationsCountOff);

    if (rel_cnt < 16 || !g_daily.pool.try_acquire_dispatch()) {
        return g_daily.orig_any_rel_eval(trigger, parent_scope);
    }

    // Snapshot relation handles just like vanilla 0x0157bb67..0x0157bb91
    static thread_local std::vector<uint32_t> tls_rel_copy;
    const uint32_t* src_rels = *reinterpret_cast<const uint32_t* const*>(cb + daily_rva::kCountryRelationsDataOff);
    tls_rel_copy.assign(src_rels, src_rels + rel_cnt);

    AnyRelTaskCtx task_ctx{
        trigger,
        parent_scope,
        tls_rel_copy.data(),
        std::atomic<uint32_t>{static_cast<uint32_t>(rel_cnt)}
    };

    const uint32_t n     = static_cast<uint32_t>(rel_cnt);
    const uint32_t nt    = g_daily.pool.num_threads();
    const uint32_t grain = std::max<uint32_t>(4u, (n + nt * 2u - 1u) / (nt * 2u));

    g_daily.pool.run_range_acquired(n, grain, &s4d1_any_rel_worker, &task_ctx);
    g_daily.pool.release_dispatch();

    g_daily.s4d1_parallel_batches.fetch_add(1, std::memory_order_relaxed);
    g_daily.s4d1_relations_scanned.fetch_add(n, std::memory_order_relaxed);

    const bool fast_res = (task_ctx.hit_index.load(std::memory_order_acquire) < n);

    if (g_daily.verify_s4) {
        const bool orig_res = g_daily.orig_any_rel_eval(trigger, parent_scope);
        g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
        if (orig_res != fast_res) {
            record_verify_mismatch("S4D1_AnyRelationTriggerEval");
            return orig_res;
        }
    }
    return fast_res;
}

// ============================================================================
// S4D3: Galaxy-Once System Sensor Rule Cache + Non-Cloaked CanSeeFleet Fast Path
// ============================================================================
static void __fastcall detour_sensor_pass2_wrapper(
    void* a1, int32_t a2, uint8_t a3, void* a4,
    const int32_t* a5, const int32_t* a6, const int32_t* a7)
{
    if (GetCurrentThreadId() == g_daily.main_tid) {
        std::memset(g_daily.sys_rule_cache, 0, sizeof(g_daily.sys_rule_cache));
        g_daily.sys_rule_cache_active.store(true, std::memory_order_release);
        g_daily.orig_sensor_pass2(a1, a2, a3, a4, a5, a6, a7);
        g_daily.sys_rule_cache_active.store(false, std::memory_order_release);
        return;
    }
    g_daily.orig_sensor_pass2(a1, a2, a3, a4, a5, a6, a7);
}

static bool __fastcall detour_rule_can_see_fleets_in_system(void* rule_mgr, void* sys) {
    if (!sys || !g_daily.sys_rule_cache_active.load(std::memory_order_acquire)) {
        return g_daily.orig_rule_can_see_flt(rule_mgr, sys);
    }

    const int32_t sys_idx = *reinterpret_cast<const int16_t*>(static_cast<const uint8_t*>(sys) + daily_rva::kGalObjHandleOff);
    if (sys_idx < 0 || static_cast<size_t>(sys_idx) >= DailyStateV314::kMaxSystems) {
        return g_daily.orig_rule_can_see_flt(rule_mgr, sys);
    }

    const uint8_t cached = g_daily.sys_rule_cache[static_cast<size_t>(sys_idx)].load(std::memory_order_acquire);
    if (cached != 0) {
        g_daily.s4d3_sys_rule_hits.fetch_add(1, std::memory_order_relaxed);
        const bool fast_res = (cached == 2u);
        if (g_daily.verify_s4) {
            const bool orig_res = g_daily.orig_rule_can_see_flt(rule_mgr, sys);
            g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
            if (orig_res != fast_res) {
                record_verify_mismatch("S4D3b_RuleCanSeeFleetsInSys");
                return orig_res;
            }
        }
        return fast_res;
    }

    g_daily.s4d3_sys_rule_misses.fetch_add(1, std::memory_order_relaxed);
    const bool res = g_daily.orig_rule_can_see_flt(rule_mgr, sys);
    g_daily.sys_rule_cache[static_cast<size_t>(sys_idx)].store(res ? 2u : 1u, std::memory_order_release);
    return res;
}

static bool run_country_can_see_fleet_fast(void* country, const void* fleet, uint8_t /*med_intel*/) {
    auto* fb_mut = const_cast<uint8_t*>(static_cast<const uint8_t*>(fleet));
    if (!call_vfn_bool(fb_mut + 0x08u, 0x20u)) return false;

    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fb_mut + daily_rva::kFleetFlagsOff);
    if (((fflags >> 5) & 1u) != 0) return false;

    const auto*    cb      = static_cast<const uint8_t*>(country);
    const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(fb_mut + daily_rva::kFleetOwnerHandleOff);
    if (owner_h == *reinterpret_cast<const uint32_t*>(cb + daily_rva::kCountryHandleOff)) {
        return true;
    }

    const uintptr_t base  = g_daily.exe_base;
    void*           owner = resolve_pool_entity(base + daily_rva::kCountryPoolPtr,
                                                base + daily_rva::kNullCountryPtr,
                                                owner_h, daily_rva::kCountryHandleOff);
    bool share_sensors = (owner == country);
    if (!share_sensors) {
        uint64_t tmp = 0;
        auto get_rel_flags = reinterpret_cast<CountryGetRelFlagsFn>(base + daily_rva::kCountryGetRelationEntry);
        const uint32_t* rel_f = get_rel_flags(owner, &tmp, country);
        share_sensors = (((*rel_f) >> 3) & 1u) != 0;
    }
    if (share_sensors) {
        const uint8_t* tech_sub = *reinterpret_cast<const uint8_t* const*>(
            static_cast<const uint8_t*>(owner) + daily_rva::kCountryTechFlagPtrOff);
        if (((*reinterpret_cast<const uint32_t*>(tech_sub + 0x38u)) >> 9) & 1u) {
            return true;
        }
    }

    auto flt_get_sys = reinterpret_cast<FleetGetSystemFn>(base + daily_rva::kFleetGetSystem);
    void* sys        = flt_get_sys(fleet);
    void* rule_mgr   = *reinterpret_cast<void* const*>(base + daily_rva::kGameRuleManagerPtr);
    // Call through detour_rule_can_see_fleets_in_system so S4D3b cache is hit!
    if (detour_rule_can_see_fleets_in_system(rule_mgr, sys)) {
        return true;
    }

    auto can_see_sys = reinterpret_cast<CountryCanSeeSysOfFltFn>(base + daily_rva::kCountryCanSeeFleetSys);
    if (!can_see_sys(country, fleet, 0)) {
        return false;
    }

    // Fast path: non-cloaked fleets (byte [fleet + 0x1041] == 0) NEVER trigger cloak hide
    // (0x00abc6c0 returns false immediately when [fleet + 0x1041] == 0), skipping
    // 0x00b74cb0 + 0x0089dfe0 + 0x00abc6c0 completely!
    if (fb_mut[daily_rva::kFleetIsCloakedByteOff] == 0) {
        g_daily.s4d3_non_cloaked_fast.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    uint32_t sys_h = 0;
    auto get_sys_h    = reinterpret_cast<FleetGetSysHandleFn>(base + daily_rva::kFleetGetSystemHandle);
    auto get_det      = reinterpret_cast<CloakGetDetectFn>(base + daily_rva::kCountryGetCloakDetect);
    auto is_cloaked   = reinterpret_cast<FleetIsCloakedToFn>(base + daily_rva::kFleetIsCloakedTo);
    get_sys_h(&sys_h, fleet);
    const int32_t det = get_det(static_cast<uint8_t*>(country) + daily_rva::kCountryCloakDetectOff, sys_h);
    return !is_cloaked(fleet, country, det);
}

static bool __fastcall detour_country_can_see_fleet(void* country, const void* fleet, uint8_t med_intel) {
    const bool fast_res = run_country_can_see_fleet_fast(country, fleet, med_intel);
    if (g_daily.verify_s4) {
        const bool orig_res = g_daily.orig_country_see_flt(country, fleet, med_intel);
        g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
        if (orig_res != fast_res) {
            record_verify_mismatch("S4D3c_CountryCanSeeFleet");
            return orig_res;
        }
    }
    return fast_res;
}

// ============================================================================
// S5C: Epoch-Tracked Duplicate CShip::RecalculateStats Skip in CFleet::UpdateShipStats
// ============================================================================
static void __fastcall detour_mod_node_mgr_update(void* mgr, uint8_t flag) {
    const int32_t dirty_cnt = mgr ? *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mgr) + 0x1Cu) : 1;
    g_daily.orig_mod_mgr_update(mgr, flag);
    if (dirty_cnt > 0) {
        uint32_t next_ep = g_daily.mod_epoch.fetch_add(1, std::memory_order_acq_rel) + 1u;
        if (next_ep == 0 && g_daily.ship_recalc_epoch) {
            for (size_t i = 0; i < DailyStateV314::kMaxTrackedShips; ++i) {
                g_daily.ship_recalc_epoch[i].store(0, std::memory_order_relaxed);
            }
            g_daily.mod_epoch.store(1, std::memory_order_release);
        }
    }
}

static void __fastcall detour_fleet_update_ship_stats(void* fleet, uint8_t skip_recalc) {
    g_daily.s5c_fleet_update_calls.fetch_add(1, std::memory_order_relaxed);

    auto* fb = static_cast<uint8_t*>(fleet);
    *reinterpret_cast<uint64_t*>(fb + daily_rva::kFleetDeadCountOff) = 0ULL;
    *reinterpret_cast<uint64_t*>(fb + daily_rva::kFleetMiaCountOff)  = 0ULL;

    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + daily_rva::kFleetShipCountOff);
    if (ship_cnt <= 0) return;

    const uintptr_t ship_pool_addr = g_daily.exe_base + daily_rva::kShipPoolPtr;
    const uintptr_t null_ship_addr = g_daily.exe_base + daily_rva::kNullShipPtr;
    const uint32_t* ship_handles   = *reinterpret_cast<const uint32_t* const*>(fb + daily_rva::kFleetShipsDataOff);
    const uint32_t  cur_ep         = g_daily.mod_epoch.load(std::memory_order_acquire);

    uint64_t skipped = 0;
    for (int32_t i = 0; i < ship_cnt; ++i) {
        const uint32_t sh   = ship_handles[i];
        void*          ship = resolve_pool_entity(ship_pool_addr, null_ship_addr, sh, daily_rva::kShipHandleOff);
        auto*          sb   = static_cast<uint8_t*>(ship);

        if (!call_vfn_bool(sb + 0x28u, 0x68u)) {
            ++(*reinterpret_cast<int32_t*>(fb + daily_rva::kFleetDeadCountOff));
            continue;
        }

        uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kShipFlagsOff);
        bool     b5_or_8 = (((sflags >> 5) & 1u) != 0) || (((sflags >> 8) & 1u) != 0);
        if (b5_or_8) {
            ++(*reinterpret_cast<int32_t*>(fb + daily_rva::kFleetDisabledOrMiaOff));
            sflags = *reinterpret_cast<const uint32_t*>(sb + daily_rva::kShipFlagsOff);
        }
        if (((sflags >> 8) & 1u) != 0) {
            ++(*reinterpret_cast<int32_t*>(fb + daily_rva::kFleetMiaCountOff));
            ++(*reinterpret_cast<int32_t*>(fb + daily_rva::kFleetDisabledTotalOff));
        } else if (b5_or_8) {
            ++(*reinterpret_cast<int32_t*>(fb + daily_rva::kFleetDisabledTotalOff));
        }

        if (skip_recalc != 0) continue;

        const uint32_t idx = sh & 0xFFFFFFu;
        const bool can_skip =
            g_daily.ship_recalc_epoch != nullptr &&
            idx < DailyStateV314::kMaxTrackedShips &&
            g_daily.ship_recalc_epoch[idx].load(std::memory_order_relaxed) == cur_ep &&
            sb[daily_rva::kShipDirtyByteOff] == 0 &&
            sb[daily_rva::kShipModNode1Off + daily_rva::kModNodeDirtyByteOff] == 0 &&
            sb[daily_rva::kShipModNode2Off + daily_rva::kModNodeDirtyByteOff] == 0 &&
            ((sflags & 0x200u) == 0);

        if (can_skip) {
            if (g_daily.verify_s5) {
                uint8_t snap_hp[0x18];
                uint8_t snap_st[0x60];
                std::memcpy(snap_hp, sb + 0x150u, sizeof(snap_hp));
                std::memcpy(snap_st, sb + 0x760u, sizeof(snap_st));
                g_daily.orig_ship_recalc(ship);
                g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
                if (std::memcmp(snap_hp, sb + 0x150u, sizeof(snap_hp)) != 0 ||
                    std::memcmp(snap_st, sb + 0x760u, sizeof(snap_st)) != 0)
                {
                    record_verify_mismatch("S5C3_CFleetUpdateShipStats");
                }
            }
            ++skipped;
            continue;
        }

        g_daily.orig_ship_recalc(ship);
        stamp_ship_recalc_epoch(ship);
    }

    if (skipped > 0) {
        g_daily.s5c_ship_recalcs_skipped.fetch_add(skipped, std::memory_order_relaxed);
    }
}

// ============================================================================
// S5D: AVX2 + Zero-RFO Bit-29 CModifier::AddEntry* & Leaf MarkDirtyEntry Skip
// ============================================================================
static inline void mark_mod_def_used_zero_rfo(uint8_t* defs_base, int32_t mod_id) noexcept {
    auto* flags_ptr = reinterpret_cast<volatile LONG*>(
        defs_base + static_cast<size_t>(static_cast<int64_t>(mod_id)) * daily_rva::kModDefStride + daily_rva::kModDefFlagsOff);
    if ((static_cast<uint32_t>(*flags_ptr) & daily_rva::kModDefUsedFlagBit) != 0u) {
        g_daily.s5d_bit29_rfo_avoided.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    _InterlockedOr(flags_ptr, static_cast<LONG>(daily_rva::kModDefUsedFlagBit));
}

static void __fastcall detour_mod_add_entry_unscaled(void* dst_mod, const void* entry) {
    g_daily.s5d_add_entry_calls.fetch_add(1, std::memory_order_relaxed);

    auto*          mb       = static_cast<uint8_t*>(dst_mod);
    const auto*    eb       = static_cast<const uint8_t*>(entry);
    const int32_t  mod_id   = *reinterpret_cast<const int32_t*>(eb + 0x08u);
    const uint32_t cat_mask = *reinterpret_cast<const uint32_t*>(mb + daily_rva::kModCatMaskOff);
    uint8_t*       defs     = *reinterpret_cast<uint8_t* const*>(g_daily.exe_base + daily_rva::kModDefsTablePtr);

    if (cat_mask != 0) {
        const uint32_t def_cat = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<size_t>(static_cast<int64_t>(mod_id)) * daily_rva::kModDefStride + daily_rva::kModDefCategoryOff);
        if ((def_cat & cat_mask) == 0) {
            return;
        }
    }

    const int64_t add_val = *reinterpret_cast<const int64_t*>(eb);
    const int32_t count   = *reinterpret_cast<const int32_t*>(mb + daily_rva::kModCountOff);
    if (count > 0) {
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(mb + daily_rva::kModIdsPtrOff);
        const int32_t  idx = mod_find_id_avx2(ids, count, mod_id, g_daily.has_avx2);
        if (idx >= 0) {
            int64_t* vals16 = *reinterpret_cast<int64_t* const*>(mb + daily_rva::kModValsPtrOff);
            vals16[static_cast<size_t>(idx) * 2u] += add_val;
            return;
        }
    }

    auto ids_push    = reinterpret_cast<ModIdsPushBackFn>(g_daily.exe_base + daily_rva::kModIdsPushBack);
    auto vals_insert = reinterpret_cast<ModValsInsertAtFn>(g_daily.exe_base + daily_rva::kModValsInsertAt);
    int32_t id_copy  = mod_id;
    int64_t val_copy = add_val;
    ids_push(mb + 0x08u, &id_copy);
    const int32_t vals_cnt = *reinterpret_cast<const int32_t*>(mb + 0x44u);
    vals_insert(mb + 0x30u, vals_cnt, &id_copy, &val_copy);
    mark_mod_def_used_zero_rfo(defs, mod_id);
}

static void __fastcall detour_mod_add_entry_scaled(void* dst_mod, const void* entry, int64_t scale) {
    g_daily.s5d_add_entry_calls.fetch_add(1, std::memory_order_relaxed);

    auto*          mb       = static_cast<uint8_t*>(dst_mod);
    const auto*    eb       = static_cast<const uint8_t*>(entry);
    const int32_t  mod_id   = *reinterpret_cast<const int32_t*>(eb + 0x08u);
    const uint32_t cat_mask = *reinterpret_cast<const uint32_t*>(mb + daily_rva::kModCatMaskOff);
    uint8_t*       defs     = *reinterpret_cast<uint8_t* const*>(g_daily.exe_base + daily_rva::kModDefsTablePtr);

    if (cat_mask != 0) {
        const uint32_t def_cat = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<size_t>(static_cast<int64_t>(mod_id)) * daily_rva::kModDefStride + daily_rva::kModDefCategoryOff);
        if ((def_cat & cat_mask) == 0) {
            return;
        }
    }

    const int64_t raw_val    = *reinterpret_cast<const int64_t*>(eb);
    const int64_t scaled_val = mod_scale_fixed_v314(raw_val, scale);
    const int32_t count      = *reinterpret_cast<const int32_t*>(mb + daily_rva::kModCountOff);

    if (g_daily.verify_s5) {
        g_daily.verify_checks.fetch_add(1, std::memory_order_relaxed);
    }

    if (count > 0) {
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(mb + daily_rva::kModIdsPtrOff);
        const int32_t  idx = mod_find_id_avx2(ids, count, mod_id, g_daily.has_avx2);
        if (idx >= 0) {
            int64_t* vals16 = *reinterpret_cast<int64_t* const*>(mb + daily_rva::kModValsPtrOff);
            vals16[static_cast<size_t>(idx) * 2u] += scaled_val;
            return;
        }
    }

    auto ids_push    = reinterpret_cast<ModIdsPushBackFn>(g_daily.exe_base + daily_rva::kModIdsPushBack);
    auto vals_insert = reinterpret_cast<ModValsInsertAtFn>(g_daily.exe_base + daily_rva::kModValsInsertAt);
    int32_t id_copy  = mod_id;
    int64_t val_copy = scaled_val;
    ids_push(mb + 0x08u, &id_copy);
    const int32_t vals_cnt = *reinterpret_cast<const int32_t*>(mb + 0x44u);
    vals_insert(mb + 0x30u, vals_cnt, &id_copy, &val_copy);
    mark_mod_def_used_zero_rfo(defs, mod_id);
}

static void __fastcall detour_mod_node_mark_dirty_entry(void* mod_node) {
    const auto* nb = static_cast<const uint8_t*>(mod_node);
    if (*reinterpret_cast<const int32_t*>(nb + daily_rva::kModNodeIdOff) == -1) {
        return;
    }
    // O(1) lock-free leaf skip: when dirty_byte [+0x138] != 0 and children_count [+0x134] <= 0,
    // both 0x0014beb0 and 0x0014c250 inside 0x0014c2e0 are 100% no-ops, avoiding _Mtx_lock(node + 0xd0)!
    if (nb[daily_rva::kModNodeDirtyByteOff] != 0 &&
        *reinterpret_cast<const int32_t*>(nb + daily_rva::kModNodeChildrenCountOff) <= 0)
    {
        g_daily.s5d_mark_dirty_leaf_skips.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_daily.orig_mod_mark_dirty(mod_node);
}

static void* __fastcall detour_mod_node_ensure_up_to_date(void* mod_node) {
    const auto* nb = static_cast<const uint8_t*>(mod_node);
    if (*reinterpret_cast<const int32_t*>(nb + daily_rva::kModNodeIdOff) == -1) {
        return mod_node;
    }
    // X-Ray #2 fix (25,273 worker OS kernel mutex stalls!):
    // In 0x001bd140, dirty_byte [+0x138] remains 1 throughout the entire rebuild of [node + 0x10]
    // and is only cleared to 0 at 0x001bd234 AFTER 100% of modifier arrays are written.
    // On x86-64 TSO, an acquire-load of dirty_byte == 0 guarantees [node + 0x10] is completely
    // up-to-date without touching _Mtx_lock(node + 0xd0)!
    const uint8_t dirty = static_cast<uint8_t>(
        __iso_volatile_load8(reinterpret_cast<const volatile char*>(nb + daily_rva::kModNodeDirtyByteOff)));
    _ReadWriteBarrier();
    if (dirty == 0) {
        g_daily.s5d_ensure_clean_lock_skips.fetch_add(1, std::memory_order_relaxed);
        return mod_node;
    }
    return g_daily.orig_mod_ensure_up(mod_node);
}

static int32_t __fastcall detour_mod_node_merge_parent(
    void* dst_node, void* src_node, const int64_t* scale_ptr, uint32_t cat_mask)
{
    g_daily.s5d_merge_parent_fast_calls.fetch_add(1, std::memory_order_relaxed);

    const uintptr_t base       = g_daily.exe_base;
    auto            mtx_lock   = reinterpret_cast<CrtMtxLockFn>(base + daily_rva::kCrtMtxLock);
    auto            mtx_unlock = reinterpret_cast<CrtMtxUnlockFn>(base + daily_rva::kCrtMtxUnlock);
    auto            throw_err  = reinterpret_cast<CrtThrowCErrorFn>(base + daily_rva::kCrtThrowCError);
    auto            add_mod    = reinterpret_cast<ModAddModifierFn>(base + daily_rva::kModAddModifier);
    auto            ins_child  = reinterpret_cast<ModChildrenInsertAtFn>(base + daily_rva::kModNodeChildrenInsertAt);

    auto* dst_b = static_cast<uint8_t*>(dst_node);
    auto* src_b = static_cast<uint8_t*>(src_node);

    // Preserve exact lock order (dst->mutex then src->mutex), while eliminating:
    //   1) 2x redundant recursive _Mtx_lock(src->mutex) inside 0x001bd140 when src is clean,
    //   2) 1x redundant recursive _Mtx_lock(dst->mutex) inside 0x0020fd80, and
    //   3) O(N=5000+) scalar children_ids scan under contended src->mutex (replaced by 8-wide AVX2!).
    int32_t rc1 = mtx_lock(dst_b + daily_rva::kModNodeMutexOff);
    if (rc1 != 0) throw_err(rc1);

    int32_t rc2 = mtx_lock(src_b + daily_rva::kModNodeMutexOff);
    if (rc2 != 0) throw_err(rc2);

    if (*reinterpret_cast<const int32_t*>(src_b + daily_rva::kModNodeIdOff) != -1 &&
        src_b[daily_rva::kModNodeDirtyByteOff] != 0)
    {
        ModNodeEnsureUpFn ensure_fn = g_daily.orig_mod_ensure_up
            ? g_daily.orig_mod_ensure_up
            : reinterpret_cast<ModNodeEnsureUpFn>(base + daily_rva::kModNodeEnsureUpToDate);
        ensure_fn(src_node);
    } else {
        g_daily.s5d_ensure_clean_lock_skips.fetch_add(1, std::memory_order_relaxed);
    }

    add_mod(dst_b + daily_rva::kModNodeModSubOff,
            src_b + daily_rva::kModNodeModSubOff,
            *scale_ptr, cat_mask, 0u, nullptr);

    const int32_t dst_id    = *reinterpret_cast<const int32_t*>(dst_b + daily_rva::kModNodeIdOff);
    const int32_t child_cnt = *reinterpret_cast<const int32_t*>(src_b + daily_rva::kModNodeChildrenCountOff);
    int32_t found_idx = -1;
    if (child_cnt > 0) {
        const int32_t* child_ids = *reinterpret_cast<const int32_t* const*>(src_b + daily_rva::kModNodeChildrenDataOff);
        found_idx = mod_find_id_avx2(child_ids, child_cnt, dst_id, g_daily.has_avx2);
    }
    if (found_idx < 0) {
        ins_child(src_b + daily_rva::kModNodeChildrenVecOff,
                  child_cnt,
                  reinterpret_cast<const int32_t*>(dst_b + daily_rva::kModNodeIdOff));
    }

    mtx_unlock(src_b + daily_rva::kModNodeMutexOff);
    return mtx_unlock(dst_b + daily_rva::kModNodeMutexOff);
}

} // namespace

// ============================================================================
// Public Standalone Building Blocks & Verify Table
// ============================================================================
size_t get_v314_daily_verify_table(const DailyHookVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kDailyVerifyTable;
    }
    return sizeof(kDailyVerifyTable) / sizeof(kDailyVerifyTable[0]);
}

int32_t mod_find_id_scalar(const int32_t* ids, int32_t count, int32_t target_id) noexcept {
    if (!ids || count <= 0) return -1;
    for (int32_t i = 0; i < count; ++i) {
        if (ids[i] == target_id) return i;
    }
    return -1;
}

int32_t mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target_id, bool use_avx2) noexcept {
    if (!ids || count <= 0) return -1;
    int32_t i = 0;
    if (use_avx2 && count >= 8) {
        const __m256i needle = _mm256_set1_epi32(target_id);
        const int32_t limit  = count & ~7;
        for (; i < limit; i += 8) {
            const __m256i v    = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i cmp  = _mm256_cmpeq_epi32(v, needle);
            const int     mask = _mm256_movemask_ps(_mm256_castsi256_ps(cmp));
            if (mask != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(mask));
                return i + static_cast<int32_t>(bit);
            }
        }
    }
    for (; i < count; ++i) {
        if (ids[i] == target_id) return i;
    }
    return -1;
}

int64_t mod_clamp_val_v314(int64_t raw_val, int32_t mod_id, const uint8_t* mod_defs_base) noexcept {
    if (!mod_defs_base || mod_id < 0) return raw_val;
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(
        mod_defs_base + static_cast<size_t>(mod_id) * daily_rva::kModDefStride + daily_rva::kModDefFlagsOff);
    if (((flags >> 5) & 1u) != 0) {
        if (raw_val < 0) return 0;
        if (raw_val > daily_rva::kFixedPointOne) return daily_rva::kFixedPointOne;
    }
    return raw_val;
}

int64_t mod_scale_fixed_v314(int64_t val, int64_t scale) noexcept {
    // Matches 0x0020ff69..0x0020ff93:
    // prod = int64_t(uint64_t(val) * uint64_t(scale)) (64-bit wrapping imul, followed by magic / 100000)
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(val) * static_cast<uint64_t>(scale));
    int64_t hi = 0;
    _mul128(prod, 0x29F16B11C6D1E109LL, &hi);
    const int64_t q = hi >> 14;
    return q + static_cast<int64_t>(static_cast<uint64_t>(q) >> 63);
}

uint16_t lookup_global_hop_v314(
    int32_t         idx_a,
    int32_t         idx_b,
    const uint16_t* hop_values,
    const uint32_t* row_offsets,
    int32_t         row_off_size) noexcept
{
    if (idx_a == idx_b) return 0;
    if (!hop_values || !row_offsets || row_off_size <= 0) return 0;
    const int32_t dim = row_off_size + 1;
    int32_t lo = idx_a;
    int32_t hi = idx_b;
    if (lo > hi) std::swap(lo, hi);
    if (lo < 0 || hi >= dim) return 0; // Matches 0x00845e70 (out-of-bounds returns 0, NOT 0xFFFF)
    const size_t flat_idx = static_cast<size_t>(row_offsets[lo]) - static_cast<size_t>(lo) + static_cast<size_t>(hi - 1);
    return hop_values[flat_idx];
}

uint16_t solve_sector_bfs_v314(
    int32_t                         src_idx,
    int32_t                         dst_idx,
    uint16_t*                       out_err,
    uint32_t                        country_id,
    uint32_t                        want_sector_id,
    uint16_t                        max_jumps,
    bool                            allow_unassigned,
    const SyntheticSectorGraphNode* nodes,
    int32_t                         num_nodes,
    uint16_t                        global_hop_lower_bound) noexcept
{
    if (src_idx == dst_idx) return 0;
    if (!nodes || num_nodes <= 0 || src_idx < 0 || src_idx >= num_nodes || dst_idx < 0 || dst_idx >= num_nodes) {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }
    if (static_cast<uint32_t>(global_hop_lower_bound) > static_cast<uint32_t>(max_jumps) + 1u) {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }

    std::vector<uint8_t>  visited(static_cast<size_t>(num_nodes), 0u);
    std::vector<uint16_t> dist(static_cast<size_t>(num_nodes), 0u);
    std::vector<int32_t>  q(static_cast<size_t>(num_nodes));

    size_t head = 0;
    size_t tail = 0;
    visited[static_cast<size_t>(src_idx)] = 1u;
    dist[static_cast<size_t>(src_idx)]    = 0u;
    q[tail++]                             = src_idx;

    while (head < tail) {
        const int32_t  u      = q[head++];
        const uint16_t u_hops = dist[static_cast<size_t>(u)];
        if (u == dst_idx) {
            return u_hops;
        }
        if (u_hops > max_jumps) {
            continue;
        }
        const auto& un = nodes[u];
        for (int32_t e = 0; e < un.neighbor_count; ++e) {
            const int32_t v = un.neighbors[e];
            if (v < 0 || v >= num_nodes || visited[static_cast<size_t>(v)]) continue;
            visited[static_cast<size_t>(v)] = 1u;

            const auto& vn = nodes[v];
            if (vn.owner_id != country_id) continue;
            if (allow_unassigned) {
                if (vn.sector_id != 0xFFFFFFFFu && vn.sector_id != want_sector_id) continue;
            } else {
                if (vn.sector_id != want_sector_id) continue;
            }
            dist[static_cast<size_t>(v)] = static_cast<uint16_t>(u_hops + 1u);
            q[tail++]                    = v;
        }
    }

    if (out_err) *out_err = daily_rva::kUnreachableHops;
    return daily_rva::kUnreachableHops;
}

DailyV314StatsSnapshot get_v314_daily_stats() noexcept {
    DailyV314StatsSnapshot s;
    s.enabled                   = g_daily.enabled;
    s.installed                 = g_daily.installed;
    s.s3b_enabled               = g_daily.s3b_on;
    s.s4_enabled                = g_daily.s4_on;
    s.s5_enabled                = g_daily.s5_on;
    s.hooks_ok                  = g_daily.hooks_ok;
    s.hooks_failed              = g_daily.hooks_failed;
    s.worker_threads            = g_daily.pool.num_threads();
    s.has_avx2                  = g_daily.has_avx2;

    s.d1_calls                  = g_daily.d1_calls.load(std::memory_order_relaxed);
    s.d1_hop_rejects            = g_daily.d1_hop_rejects.load(std::memory_order_relaxed);
    s.d1_bfs_hits               = g_daily.d1_bfs_hits.load(std::memory_order_relaxed);
    s.d1_bfs_misses             = g_daily.d1_bfs_misses.load(std::memory_order_relaxed);

    s.d2_batches                = g_daily.d2_batches.load(std::memory_order_relaxed);
    s.d2_ships_parallel         = g_daily.d2_ships_parallel.load(std::memory_order_relaxed);
    s.d2_ships_serial           = g_daily.d2_ships_serial.load(std::memory_order_relaxed);

    s.d3_get_val_calls          = g_daily.d3_get_val_calls.load(std::memory_order_relaxed);
    s.d3_apply_mult_calls       = g_daily.d3_apply_mult_calls.load(std::memory_order_relaxed);

    s.d4_calls                  = g_daily.d4_calls.load(std::memory_order_relaxed);
    s.d4_systems                = g_daily.d4_systems.load(std::memory_order_relaxed);
    s.d4_owner_cache_hits       = g_daily.d4_owner_cache_hits.load(std::memory_order_relaxed);
    s.d4_owner_cache_misses     = g_daily.d4_owner_cache_misses.load(std::memory_order_relaxed);

    s.s4d1_calls                = g_daily.s4d1_calls.load(std::memory_order_relaxed);
    s.s4d1_parallel_batches     = g_daily.s4d1_parallel_batches.load(std::memory_order_relaxed);
    s.s4d1_relations_scanned    = g_daily.s4d1_relations_scanned.load(std::memory_order_relaxed);

    s.s4d3_sys_rule_hits        = g_daily.s4d3_sys_rule_hits.load(std::memory_order_relaxed);
    s.s4d3_sys_rule_misses      = g_daily.s4d3_sys_rule_misses.load(std::memory_order_relaxed);
    s.s4d3_non_cloaked_fast     = g_daily.s4d3_non_cloaked_fast.load(std::memory_order_relaxed);

    s.s5c_fleet_update_calls    = g_daily.s5c_fleet_update_calls.load(std::memory_order_relaxed);
    s.s5c_ship_recalcs_skipped  = g_daily.s5c_ship_recalcs_skipped.load(std::memory_order_relaxed);

    s.s5d_add_entry_calls          = g_daily.s5d_add_entry_calls.load(std::memory_order_relaxed);
    s.s5d_bit29_rfo_avoided        = g_daily.s5d_bit29_rfo_avoided.load(std::memory_order_relaxed);
    s.s5d_mark_dirty_leaf_skips    = g_daily.s5d_mark_dirty_leaf_skips.load(std::memory_order_relaxed);
    s.s5d_ensure_clean_lock_skips  = g_daily.s5d_ensure_clean_lock_skips.load(std::memory_order_relaxed);
    s.s5d_merge_parent_fast_calls  = g_daily.s5d_merge_parent_fast_calls.load(std::memory_order_relaxed);

    s.verify_checks             = g_daily.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches         = g_daily.verify_mismatches.load(std::memory_order_relaxed);
    return s;
}

// ============================================================================
// Module Entry Points (mts::v314)
// ============================================================================
OptModuleResult init_opt_daily(const MtContext& ctx) {
    OptModuleResult res;
    res.name = "v314_daily";

    const bool s3b_on = mts_env_bool(L"MTS_OPT_DAILY", false);
    const bool s4_on  = mts_env_bool(L"MTS_OPT_S4_DAILY", false);
    const bool s5_on  = mts_env_bool(L"MTS_OPT_S5_DAILY", false);

    res.enabled = (s3b_on || s4_on || s5_on);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary),
                      "disabled (set MTS_OPT_DAILY=1, MTS_OPT_S4_DAILY=1, or MTS_OPT_S5_DAILY=1)");
        return res;
    }
    if (ctx.exe_base == 0) {
        std::snprintf(res.summary, sizeof(res.summary), "aborted (exe_base == 0)");
        return res;
    }

    g_daily.exe_base   = ctx.exe_base;
    g_daily.log_fn     = ctx.log_fn;
    g_daily.main_tid   = GetCurrentThreadId();
    g_daily.enabled    = true;
    g_daily.s3b_on     = s3b_on;
    g_daily.s4_on      = s4_on;
    g_daily.s5_on      = s5_on;
    g_daily.has_avx2   = detect_cpu_avx2();
    g_daily.verify_s3b = mts_env_bool(L"MTS_DAILY_VERIFY", false);
    g_daily.verify_s4  = mts_env_bool(L"MTS_S4_DAILY_VERIFY", false);
    g_daily.verify_s5  = mts_env_bool(L"MTS_S5_DAILY_VERIFY", false);

    const bool d1_on   = s3b_on && mts_env_bool(L"MTS_OPT_DAILY_SECTOR", true);
    const bool d2_on   = s3b_on && mts_env_bool(L"MTS_OPT_DAILY_SHIP", true);
    const bool d3_on   = s3b_on && mts_env_bool(L"MTS_OPT_DAILY_MODAVX2", true);
    const bool d4_on   = s3b_on && mts_env_bool(L"MTS_OPT_DAILY_ACCESS", true);
    const bool s4d1_on = s4_on  && mts_env_bool(L"MTS_OPT_S4_DAILY_ANYREL", true);
    const bool s4d3_on = s4_on  && mts_env_bool(L"MTS_OPT_S4_DAILY_SENSOR", true);
    const bool s5c_on  = s5_on  && mts_env_bool(L"MTS_OPT_S5_DAILY_FLEET", true);
    const bool s5d_on  = s5_on  && mts_env_bool(L"MTS_OPT_S5_DAILY_MODMERGE", true);

    if (s5c_on || d2_on) {
        g_daily.ship_recalc_epoch = std::make_unique<std::atomic<uint32_t>[]>(DailyStateV314::kMaxTrackedShips);
        for (size_t i = 0; i < DailyStateV314::kMaxTrackedShips; ++i) {
            g_daily.ship_recalc_epoch[i].store(0, std::memory_order_relaxed);
        }
        g_daily.deferred_ship_handles.reserve(16384);
        g_daily.resolved_ships_batch.reserve(16384);
        g_daily.defer_seen_stamp.assign(16384, 0u);
    }

    if (d2_on || s4d1_on) {
        int env_threads = mts_env_int(L"MTS_OPT_DAILY_THREADS", 0);
        if (env_threads <= 0) {
            env_threads = mts_env_int(L"MTS_OPT_S4_DAILY_THREADS", 0);
        }
        uint32_t target_threads = 8u;
        if (env_threads > 0) {
            target_threads = static_cast<uint32_t>(std::clamp(env_threads, 2, 16));
        } else if (ctx.physical_cores >= 2) {
            target_threads = std::min<uint32_t>(ctx.physical_cores, 8u);
        }
        const uint64_t aff = (ctx.is_asymmetric_vcache && ctx.vcache_ccd_mask != 0) ? ctx.vcache_ccd_mask : 0ULL;
        g_daily.pool.init(target_threads, aff);
    }

    const HookTxMark tx = mts_hook_tx_begin();

    auto install_one = [&](const char* name, uint32_t rva, void* detour, void** orig_out,
                           const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, ctx.exe_base + rva, detour, orig_out, sig, sig_len)) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    };

    if (d1_on) {
        install_one("D1a_SectorHopAllowUnassigned", daily_rva::kSectorHopAllowUnassigned,
                    reinterpret_cast<void*>(&detour_sector_hop_allow_unassigned),
                    reinterpret_cast<void**>(&g_daily.orig_sector_hop_allow),
                    kSigSectorHopAllow, sizeof(kSigSectorHopAllow));
        install_one("D1b_SectorHopStrictSector", daily_rva::kSectorHopStrictSector,
                    reinterpret_cast<void*>(&detour_sector_hop_strict_sector),
                    reinterpret_cast<void**>(&g_daily.orig_sector_hop_strict),
                    kSigSectorHopStrict, sizeof(kSigSectorHopStrict));
    }
    if (d2_on) {
        install_one("D2a_ShipDailyPForPreHook", daily_rva::kShipDailyPForPreHook,
                    reinterpret_cast<void*>(&detour_ship_daily_pfor_prehook),
                    reinterpret_cast<void**>(&g_daily.orig_ship_prehook),
                    kSigShipDailyPreHook, sizeof(kSigShipDailyPreHook));
        install_one("D2c_ShipDailyPostLoopFlush", daily_rva::kShipDailyPostLoopFlush,
                    reinterpret_cast<void*>(&detour_ship_daily_post_loop_flush),
                    reinterpret_cast<void**>(&g_daily.orig_ship_post_flush),
                    kSigShipPostLoopFlush, sizeof(kSigShipPostLoopFlush));
    }
    if (d2_on || s5c_on) {
        install_one("D2b_CShipRecalculateStats", daily_rva::kShipRecalcStats,
                    reinterpret_cast<void*>(&detour_ship_recalc_stats),
                    reinterpret_cast<void**>(&g_daily.orig_ship_recalc),
                    kSigShipRecalcStats, sizeof(kSigShipRecalcStats));
    }
    if (d3_on) {
        install_one("D3a_CModNodeGetModifierValue", daily_rva::kModNodeGetModifierValue,
                    reinterpret_cast<void*>(&detour_mod_node_get_modifier_value),
                    reinterpret_cast<void**>(&g_daily.orig_mod_node_get_val),
                    kSigModNodeGetVal, sizeof(kSigModNodeGetVal));
        install_one("D3b_CModApplyMultModifier", daily_rva::kModApplyMultModifier,
                    reinterpret_cast<void*>(&detour_mod_apply_mult_modifier),
                    reinterpret_cast<void**>(&g_daily.orig_mod_apply_mult),
                    kSigModApplyMult, sizeof(kSigModApplyMult));
    }
    if (d4_on) {
        install_one("D4_CountryUpdateSysAccess", daily_rva::kCountrySystemAccessCache,
                    reinterpret_cast<void*>(&detour_country_update_sys_access_cache),
                    reinterpret_cast<void**>(&g_daily.orig_country_sys_acc),
                    kSigCountrySysAccess, sizeof(kSigCountrySysAccess));
    }
    if (s4d1_on) {
        install_one("S4D1_AnyRelationTriggerEval", daily_rva::kAnyRelationTriggerEval,
                    reinterpret_cast<void*>(&detour_any_relation_trigger_eval),
                    reinterpret_cast<void**>(&g_daily.orig_any_rel_eval),
                    kSigAnyRelationEval, sizeof(kSigAnyRelationEval));
    }
    if (s4d3_on) {
        install_one("S4D3a_SensorPass2Wrapper", daily_rva::kSensorPass2Wrapper,
                    reinterpret_cast<void*>(&detour_sensor_pass2_wrapper),
                    reinterpret_cast<void**>(&g_daily.orig_sensor_pass2),
                    kSigSensorPass2Wrap, sizeof(kSigSensorPass2Wrap));
        install_one("S4D3b_RuleCanSeeFleetsInSys", daily_rva::kRuleCanSeeFleetsInSystem,
                    reinterpret_cast<void*>(&detour_rule_can_see_fleets_in_system),
                    reinterpret_cast<void**>(&g_daily.orig_rule_can_see_flt),
                    kSigRuleCanSeeFleets, sizeof(kSigRuleCanSeeFleets));
        install_one("S4D3c_CountryCanSeeFleet", daily_rva::kCountryCanSeeFleet,
                    reinterpret_cast<void*>(&detour_country_can_see_fleet),
                    reinterpret_cast<void**>(&g_daily.orig_country_see_flt),
                    kSigCountryCanSeeFleet, sizeof(kSigCountryCanSeeFleet));
    }
    if (s5c_on) {
        install_one("S5C1_CModNodeMgrUpdate", daily_rva::kModNodeMgrUpdate,
                    reinterpret_cast<void*>(&detour_mod_node_mgr_update),
                    reinterpret_cast<void**>(&g_daily.orig_mod_mgr_update),
                    kSigModNodeMgrUpdate, sizeof(kSigModNodeMgrUpdate));
        install_one("S5C3_CFleetUpdateShipStats", daily_rva::kFleetUpdateShipStats,
                    reinterpret_cast<void*>(&detour_fleet_update_ship_stats),
                    reinterpret_cast<void**>(&g_daily.orig_fleet_upd_stats),
                    kSigFleetUpdateStats, sizeof(kSigFleetUpdateStats));
    }
    if (s5d_on) {
        install_one("S5D1_CModAddEntryUnscaled", daily_rva::kModAddEntryUnscaled,
                    reinterpret_cast<void*>(&detour_mod_add_entry_unscaled),
                    reinterpret_cast<void**>(&g_daily.orig_mod_add_unscaled),
                    kSigModAddUnscaled, sizeof(kSigModAddUnscaled));
        install_one("S5D2_CModAddEntryScaled", daily_rva::kModAddEntryScaled,
                    reinterpret_cast<void*>(&detour_mod_add_entry_scaled),
                    reinterpret_cast<void**>(&g_daily.orig_mod_add_scaled),
                    kSigModAddScaled, sizeof(kSigModAddScaled));
        install_one("S5D6_CModNodeMarkDirtyEntry", daily_rva::kModNodeMarkDirtyEntry,
                    reinterpret_cast<void*>(&detour_mod_node_mark_dirty_entry),
                    reinterpret_cast<void**>(&g_daily.orig_mod_mark_dirty),
                    kSigModNodeMarkDirty, sizeof(kSigModNodeMarkDirty));
    }
    if ((s3b_on || s5_on) && mts_env_bool(L"MTS_OPT_DAILY_MODMTX", true)) {
        install_one("S5D7_CModNodeEnsureUpToDate", daily_rva::kModNodeEnsureUpToDate,
                    reinterpret_cast<void*>(&detour_mod_node_ensure_up_to_date),
                    reinterpret_cast<void**>(&g_daily.orig_mod_ensure_up),
                    kSigModNodeEnsureUp, sizeof(kSigModNodeEnsureUp));
        install_one("S5D8_CModNodeMergeParent", daily_rva::kModNodeMergeParent,
                    reinterpret_cast<void*>(&detour_mod_node_merge_parent),
                    reinterpret_cast<void**>(&g_daily.orig_mod_merge_parent),
                    kSigModNodeMergeParent, sizeof(kSigModNodeMergeParent));
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_daily.orig_sector_hop_allow  = nullptr;
        g_daily.orig_sector_hop_strict = nullptr;
        g_daily.orig_ship_prehook      = nullptr;
        g_daily.orig_ship_post_flush   = nullptr;
        g_daily.orig_ship_recalc       = nullptr;
        g_daily.orig_mod_node_get_val  = nullptr;
        g_daily.orig_mod_apply_mult    = nullptr;
        g_daily.orig_country_sys_acc   = nullptr;
        g_daily.orig_any_rel_eval      = nullptr;
        g_daily.orig_sensor_pass2      = nullptr;
        g_daily.orig_rule_can_see_flt  = nullptr;
        g_daily.orig_country_see_flt   = nullptr;
        g_daily.orig_mod_mgr_update    = nullptr;
        g_daily.orig_fleet_upd_stats   = nullptr;
        g_daily.orig_mod_add_unscaled  = nullptr;
        g_daily.orig_mod_add_scaled    = nullptr;
        g_daily.orig_mod_mark_dirty    = nullptr;
        g_daily.orig_mod_ensure_up     = nullptr;
        g_daily.orig_mod_merge_parent  = nullptr;
        res.hooks_ok                   = 0u;
    }

    g_daily.hooks_ok     = res.hooks_ok;
    g_daily.hooks_failed = res.hooks_failed;
    res.installed        = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_daily.installed    = res.installed;

    std::snprintf(res.summary, sizeof(res.summary),
                  "s3b=%d s4=%d s5=%d workers=%u avx2=%d verify=%d/%d/%d pregate=%d",
                  s3b_on ? 1 : 0, s4_on ? 1 : 0, s5_on ? 1 : 0,
                  g_daily.pool.num_threads(), g_daily.has_avx2 ? 1 : 0,
                  g_daily.verify_s3b ? 1 : 0, g_daily.verify_s4 ? 1 : 0, g_daily.verify_s5 ? 1 : 0,
                  mts_check_midtick_pregate() ? 1 : 0);
    return res;
}

void shutdown_opt_daily(bool process_terminating) {
    g_daily.in_ship_defer_window = false;
    g_daily.sys_rule_cache_active.store(false, std::memory_order_release);
    g_daily.pool.shutdown(process_terminating);
    if (!process_terminating) {
        g_daily.ship_recalc_epoch.reset();
        g_daily.deferred_ship_handles.clear();
        g_daily.resolved_ships_batch.clear();
    }
    g_daily.installed = false;
}

void append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    const DailyV314StatsSnapshot s = get_v314_daily_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"s3b\": %s, \"s4\": %s, \"s5\": %s, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, \"workers\": %u, \"avx2\": %s, "
        "\"d1_calls\": %llu, \"d1_hop_rejects\": %llu, \"d1_hits\": %llu, \"d1_misses\": %llu, "
        "\"d2_batches\": %llu, \"d2_ships_par\": %llu, \"d2_ships_ser\": %llu, "
        "\"d3_get_val\": %llu, \"d3_apply_mult\": %llu, "
        "\"d4_calls\": %llu, \"d4_systems\": %llu, \"d4_owner_hits\": %llu, \"d4_owner_misses\": %llu, "
        "\"s4d1_calls\": %llu, \"s4d1_par_batches\": %llu, \"s4d1_rels\": %llu, "
        "\"s4d3_rule_hits\": %llu, \"s4d3_rule_misses\": %llu, \"s4d3_non_cloaked\": %llu, "
        "\"s5c_fleet_calls\": %llu, \"s5c_recalcs_skipped\": %llu, "
        "\"s5d_add_entry\": %llu, \"s5d_rfo_avoided\": %llu, \"s5d_leaf_dirty_skips\": %llu, "
        "\"s5d_ensure_lock_skips\": %llu, \"s5d_merge_parent_fast\": %llu, "
        "\"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.s3b_enabled ? "true" : "false",
        s.s4_enabled ? "true" : "false",
        s.s5_enabled ? "true" : "false",
        s.hooks_ok, s.hooks_failed, s.worker_threads,
        s.has_avx2 ? "true" : "false",
        static_cast<unsigned long long>(s.d1_calls),
        static_cast<unsigned long long>(s.d1_hop_rejects),
        static_cast<unsigned long long>(s.d1_bfs_hits),
        static_cast<unsigned long long>(s.d1_bfs_misses),
        static_cast<unsigned long long>(s.d2_batches),
        static_cast<unsigned long long>(s.d2_ships_parallel),
        static_cast<unsigned long long>(s.d2_ships_serial),
        static_cast<unsigned long long>(s.d3_get_val_calls),
        static_cast<unsigned long long>(s.d3_apply_mult_calls),
        static_cast<unsigned long long>(s.d4_calls),
        static_cast<unsigned long long>(s.d4_systems),
        static_cast<unsigned long long>(s.d4_owner_cache_hits),
        static_cast<unsigned long long>(s.d4_owner_cache_misses),
        static_cast<unsigned long long>(s.s4d1_calls),
        static_cast<unsigned long long>(s.s4d1_parallel_batches),
        static_cast<unsigned long long>(s.s4d1_relations_scanned),
        static_cast<unsigned long long>(s.s4d3_sys_rule_hits),
        static_cast<unsigned long long>(s.s4d3_sys_rule_misses),
        static_cast<unsigned long long>(s.s4d3_non_cloaked_fast),
        static_cast<unsigned long long>(s.s5c_fleet_update_calls),
        static_cast<unsigned long long>(s.s5c_ship_recalcs_skipped),
        static_cast<unsigned long long>(s.s5d_add_entry_calls),
        static_cast<unsigned long long>(s.s5d_bit29_rfo_avoided),
        static_cast<unsigned long long>(s.s5d_mark_dirty_leaf_skips),
        static_cast<unsigned long long>(s.s5d_ensure_clean_lock_skips),
        static_cast<unsigned long long>(s.s5d_merge_parent_fast_calls),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::v314
