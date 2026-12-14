#include "opt_v314_micro.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <immintrin.h>
#include <intrin.h>
#include <mutex>
#include <vector>

namespace mts::v314 {

namespace {

// ============================================================================
// Exact 12-Byte Prologue Signatures (stellaris.exe v3.14.1592653, 0x67e6baf7)
// ============================================================================
constexpr uint8_t kSigShipMicroSerial[12]     = {0x40,0x53,0x48,0x83,0xec,0x40,0x48,0x8b,0x15,0xfb,0x25,0x1b};
constexpr uint8_t kSigMoveTowardsForm[12]     = {0x4c,0x89,0x4c,0x24,0x20,0x55,0x56,0x41,0x55,0x41,0x56,0x41};
constexpr uint8_t kSigFleetMoveSerialPost[12] = {0x40,0x53,0x48,0x81,0xec,0x40,0x01,0x00,0x00,0x48,0x8b,0xd9};
constexpr uint8_t kSigFleetMoveMgrMicro[12]   = {0x48,0x89,0x54,0x24,0x10,0x48,0x89,0x4c,0x24,0x08,0x55,0x53};
constexpr uint8_t kSigShipAuraMgrMicro[12]    = {0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55};
constexpr uint8_t kSigShipSectionMicro[12]    = {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x6c,0x24,0x20,0x56,0x57};

// Pattern A2 table automatically discovered by mt/verify_all.py
const MicroHookVerifyEntry kMicroVerifyTable[] = {
    { "M1_CShipMicroUpdateSerial",       micro_rva::kShipMicroUpdateSerial,    kSigShipMicroSerial,     sizeof(kSigShipMicroSerial),     false },
    { "M2a_CShipMoveTowardsFormation",   micro_rva::kShipMoveTowardsFormation, kSigMoveTowardsForm,     sizeof(kSigMoveTowardsForm),     false },
    { "M5a_CFleetMoveSerialPost",        micro_rva::kFleetMoveSerialPost,      kSigFleetMoveSerialPost, sizeof(kSigFleetMoveSerialPost), false },
    { "S4M1_CFleetMoveMgrMicroUpdate",   micro_rva::kFleetMoveMgrMicroUpdate,  kSigFleetMoveMgrMicro,   sizeof(kSigFleetMoveMgrMicro),   false },
    { "S4M2_CShipAuraMgrMicroUpdate",    micro_rva::kShipAuraMgrMicroUpdate,   kSigShipAuraMgrMicro,    sizeof(kSigShipAuraMgrMicro),    false },
    { "S4M6_CShipSectionMicroUpdate",    micro_rva::kShipSectionMicroUpdate,   kSigShipSectionMicro,    sizeof(kSigShipSectionMicro),    false },
};

// ============================================================================
// Verified v3.14 Function Pointer Typedefs
// ============================================================================
using ShipMicroSerialFn       = void  (__fastcall*)(void* ship);
using ShipMoveTowardsFormFn   = void  (__fastcall*)(void* ship, uint8_t* out_next_base, int64_t* inout_heading,
                                                    int64_t* out_vel_xy, int64_t* inout_speed);
using ShipCombatMoveFn        = void  (__fastcall*)(void* ship, uint8_t* out_next_base, int64_t* inout_heading,
                                                    int64_t* out_vel_xy, int64_t* inout_speed, int32_t* inout_cstate);
using FleetMoveSerialPostFn   = void  (__fastcall*)(void* fleet_move);
using FleetMoveMgrMicroFn     = void  (__fastcall*)(void* mgr, void* a2);
using ShipAuraMgrMicroFn      = void  (__fastcall*)(uint32_t arg);
using ShipSectionMicroFn      = void  (__fastcall*)(void* section, const void* ctx);

using FleetMoveStageFn        = void  (__fastcall*)(void* fleet_move);
using FleetMoveTargetInitFn   = void* (__fastcall*)(void* tgt_256);
using FleetMoveTargetAssignFn = void* (__fastcall*)(void* dst_256, const void* src_256);
using ComputeAngleStepFn      = void  (__fastcall*)(int64_t* out_step, const int64_t* tgt,
                                                    const int64_t* cur, const void* max_turn_fp);
using ShipAuraUpdateFleetFn   = void  (__fastcall*)(void* fleet);
using GetDebugTrackerFn       = void* (__fastcall*)();
using GetDebugThreadSlotFn    = void* (__fastcall*)(void* tracker);
using FlushDebugTrackerFn     = void  (__fastcall*)(void* tracker);
using DbgTrackerLogFn         = void  (__fastcall*)(const char* file, int32_t line, const char* fmt);

// ============================================================================
// Persistent Low-Latency CCD0 Worker Pool for Sub-Tick Micro Dispatches
// ============================================================================
class MicroWorkerPoolV314 {
public:
    static constexpr uint32_t kMaxWorkers = 16u;
    using RangeTaskFn = void (*)(uint32_t worker_id, uint32_t begin, uint32_t end, void* ctx) noexcept;

    bool init(uint32_t num_threads, uint64_t affinity_mask) {
        if (initialized_) return true;
        if (num_threads < 2) num_threads = 2;
        if (num_threads > kMaxWorkers) num_threads = kMaxWorkers;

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
            HANDLE h = CreateThread(nullptr, 0, &MicroWorkerPoolV314::thread_proc, &workers_[i], 0, nullptr);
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
        if (total_items == 0) return;
        if (!initialized_ || total_items == 1u) {
            fn(0, 0, total_items, ctx);
            return;
        }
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

        drain_chunks(0);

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
        MicroWorkerPoolV314* pool   = nullptr;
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
        MicroWorkerPoolV314* self = slot->pool;
        uint32_t seen_gen = 0;

        for (;;) {
            // Spin ~15 us in user mode so 5 consecutive MicroUpdate stages never hit kernel wait
            bool woke = false;
            for (uint32_t s = 0; s < 2048u; ++s) {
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
// Module State
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct MicroStateV314 {
    uintptr_t               exe_base              = 0;
    MtLogFn                 log_fn                = nullptr;
    DWORD                   main_tid              = 0;
    bool                    enabled               = false;
    bool                    installed             = false;
    bool                    s3b_on                = false;
    bool                    s4_on                 = false;
    bool                    m5a_on                = false;
    bool                    m2a_on                = false;
    bool                    s4m6_on               = false;
    bool                    verify_s3b            = false;
    bool                    verify_s4             = false;
    uint32_t                hooks_ok              = 0;
    uint32_t                hooks_failed          = 0;

    // Original trampolines
    ShipMicroSerialFn       orig_ship_micro_ser   = nullptr;
    ShipMoveTowardsFormFn   orig_move_towards     = nullptr;
    FleetMoveSerialPostFn   orig_serial_post      = nullptr;
    FleetMoveMgrMicroFn     orig_fleet_move_mgr   = nullptr;
    ShipAuraMgrMicroFn      orig_aura_mgr         = nullptr;
    ShipSectionMicroFn      orig_section_micro    = nullptr;

    MicroWorkerPoolV314     pool;

    // Persistent scratch buffers for S4M1 / S4M2 (eliminates stack VLA & heap churn)
    std::vector<void*>      fleet_move_ptrs;
    std::vector<void*>      dirty_ships_per_worker[MicroWorkerPoolV314::kMaxWorkers];
    std::vector<void*>      dirty_ships_flat;
    std::vector<void*>      aura_fleets;

    // Cached empty 256B SFleetMoveTarget for M5a
    std::once_flag          empty_tgt_once;
    alignas(16) uint8_t     empty_move_target[0x100] = {};

    // Telemetry
    std::atomic<uint64_t>   m1_calls{0};
    std::atomic<uint64_t>   m1_noop_skips{0};

    std::atomic<uint64_t>   m2a_calls{0};
    std::atomic<uint64_t>   m2a_snap_fast{0};

    std::atomic<uint64_t>   m5a_calls{0};
    std::atomic<uint64_t>   m5a_zero_write_skips{0};

    std::atomic<uint64_t>   s4m1_ticks{0};
    std::atomic<uint64_t>   s4m1_fleets_processed{0};
    std::atomic<uint64_t>   s4m1_ships_stationary_skipped{0};
    std::atomic<uint64_t>   s4m1_ships_dirty_copied{0};

    std::atomic<uint64_t>   s4m2_ticks{0};
    std::atomic<uint64_t>   s4m2_fleets_dispatched{0};
    std::atomic<uint64_t>   s4m2_empty_fleets_skipped{0};

    std::atomic<uint64_t>   s4m6_calls{0};
    std::atomic<uint64_t>   s4m6_no_hangar_fast{0};
    std::atomic<uint64_t>   s4m6_full_hangar_zero_write{0};

    std::atomic<uint64_t>   verify_checks{0};
    std::atomic<uint64_t>   verify_mismatches{0};
};
#pragma warning(pop)

MicroStateV314 g_micro;

static void record_micro_mismatch(const char* tag) noexcept {
    uint64_t n = g_micro.verify_mismatches.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 16 && g_micro.log_fn) {
        g_micro.log_fn("[v314_micro][VERIFY MISMATCH #%llu] %s",
                       static_cast<unsigned long long>(n), tag);
    }
}

static inline void* resolve_pool_entity_micro(
    uintptr_t pool_global_addr,
    uintptr_t null_sentinel_addr,
    uint32_t  handle,
    size_t    entity_handle_off) noexcept
{
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(pool_global_addr);
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + micro_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + micro_rva::kPoolSlotsOff);
            void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
            if (obj && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(obj) + entity_handle_off) == handle) {
                return obj;
            }
        }
    }
    return *reinterpret_cast<void* const*>(null_sentinel_addr);
}

static inline bool call_vfn_bool_micro(void* sub_obj, size_t vtable_byte_off) noexcept {
    auto* vtbl = *reinterpret_cast<uint8_t* const* const*>(sub_obj);
    using VFn = bool (__fastcall*)(void*);
    auto fn = reinterpret_cast<VFn>(*reinterpret_cast<void* const*>(
        reinterpret_cast<const uint8_t*>(vtbl) + vtable_byte_off));
    return fn(sub_obj);
}

static inline void set_debug_thread_loop_index(int32_t loop_idx) noexcept {
    auto get_tracker = reinterpret_cast<GetDebugTrackerFn>(g_micro.exe_base + micro_rva::kGetDebugTracker);
    auto get_slot    = reinterpret_cast<GetDebugThreadSlotFn>(g_micro.exe_base + micro_rva::kGetDebugThreadSlot);
    void* tracker    = get_tracker();
    void* slot       = get_slot(tracker);
    *reinterpret_cast<int32_t*>(static_cast<uint8_t*>(slot) + 0x10u) = loop_idx;
}

// Forward declarations for direct cross-calls within MicroUpdate
static void __fastcall detour_ship_section_micro_update(void* section, const void* ctx);
static void __fastcall detour_fleet_move_serial_post(void* fleet_move);
static void __fastcall detour_ship_move_towards_formation(
    void* ship, uint8_t* out_next_base, int64_t* inout_heading, int64_t* out_vel_xy, int64_t* inout_speed);

// ============================================================================
// M1: CShip::MicroUpdateSerial (0x00a5f260)
// ============================================================================
struct alignas(8) ShipSectionMicroCtxV314 {
    void*   ship;       // +0x00 ([rsp + 0x20] in 0x00a5f260)
    void*   fleet;      // +0x08 ([rsp + 0x28] in 0x00a5f260)
    uint8_t in_combat;  // +0x10 ([rsp + 0x30] in 0x00a5f260)
    uint8_t pad[7];
};

static void __fastcall detour_ship_micro_update_serial(void* ship) {
    g_micro.m1_calls.fetch_add(1, std::memory_order_relaxed);

    auto*           sb   = static_cast<uint8_t*>(ship);
    const uintptr_t base = g_micro.exe_base;

    // Resolve fleet ONCE (vanilla 0x00a5f260 resolved [ship + 0xa8] TWICE in a row!)
    const uint32_t flt_h = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFleetHandleOff);
    void*          fleet = resolve_pool_entity_micro(base + micro_rva::kFleetPoolPtr,
                                                     base + micro_rva::kNullFleetPtr,
                                                     flt_h, micro_rva::kFleetHandleOff);
    auto* fb = static_cast<uint8_t*>(fleet);

    if (!call_vfn_bool_micro(fb + 0x08u, 0x20u)) return;
    if (!call_vfn_bool_micro(sb + 0x28u, 0x68u)) return;

    const uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFlagsOff);
    if (((sflags >> 5) & 1u) == 0 && ((sflags >> 8) & 1u) == 0) {
        const int32_t sec_cnt = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipSectionsCountOff);
        if (sec_cnt > 0) {
            bool in_combat = false;
            const uint8_t* combat_ptr = *reinterpret_cast<const uint8_t* const*>(fb + micro_rva::kFleetCombatPtrOff);
            if (combat_ptr && *reinterpret_cast<const int32_t*>(combat_ptr + 0x234u) != 0) {
                in_combat = (*reinterpret_cast<const int32_t*>(fb + micro_rva::kFleetCombatStateIntOff) != 0);
            }

            ShipSectionMicroCtxV314 sec_ctx{ship, fleet, static_cast<uint8_t>(in_combat ? 1u : 0u), {}};
            void* const* sections = *reinterpret_cast<void* const* const*>(sb + micro_rva::kShipSectionsDataOff);
            ShipSectionMicroFn sec_fn = g_micro.s4m6_on
                ? &detour_ship_section_micro_update
                : reinterpret_cast<ShipSectionMicroFn>(base + micro_rva::kShipSectionMicroUpdate);

            for (int32_t i = 0; i < sec_cnt; ++i) {
                sec_fn(sections[i], &sec_ctx);
            }
        } else {
            const int32_t sd = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipShieldDelayOff);
            if (sd <= 0 && (sflags & 4u) == 0) {
                g_micro.m1_noop_skips.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
    }

    const int32_t sd = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipShieldDelayOff);
    if (sd > 0) {
        *reinterpret_cast<int32_t*>(sb + micro_rva::kShipShieldDelayOff) = sd - 1;
    }

    // Zero-write guard: avoid RFO dirtying [ship + 0x48] cache line when bit 2 is already clear
    const uint32_t cur_flags = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFlagsOff);
    if ((cur_flags & 4u) != 0) {
        *reinterpret_cast<uint32_t*>(sb + micro_rva::kShipFlagsOff) = cur_flags & ~4u;
    }
}

// ============================================================================
// M2a: CShip::MoveTowardsFormationPosition (0x00a5e9c0)
// ============================================================================
static bool try_move_towards_formation_snap_fast(
    void* ship, uint8_t* out_next_base, int64_t* inout_heading, int64_t* inout_speed) noexcept
{
    const uintptr_t base = g_micro.exe_base;
    if (*reinterpret_cast<const uint8_t*>(base + micro_rva::kInstantFormationSnapByte) != 0) {
        return false;
    }

    const auto*   sb    = static_cast<const uint8_t*>(ship);
    const int64_t cur_x = *reinterpret_cast<const int64_t*>(out_next_base + 0x08u);
    const int64_t cur_y = *reinterpret_cast<const int64_t*>(out_next_base + 0x10u);
    const int64_t tgt_x = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetXOff);
    const int64_t tgt_y = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetYOff);

    const int64_t dx = tgt_x - cur_x;
    const int64_t dy = tgt_y - cur_y;
    if (dx <= -10000LL || dx >= 10000LL || dy <= -10000LL || dy >= 10000LL) {
        return false;
    }
    const int64_t dist_sq = dx * dx + dy * dy;
    // Mathematical identity: for all integer 0 <= dist_sq < 100,000,000 (0x5f5e100 == 10000^2),
    // floor(sqrt(dist_sq)) <= 9999 < 10000 (0x2710), so vanilla's 15-iteration idiv Newton loop
    // ALWAYS takes the < 0x2710 snap branch and discards floor(sqrt(dist_sq))!
    if (dist_sq >= micro_rva::kSnapDistSqThreshold) {
        return false;
    }

    *inout_speed                                       = 0;
    *reinterpret_cast<int64_t*>(out_next_base + 0x08u)  = tgt_x;
    *reinterpret_cast<int64_t*>(out_next_base + 0x10u)  = tgt_y;
    *reinterpret_cast<uint32_t*>(out_next_base + 0x18u) = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFormTargetSysOff);
    out_next_base[0x1Cu]                                = sb[micro_rva::kShipFormTargetB0Off];
    out_next_base[0x1Du]                                = sb[micro_rva::kShipFormTargetB1Off];
    *reinterpret_cast<uint32_t*>(out_next_base + 0x20u) = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFormTargetFltOff);

    const int64_t tgt_angle = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetAngleOff);
    const int64_t cur_angle = *inout_heading;

    if (cur_angle == tgt_angle && cur_angle >= -micro_rva::kFixedPiWrap && cur_angle <= micro_rva::kFixedPiWrap) {
        return true;
    }

    const uint32_t des_h  = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipDesignHandleOff);
    void*          design = resolve_pool_entity_micro(base + micro_rva::kShipDesignPoolPtr,
                                                      base + micro_rva::kNullShipDesignPtr,
                                                      des_h, micro_rva::kShipDesignHandleFieldOff);
    const uint8_t* max_turn_ptr = static_cast<const uint8_t*>(design) + micro_rva::kShipDesignMaxTurnOff;

    int64_t step = 0;
    auto compute_step = reinterpret_cast<ComputeAngleStepFn>(base + micro_rva::kComputeAngleStep);
    compute_step(&step, reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetAngleOff),
                 inout_heading, max_turn_ptr);

    int64_t h = (step == 0) ? tgt_angle : (*inout_heading + step);
    *inout_heading = h;

    const int64_t two_pi = *reinterpret_cast<const int64_t*>(base + micro_rva::kFixedTwoPiGlobal);
    while (h > micro_rva::kFixedPiWrap) {
        h -= two_pi;
        *inout_heading = h;
    }
    while (h < -micro_rva::kFixedPiWrap) {
        h += two_pi;
        *inout_heading = h;
    }
    return true;
}

static void __fastcall detour_ship_move_towards_formation(
    void* ship, uint8_t* out_next_base, int64_t* inout_heading, int64_t* out_vel_xy, int64_t* inout_speed)
{
    g_micro.m2a_calls.fetch_add(1, std::memory_order_relaxed);

    if (!g_micro.verify_s3b) {
        if (try_move_towards_formation_snap_fast(ship, out_next_base, inout_heading, inout_speed)) {
            g_micro.m2a_snap_fast.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        g_micro.orig_move_towards(ship, out_next_base, inout_heading, out_vel_xy, inout_speed);
        return;
    }

    uint8_t saved_base[0x1Cu];
    std::memcpy(saved_base, out_next_base + 0x08u, sizeof(saved_base));
    const int64_t saved_heading = *inout_heading;
    const int64_t saved_speed   = *inout_speed;

    if (!try_move_towards_formation_snap_fast(ship, out_next_base, inout_heading, inout_speed)) {
        g_micro.orig_move_towards(ship, out_next_base, inout_heading, out_vel_xy, inout_speed);
        return;
    }
    g_micro.m2a_snap_fast.fetch_add(1, std::memory_order_relaxed);

    uint8_t fast_base[0x1Cu];
    std::memcpy(fast_base, out_next_base + 0x08u, sizeof(fast_base));
    const int64_t fast_heading = *inout_heading;
    const int64_t fast_speed   = *inout_speed;

    std::memcpy(out_next_base + 0x08u, saved_base, sizeof(saved_base));
    *inout_heading = saved_heading;
    *inout_speed   = saved_speed;
    g_micro.orig_move_towards(ship, out_next_base, inout_heading, out_vel_xy, inout_speed);

    g_micro.verify_checks.fetch_add(1, std::memory_order_relaxed);
    if (fast_heading != *inout_heading ||
        fast_speed != *inout_speed ||
        std::memcmp(fast_base, out_next_base + 0x08u, sizeof(fast_base)) != 0)
    {
        record_micro_mismatch("M2a_CShipMoveTowardsFormation");
    }
}

// ============================================================================
// M5a: CFleetMove::SerialPost (0x00b520c0) Zero-Write Idle Fleet Fast-Skip
// ============================================================================
static bool is_fleet_move_target_already_empty(const uint8_t* dst, const uint8_t* empty) noexcept {
    // Exact fields assigned by 0x00b52230 (SFleetMoveTarget::operator=):
    // +0x00 (4B), +0x04 (1B), +0x08 (1B == 0 in empty), +0x20 (16B), +0x30 (4B),
    // +0x34 (2B), +0x38 (4B), +0x50 (16B), +0x60 (4B), +0x64 (2B), +0x68 (4B),
    // +0x78 (8B), +0x88 (16B), +0x98 (4B), +0x9c (2B), +0xa0 (4B),
    // +0xb0 (16B), +0xc0 (4B), +0xc4 (2B), +0xc8 (4B), +0xd8 (16B),
    // +0xe8 (4B), +0xec (2B), +0xf0 (4B), +0xf8 (1B).
    if (*reinterpret_cast<const uint32_t*>(dst + 0x00u) != *reinterpret_cast<const uint32_t*>(empty + 0x00u)) return false;
    if (dst[0x04u] != empty[0x04u] || dst[0x08u] != 0u || dst[0xF8u] != empty[0xF8u]) return false;

    static constexpr size_t kBlocks[][2] = {
        {0x20u, 26u}, {0x50u, 26u}, {0x78u, 8u}, {0x88u, 26u}, {0xB0u, 26u}, {0xD8u, 26u}
    };
    for (const auto& b : kBlocks) {
        if (std::memcmp(dst + b[0], empty + b[0], b[1]) != 0) return false;
    }
    return true;
}

static void __fastcall detour_fleet_move_serial_post(void* fleet_move) {
    g_micro.m5a_calls.fetch_add(1, std::memory_order_relaxed);

    auto*          fmb    = static_cast<uint8_t*>(fleet_move);
    const uint8_t* fleet  = *reinterpret_cast<const uint8_t* const*>(fmb + micro_rva::kFleetMoveFleetPtrOff);
    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fleet + micro_rva::kFleetFlagsOff);

    // When bit 9 of fleet->flags_0x1018 is 0, BOTH branches of 0x00ab4ce0 jump unconditionally
    // to 0x00b521f7 (clearing [fm + 0x188] to the default empty SFleetMoveTarget)!
    if (((fflags >> 9) & 1u) != 0) {
        g_micro.orig_serial_post(fleet_move);
        return;
    }

    const uintptr_t base = g_micro.exe_base;
    std::call_once(g_micro.empty_tgt_once, [base]() {
        std::memset(g_micro.empty_move_target, 0, sizeof(g_micro.empty_move_target));
        auto init_empty = reinterpret_cast<FleetMoveTargetInitFn>(base + micro_rva::kFleetMoveTargetInitEmpty);
        init_empty(g_micro.empty_move_target);
    });

    uint8_t* pending_tgt = fmb + micro_rva::kFleetMovePendingTgtOff;
    if (!g_micro.verify_s3b) {
        if (is_fleet_move_target_already_empty(pending_tgt, g_micro.empty_move_target)) {
            g_micro.m5a_zero_write_skips.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        auto assign_tgt = reinterpret_cast<FleetMoveTargetAssignFn>(base + micro_rva::kFleetMoveTargetAssign);
        assign_tgt(pending_tgt, g_micro.empty_move_target);
        return;
    }

    if (!is_fleet_move_target_already_empty(pending_tgt, g_micro.empty_move_target)) {
        auto assign_tgt = reinterpret_cast<FleetMoveTargetAssignFn>(base + micro_rva::kFleetMoveTargetAssign);
        assign_tgt(pending_tgt, g_micro.empty_move_target);
    } else {
        g_micro.m5a_zero_write_skips.fetch_add(1, std::memory_order_relaxed);
    }

    uint8_t fast_snap[0x100];
    std::memcpy(fast_snap, pending_tgt, sizeof(fast_snap));
    g_micro.orig_serial_post(fleet_move);
    g_micro.verify_checks.fetch_add(1, std::memory_order_relaxed);
    if (std::memcmp(fast_snap, pending_tgt, sizeof(fast_snap)) != 0) {
        record_micro_mismatch("M5a_CFleetMoveSerialPost");
    }
}

// ============================================================================
// S4M1: Persistent 8T CCD0 CFleetMoveManager::MicroUpdate (0x00b4fc80)
// ============================================================================
struct S4M1Stage12Ctx {
    const uint32_t* fleet_handles;
    void**          fleet_moves;
};

static void s4m1_stage1_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto*           ctx        = static_cast<S4M1Stage12Ctx*>(raw_ctx);
    const uintptr_t base       = g_micro.exe_base;
    const uintptr_t flt_pool   = base + micro_rva::kFleetPoolPtr;
    const uintptr_t null_flt   = base + micro_rva::kNullFleetPtr;
    auto            stage1_fn  = reinterpret_cast<FleetMoveStageFn>(base + micro_rva::kFleetMoveStage1Body);

    for (uint32_t i = beg; i < end; ++i) {
        set_debug_thread_loop_index(static_cast<int32_t>(i));
        void* flt = resolve_pool_entity_micro(flt_pool, null_flt, ctx->fleet_handles[i], micro_rva::kFleetHandleOff);
        void* fm  = static_cast<uint8_t*>(flt) + micro_rva::kFleetMoveSubObjOff;
        ctx->fleet_moves[i] = fm;
        stage1_fn(fm);
    }
}

static void s4m1_stage2_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto* ctx       = static_cast<S4M1Stage12Ctx*>(raw_ctx);
    auto  stage2_fn = reinterpret_cast<FleetMoveStageFn>(g_micro.exe_base + micro_rva::kFleetMoveStage2Body);
    for (uint32_t i = beg; i < end; ++i) {
        set_debug_thread_loop_index(static_cast<int32_t>(i));
        stage2_fn(ctx->fleet_moves[i]);
    }
}

struct S4M1Stage4Ctx {
    void* const* ships;
    uint64_t     stationary_skips[MicroWorkerPoolV314::kMaxWorkers];
};

static bool can_stationary_zero_write_skip_ship(const uint8_t* sb, uintptr_t base) noexcept {
    if (*reinterpret_cast<const uint8_t*>(base + micro_rva::kInstantFormationSnapByte) != 0) {
        return false;
    }

    const uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFlagsOff);
    const bool disabled_or_mia = (((sflags >> 5) & 1u) != 0) || (((sflags >> 8) & 1u) != 0);

    // 1. Warp fade [ship + 0x9d0] must already be at its clamped steady state
    const int32_t warp_state = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipWarpStateOff);
    const int64_t cur_fade   = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipWarpFadeOff);
    const int64_t want_fade  = (warp_state == 1) ? micro_rva::kFixedPointOne : 0LL;
    if (cur_fade != want_fade) {
        return false;
    }

    // 2. Next-buffer kinematics must already match primary kinematics (0 bytes to copy either direction)
    if (!is_ship_kinematics_synced_v314(sb)) {
        return false;
    }

    if (disabled_or_mia) {
        return true;
    }

    // 3. Must NOT be in combat movement mode
    const uint32_t des_h  = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipDesignHandleOff);
    void*          design = resolve_pool_entity_micro(base + micro_rva::kShipDesignPoolPtr,
                                                      base + micro_rva::kNullShipDesignPtr,
                                                      des_h, micro_rva::kShipDesignHandleFieldOff);
    const uint8_t* size_sub = *reinterpret_cast<const uint8_t* const*>(
        static_cast<const uint8_t*>(design) + micro_rva::kShipDesignSizeSubPtrOff);
    if (size_sub[micro_rva::kShipSizeImmobileByteOff] == 0) {
        const uint32_t flt_h = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFleetHandleOff);
        void*          flt   = resolve_pool_entity_micro(base + micro_rva::kFleetPoolPtr,
                                                         base + micro_rva::kNullFleetPtr,
                                                         flt_h, micro_rva::kFleetHandleOff);
        const auto*    fb    = static_cast<const uint8_t*>(flt);
        const uint8_t* cptr  = *reinterpret_cast<const uint8_t* const*>(fb + micro_rva::kFleetCombatPtrOff);
        if (cptr &&
            *reinterpret_cast<const int32_t*>(cptr + 0x234u) != 0 &&
            *reinterpret_cast<const int32_t*>(fb + micro_rva::kFleetCombatStateIntOff) != 0 &&
            (((*reinterpret_cast<const uint32_t*>(fb + micro_rva::kFleetFlagsOff)) >> 1) & 1u) == 0)
        {
            return false;
        }
    }

    // 4. Primary kinematics must already equal exact formation target & target heading
    if (*reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosXOff)   != *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetXOff))   return false;
    if (*reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosYOff)   != *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetYOff))   return false;
    if (*reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosSysOff)!= *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFormTargetSysOff))return false;
    if (sb[micro_rva::kShipPosB0Off] != sb[micro_rva::kShipFormTargetB0Off]) return false;
    if (sb[micro_rva::kShipPosB1Off] != sb[micro_rva::kShipFormTargetB1Off]) return false;
    if (*reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosFltOff)!= *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFormTargetFltOff))return false;
    if (*reinterpret_cast<const int64_t*>(sb + micro_rva::kShipSpeedOff)  != 0LL) return false;

    const int64_t heading   = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipHeadingOff);
    const int64_t tgt_angle = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipFormTargetAngleOff);
    if (heading != tgt_angle || heading < -micro_rva::kFixedPiWrap || heading > micro_rva::kFixedPiWrap) {
        return false;
    }
    return true;
}

static void s4m1_stage4_worker(uint32_t worker_id, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto*           ctx       = static_cast<S4M1Stage4Ctx*>(raw_ctx);
    const uintptr_t base      = g_micro.exe_base;
    auto&           dirty_vec = g_micro.dirty_ships_per_worker[worker_id];
    const int64_t   fade_step = *reinterpret_cast<const int64_t*>(base + micro_rva::kShipWarpFadeStepGlobal);

    auto combat_move_fn = reinterpret_cast<ShipCombatMoveFn>(base + micro_rva::kShipCombatMoveUpdate);
    ShipMoveTowardsFormFn form_move_fn = g_micro.m2a_on
        ? &detour_ship_move_towards_formation
        : reinterpret_cast<ShipMoveTowardsFormFn>(base + micro_rva::kShipMoveTowardsFormation);

    uint64_t skipped = 0;
    for (uint32_t i = beg; i < end; ++i) {
        if (i + 2 < end) {
            const char* pf = static_cast<const char*>(ctx->ships[i + 2]);
            _mm_prefetch(pf + 0x28, _MM_HINT_T0);
            _mm_prefetch(pf + 0xd8, _MM_HINT_T0);
            _mm_prefetch(pf + 0x100, _MM_HINT_T0);
        }

        set_debug_thread_loop_index(static_cast<int32_t>(i));
        void* ship = ctx->ships[i];
        auto* sb   = static_cast<uint8_t*>(ship);

        if (call_vfn_bool_micro(sb + 0x28u, 0x68u)) {
            if (!g_micro.verify_s4 && can_stationary_zero_write_skip_ship(sb, base)) {
                ++skipped;
                continue;
            }

            copy_ship_kinematics_forward_v314(sb);
            dirty_vec.push_back(ship);

            const uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFlagsOff);
            if (((sflags >> 5) & 1u) == 0 && ((sflags >> 8) & 1u) == 0) {
                bool use_combat_move = false;
                const uint32_t des_h  = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipDesignHandleOff);
                void*          design = resolve_pool_entity_micro(base + micro_rva::kShipDesignPoolPtr,
                                                                  base + micro_rva::kNullShipDesignPtr,
                                                                  des_h, micro_rva::kShipDesignHandleFieldOff);
                const uint8_t* size_sub = *reinterpret_cast<const uint8_t* const*>(
                    static_cast<const uint8_t*>(design) + micro_rva::kShipDesignSizeSubPtrOff);
                if (size_sub[micro_rva::kShipSizeImmobileByteOff] == 0) {
                    const uint32_t flt_h = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipFleetHandleOff);
                    void*          flt   = resolve_pool_entity_micro(base + micro_rva::kFleetPoolPtr,
                                                                     base + micro_rva::kNullFleetPtr,
                                                                     flt_h, micro_rva::kFleetHandleOff);
                    const auto*    fb    = static_cast<const uint8_t*>(flt);
                    const uint8_t* cptr  = *reinterpret_cast<const uint8_t* const*>(fb + micro_rva::kFleetCombatPtrOff);
                    if (cptr &&
                        *reinterpret_cast<const int32_t*>(cptr + 0x234u) != 0 &&
                        *reinterpret_cast<const int32_t*>(fb + micro_rva::kFleetCombatStateIntOff) != 0 &&
                        (((*reinterpret_cast<const uint32_t*>(fb + micro_rva::kFleetFlagsOff)) >> 1) & 1u) == 0)
                    {
                        use_combat_move = true;
                    }
                }

                uint8_t* out_base      = sb + micro_rva::kShipNextBaseOff;
                int64_t* inout_heading = reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextHeadingOff);
                int64_t* out_vel       = reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextVelXOff);
                int64_t* inout_speed   = reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextSpeedOff);
                int32_t* inout_cstate  = reinterpret_cast<int32_t*>(sb + micro_rva::kShipNextCombatStateOff);

                if (use_combat_move) {
                    combat_move_fn(ship, out_base, inout_heading, out_vel, inout_speed, inout_cstate);
                } else {
                    form_move_fn(ship, out_base, inout_heading, out_vel, inout_speed);
                }
            }
        }

        // Exact warp-fade step at 0x00b4fad4..0x00b4fb2a (runs even for dead ships in vanilla!)
        const int32_t warp_state = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipWarpStateOff);
        int64_t       fade       = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipWarpFadeOff);
        fade = (warp_state == 1) ? (fade + fade_step) : (fade - fade_step);
        if (fade < 0) fade = 0;
        else if (fade > micro_rva::kFixedPointOne) fade = micro_rva::kFixedPointOne;
        *reinterpret_cast<int64_t*>(sb + micro_rva::kShipWarpFadeOff) = fade;
    }

    ctx->stationary_skips[worker_id] += skipped;
}

static void s4m1_stage5_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto* ships = static_cast<void* const*>(raw_ctx);
    for (uint32_t i = beg; i < end; ++i) {
        auto* sb = static_cast<uint8_t*>(ships[i]);
        if (call_vfn_bool_micro(sb + 0x28u, 0x68u)) {
            copy_ship_kinematics_backward_v314(sb);
        }
    }
}

struct ParallelTrackerGuard {
    uintptr_t base                = 0;
    uint8_t*  in_par_ptr          = nullptr;
    uint32_t* phase_mask_ptr      = nullptr;
    uint8_t   saved_in_par        = 0;
    uint32_t  saved_phase_mask    = 0;
    uint32_t  saved_tracker_flags = 0;
    bool      saved_valid_        = false;
    bool      tracker_active_     = false;

    ParallelTrackerGuard(uintptr_t b, uint8_t* in_par, uint32_t* phase_mask) noexcept
        : base(b), in_par_ptr(in_par), phase_mask_ptr(phase_mask) {}

    ~ParallelTrackerGuard() noexcept {
        if (tracker_active_) {
            exit_stage(true);
        } else if (saved_valid_) {
            *phase_mask_ptr = saved_phase_mask;
            *in_par_ptr     = saved_in_par;
            saved_valid_    = false;
        }
    }

    ParallelTrackerGuard(const ParallelTrackerGuard&)            = delete;
    ParallelTrackerGuard& operator=(const ParallelTrackerGuard&) = delete;

    void enter(uint32_t phase_mask) noexcept {
        if (!saved_valid_) {
            saved_in_par     = *in_par_ptr;
            saved_phase_mask = *phase_mask_ptr;
            saved_valid_     = true;
        }
        *phase_mask_ptr = phase_mask;
        *in_par_ptr     = 1u;

        auto get_tracker    = reinterpret_cast<GetDebugTrackerFn>(base + micro_rva::kGetDebugTracker);
        auto* tracker_bytes = static_cast<uint8_t*>(get_tracker());
        saved_tracker_flags = *reinterpret_cast<const uint32_t*>(tracker_bytes + 0x38u);
        *reinterpret_cast<uint32_t*>(tracker_bytes + 0x38u) = saved_tracker_flags | 2u;
        tracker_active_ = true;
    }

    void exit_stage(bool restore_globals) noexcept {
        if (tracker_active_) {
            auto get_tracker    = reinterpret_cast<GetDebugTrackerFn>(base + micro_rva::kGetDebugTracker);
            auto flush_tracker  = reinterpret_cast<FlushDebugTrackerFn>(base + micro_rva::kFlushDebugTracker);
            auto* tracker_bytes = static_cast<uint8_t*>(get_tracker());
            const uint32_t cur  = *reinterpret_cast<const uint32_t*>(tracker_bytes + 0x38u);
            if ((cur & 2u) != 0 && (saved_tracker_flags & 2u) == 0) {
                flush_tracker(tracker_bytes);
            }
            *reinterpret_cast<uint32_t*>(tracker_bytes + 0x38u) = saved_tracker_flags;
            tracker_active_ = false;
        }

        if (restore_globals && saved_valid_) {
            *phase_mask_ptr = saved_phase_mask;
            *in_par_ptr     = saved_in_par;
            saved_valid_    = false;
        }
    }
};

static void __fastcall detour_fleet_move_mgr_micro_update(void* mgr, void* a2) {
    const uintptr_t base = g_micro.exe_base;
    if (*reinterpret_cast<const int32_t*>(base + micro_rva::kSingleThreadFlagGlobal) == 1 ||
        GetCurrentThreadId() != g_micro.main_tid ||
        !g_micro.pool.try_acquire_dispatch())
    {
        g_micro.orig_fleet_move_mgr(mgr, a2);
        return;
    }

    g_micro.s4m1_ticks.fetch_add(1, std::memory_order_relaxed);

    const uint8_t* flt_arr   = reinterpret_cast<const uint8_t*>(base + micro_rva::kActiveFleetMoveHandles);
    const int32_t  flt_cnt   = *reinterpret_cast<const int32_t*>(flt_arr + 0x14u);
    const uint32_t* flt_hnds = (flt_cnt > 0) ? *reinterpret_cast<const uint32_t* const*>(flt_arr + 0x08u) : nullptr;

    g_micro.fleet_move_ptrs.resize(flt_cnt > 0 ? static_cast<size_t>(flt_cnt) : 0u);
    const uint32_t nt = g_micro.pool.num_threads();

    ParallelTrackerGuard guard(
        base,
        reinterpret_cast<uint8_t*>(base + micro_rva::kInParallelFlagGlobal),
        reinterpret_cast<uint32_t*>(base + micro_rva::kParallelPhaseMaskGlobal)
    );

    // Stage 1: FleetMove Stage 1 (phase mask 0x400)
    S4M1Stage12Ctx s12_ctx{flt_hnds, g_micro.fleet_move_ptrs.data()};
    guard.enter(0x400u);
    if (flt_cnt > 0) {
        const uint32_t n     = static_cast<uint32_t>(flt_cnt);
        const uint32_t grain = std::max<uint32_t>(4u, (n + nt * 3u - 1u) / (nt * 3u));
        g_micro.pool.run_range_acquired(n, grain, &s4m1_stage1_worker, &s12_ctx);
    }
    guard.exit_stage(false);

    // Stage 2: FleetMove Stage 2 (phase mask 0x800)
    guard.enter(0x800u);
    if (flt_cnt > 0) {
        const uint32_t n     = static_cast<uint32_t>(flt_cnt);
        const uint32_t grain = std::max<uint32_t>(4u, (n + nt * 3u - 1u) / (nt * 3u));
        g_micro.pool.run_range_acquired(n, grain, &s4m1_stage2_worker, &s12_ctx);
    }
    guard.exit_stage(true);

    // Stage 3: SerialPost on main thread
    if (flt_cnt > 0) {
        FleetMoveSerialPostFn serial_fn = g_micro.m5a_on
            ? &detour_fleet_move_serial_post
            : reinterpret_cast<FleetMoveSerialPostFn>(base + micro_rva::kFleetMoveSerialPost);
        for (int32_t i = 0; i < flt_cnt; ++i) {
            serial_fn(g_micro.fleet_move_ptrs[static_cast<size_t>(i)]);
        }
        g_micro.s4m1_fleets_processed.fetch_add(static_cast<uint64_t>(flt_cnt), std::memory_order_relaxed);
    }

    // Stage 4: Parallel Ship Kinematics + Zero-Write Stationary Skip (phase mask 0x100)
    const uint8_t* ship_arr = reinterpret_cast<const uint8_t*>(base + micro_rva::kStaticShipPtrArr);
    const int32_t  ship_cnt = *reinterpret_cast<const int32_t*>(ship_arr + 0x14u);
    void* const*   ships    = (ship_cnt > 0) ? *reinterpret_cast<void* const* const*>(ship_arr + 0x08u) : nullptr;

    for (uint32_t w = 0; w < nt; ++w) {
        g_micro.dirty_ships_per_worker[w].clear();
    }
    S4M1Stage4Ctx s4_ctx{ships, {}};

    guard.enter(0x100u);
    if (ship_cnt > 0) {
        const uint32_t n     = static_cast<uint32_t>(ship_cnt);
        const uint32_t grain = std::max<uint32_t>(16u, (n + nt * 4u - 1u) / (nt * 4u));
        g_micro.pool.run_range_acquired(n, grain, &s4m1_stage4_worker, &s4_ctx);
    }
    guard.exit_stage(false);

    uint64_t total_skipped = 0;
    g_micro.dirty_ships_flat.clear();
    for (uint32_t w = 0; w < nt; ++w) {
        total_skipped += s4_ctx.stationary_skips[w];
        const auto& dv = g_micro.dirty_ships_per_worker[w];
        if (!dv.empty()) {
            g_micro.dirty_ships_flat.insert(g_micro.dirty_ships_flat.end(), dv.begin(), dv.end());
        }
    }
    if (total_skipped > 0) {
        g_micro.s4m1_ships_stationary_skipped.fetch_add(total_skipped, std::memory_order_relaxed);
    }

    // Stage 5: Compact Dirty-Only Ship CopyBack (phase mask 0x80)
    const uint32_t dirty_n = static_cast<uint32_t>(g_micro.dirty_ships_flat.size());
    guard.enter(0x80u);
    if (dirty_n > 0) {
        const uint32_t grain = std::max<uint32_t>(32u, (dirty_n + nt * 2u - 1u) / (nt * 2u));
        g_micro.pool.run_range_acquired(dirty_n, grain, &s4m1_stage5_worker, g_micro.dirty_ships_flat.data());
        g_micro.s4m1_ships_dirty_copied.fetch_add(dirty_n, std::memory_order_relaxed);
    }
    guard.exit_stage(true);

    g_micro.pool.release_dispatch();
}

// ============================================================================
// S4M2: Persistent 8T CCD0 CShipAuraManager::MicroUpdate (0x00b3c0b0)
// ============================================================================
static void s4m2_aura_worker(uint32_t /*worker_id*/, uint32_t beg, uint32_t end, void* raw_ctx) noexcept {
    auto* fleets  = static_cast<void* const*>(raw_ctx);
    auto  aura_fn = reinterpret_cast<ShipAuraUpdateFleetFn>(g_micro.exe_base + micro_rva::kShipAuraUpdateFleet);
    for (uint32_t i = beg; i < end; ++i) {
        if (i + 2 < end) {
            _mm_prefetch(static_cast<const char*>(fleets[i + 2]) + 0x228, _MM_HINT_T0);
        }
        set_debug_thread_loop_index(static_cast<int32_t>(i));
        aura_fn(fleets[i]);
    }
}

static void __fastcall detour_ship_aura_mgr_micro_update(uint32_t arg) {
    const uintptr_t base = g_micro.exe_base;
    if (*reinterpret_cast<const int32_t*>(base + micro_rva::kSingleThreadFlagGlobal) == 1 ||
        GetCurrentThreadId() != g_micro.main_tid ||
        !g_micro.pool.try_acquire_dispatch())
    {
        g_micro.orig_aura_mgr(arg);
        return;
    }

    g_micro.s4m2_ticks.fetch_add(1, std::memory_order_relaxed);

    // Preserve debug tracker log @ 0x00b3c0cd..0x00b3c0f4
    if (*reinterpret_cast<const uint8_t*>(base + micro_rva::kSuppressAuraDbgLogByte) == 0) {
        auto get_tracker   = reinterpret_cast<GetDebugTrackerFn>(base + micro_rva::kGetDebugTracker);
        const auto* trk    = static_cast<const uint8_t*>(get_tracker());
        if ((trk[0x38u] & 1u) != 0) {
            auto dbg_log = reinterpret_cast<DbgTrackerLogFn>(base + micro_rva::kDbgTrackerLog);
            dbg_log(reinterpret_cast<const char*>(base + micro_rva::kAuraDbgFileStr),
                    0x22,
                    reinterpret_cast<const char*>(base + micro_rva::kAuraDbgFmtStr));
        }
    }

    const uint8_t* gs       = *reinterpret_cast<const uint8_t* const*>(base + micro_rva::kGameStatePtr);
    const int32_t  flt_cnt  = *reinterpret_cast<const int32_t*>(gs + micro_rva::kGameStateActFleetsCount);
    g_micro.aura_fleets.clear();

    uint64_t empty_skipped = 0;
    if (flt_cnt > 0) {
        const uint32_t* flt_handles = *reinterpret_cast<const uint32_t* const*>(gs + micro_rva::kGameStateActFleetsData);
        const uintptr_t flt_pool    = base + micro_rva::kFleetPoolPtr;
        const uintptr_t null_flt    = base + micro_rva::kNullFleetPtr;

        for (int32_t i = 0; i < flt_cnt; ++i) {
            void* flt = resolve_pool_entity_micro(flt_pool, null_flt, flt_handles[i], micro_rva::kFleetHandleOff);
            auto* fb  = static_cast<uint8_t*>(flt);
            if (!call_vfn_bool_micro(fb + 0x08u, 0x20u)) continue;
            // 0x00b3d4b0 exits when fleet->ship_count_0x234 <= 0
            if (*reinterpret_cast<const int32_t*>(fb + micro_rva::kFleetShipCountOff) <= 0) {
                ++empty_skipped;
                continue;
            }
            g_micro.aura_fleets.push_back(flt);
        }
    }
    if (empty_skipped > 0) {
        g_micro.s4m2_empty_fleets_skipped.fetch_add(empty_skipped, std::memory_order_relaxed);
    }

    ParallelTrackerGuard guard(
        base,
        reinterpret_cast<uint8_t*>(base + micro_rva::kInParallelFlagGlobal),
        reinterpret_cast<uint32_t*>(base + micro_rva::kParallelPhaseMaskGlobal)
    );
    guard.enter(0x80u);

    const uint32_t n = static_cast<uint32_t>(g_micro.aura_fleets.size());
    if (n > 0) {
        const uint32_t nt    = g_micro.pool.num_threads();
        const uint32_t grain = std::max<uint32_t>(8u, (n + nt * 3u - 1u) / (nt * 3u));
        g_micro.pool.run_range_acquired(n, grain, &s4m2_aura_worker, g_micro.aura_fleets.data());
        g_micro.s4m2_fleets_dispatched.fetch_add(n, std::memory_order_relaxed);
    }

    guard.exit_stage(true);
    g_micro.pool.release_dispatch();
}

// ============================================================================
// S4M6: CShipSection::MicroUpdate (0x004c65b0) Non-Combat Fast-Skip & Zero-Write
// ============================================================================
static void __fastcall detour_ship_section_micro_update(void* section, const void* ctx) {
    g_micro.s4m6_calls.fetch_add(1, std::memory_order_relaxed);

    const auto* cb = static_cast<const uint8_t*>(ctx);
    // In active combat ([ctx + 0x10] != 0), delegate to original for weapon cooldowns & strike craft launches
    if (cb[0x10u] != 0) {
        g_micro.orig_section_micro(section, ctx);
        return;
    }

    auto*         sb         = static_cast<uint8_t*>(section);
    const int32_t hangar_cnt = *reinterpret_cast<const int32_t*>(sb + micro_rva::kSectionHangarsCountOff);
    if (hangar_cnt <= 0) {
        g_micro.s4m6_no_hangar_fast.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    void* const* hangars     = *reinterpret_cast<void* const* const*>(sb + micro_rva::kSectionHangarsDataOff);
    uint64_t     zero_writes = 0;

    if (!g_micro.verify_s4) {
        for (int32_t i = 0; i < hangar_cnt; ++i) {
            auto*          hb    = static_cast<uint8_t*>(hangars[i]);
            const uint8_t* tmpl  = *reinterpret_cast<const uint8_t* const*>(hb + micro_rva::kHangarTemplatePtrOff);
            const int32_t  bcnt  = *reinterpret_cast<const int32_t*>(tmpl + micro_rva::kHangarTmplBaseCountOff);
            const int64_t  breg  = *reinterpret_cast<const int64_t*>(tmpl + micro_rva::kHangarTmplBaseRegenOff);
            const int64_t  mcd   = *reinterpret_cast<const int64_t*>(tmpl + micro_rva::kHangarTmplMaxCooldownOff);

            const int64_t  old_craft = *reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCraftOff);
            const int64_t  old_cd    = *reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCooldownOff);
            int64_t        new_craft = old_craft;
            int64_t        new_cd    = old_cd;

            step_noncombat_hangar_regen_v314(bcnt, breg, mcd, &new_craft, &new_cd);
            if (new_craft == old_craft && new_cd == old_cd) {
                ++zero_writes;
                continue;
            }
            *reinterpret_cast<int64_t*>(hb + micro_rva::kHangarCurCraftOff)    = new_craft;
            *reinterpret_cast<int64_t*>(hb + micro_rva::kHangarCurCooldownOff) = new_cd;
        }
        if (zero_writes > 0) {
            g_micro.s4m6_full_hangar_zero_write.fetch_add(zero_writes, std::memory_order_relaxed);
        }
        return;
    }

    // Shadow verification path for S4M6
    struct HangarPair { int64_t craft; int64_t cd; };
    std::vector<HangarPair> saved(static_cast<size_t>(hangar_cnt));
    std::vector<HangarPair> fast_out(static_cast<size_t>(hangar_cnt));

    for (int32_t i = 0; i < hangar_cnt; ++i) {
        const auto*    hb   = static_cast<const uint8_t*>(hangars[i]);
        const uint8_t* tmpl = *reinterpret_cast<const uint8_t* const*>(hb + micro_rva::kHangarTemplatePtrOff);
        saved[static_cast<size_t>(i)] = {
            *reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCraftOff),
            *reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCooldownOff)
        };
        fast_out[static_cast<size_t>(i)] = saved[static_cast<size_t>(i)];
        step_noncombat_hangar_regen_v314(
            *reinterpret_cast<const int32_t*>(tmpl + micro_rva::kHangarTmplBaseCountOff),
            *reinterpret_cast<const int64_t*>(tmpl + micro_rva::kHangarTmplBaseRegenOff),
            *reinterpret_cast<const int64_t*>(tmpl + micro_rva::kHangarTmplMaxCooldownOff),
            &fast_out[static_cast<size_t>(i)].craft,
            &fast_out[static_cast<size_t>(i)].cd);
    }

    g_micro.orig_section_micro(section, ctx);
    g_micro.verify_checks.fetch_add(1, std::memory_order_relaxed);
    for (int32_t i = 0; i < hangar_cnt; ++i) {
        const auto* hb = static_cast<const uint8_t*>(hangars[i]);
        if (*reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCraftOff) != fast_out[static_cast<size_t>(i)].craft ||
            *reinterpret_cast<const int64_t*>(hb + micro_rva::kHangarCurCooldownOff) != fast_out[static_cast<size_t>(i)].cd)
        {
            record_micro_mismatch("S4M6_CShipSectionMicroUpdate");
            break;
        }
    }
}

} // namespace

// ============================================================================
// Public Standalone Building Blocks & Verify Table
// ============================================================================
size_t get_v314_micro_verify_table(const MicroHookVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kMicroVerifyTable;
    }
    return sizeof(kMicroVerifyTable) / sizeof(kMicroVerifyTable[0]);
}

void copy_ship_kinematics_forward_v314(uint8_t* sb) noexcept {
    // Exact 11-field mapping from 0x00b4f8d4..0x00b4f96e (note +0x138 -> +0x9b0, +0x128 -> +0x9b8!)
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextPosXOff)        = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosXOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextPosYOff)        = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosYOff);
    *reinterpret_cast<uint32_t*>(sb + micro_rva::kShipNextPosSysOff)     = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosSysOff);
    sb[micro_rva::kShipNextPosB0Off]                                     = sb[micro_rva::kShipPosB0Off];
    sb[micro_rva::kShipNextPosB1Off]                                     = sb[micro_rva::kShipPosB1Off];
    *reinterpret_cast<uint32_t*>(sb + micro_rva::kShipNextPosFltOff)     = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosFltOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextSpeedOff)       = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipSpeedOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextHeadingOff)     = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipHeadingOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextVelXOff)        = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipVelXOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipNextVelYOff)        = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipVelYOff);
    *reinterpret_cast<int32_t*>(sb + micro_rva::kShipNextCombatStateOff) = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipCombatMoveStateOff);
}

void copy_ship_kinematics_backward_v314(uint8_t* sb) noexcept {
    // Exact 11-field mapping from 0x00b4fbbe..0x00b4fc54
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipPosXOff)            = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextPosXOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipPosYOff)            = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextPosYOff);
    *reinterpret_cast<uint32_t*>(sb + micro_rva::kShipPosSysOff)         = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipNextPosSysOff);
    sb[micro_rva::kShipPosB0Off]                                         = sb[micro_rva::kShipNextPosB0Off];
    sb[micro_rva::kShipPosB1Off]                                         = sb[micro_rva::kShipNextPosB1Off];
    *reinterpret_cast<uint32_t*>(sb + micro_rva::kShipPosFltOff)         = *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipNextPosFltOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipSpeedOff)           = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextSpeedOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipHeadingOff)         = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextHeadingOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipVelXOff)            = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextVelXOff);
    *reinterpret_cast<int64_t*>(sb + micro_rva::kShipVelYOff)            = *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextVelYOff);
    *reinterpret_cast<int32_t*>(sb + micro_rva::kShipCombatMoveStateOff) = *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipNextCombatStateOff);
}

bool is_ship_kinematics_synced_v314(const uint8_t* sb) noexcept {
    return
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextPosXOff)        == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosXOff) &&
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextPosYOff)        == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipPosYOff) &&
        *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipNextPosSysOff)     == *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosSysOff) &&
        sb[micro_rva::kShipNextPosB0Off]                                           == sb[micro_rva::kShipPosB0Off] &&
        sb[micro_rva::kShipNextPosB1Off]                                           == sb[micro_rva::kShipPosB1Off] &&
        *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipNextPosFltOff)     == *reinterpret_cast<const uint32_t*>(sb + micro_rva::kShipPosFltOff) &&
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextSpeedOff)       == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipSpeedOff) &&
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextHeadingOff)     == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipHeadingOff) &&
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextVelXOff)        == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipVelXOff) &&
        *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipNextVelYOff)        == *reinterpret_cast<const int64_t*>(sb + micro_rva::kShipVelYOff) &&
        *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipNextCombatStateOff) == *reinterpret_cast<const int32_t*>(sb + micro_rva::kShipCombatMoveStateOff);
}

void step_noncombat_hangar_regen_v314(
    int32_t  base_count,
    int64_t  base_regen,
    int64_t  max_cooldown,
    int64_t* inout_cur_craft,
    int64_t* inout_cur_cooldown) noexcept
{
    // Exact instruction sequence at 0x004c66ac..0x004c67ad:
    // 1. Overflow check: `lea rax, [rcx + 0x7ffffffffffffffe]; cmp rax, -4; ja clamp_neg1`
    //    which tests `uint64_t(base_regen + 0x7ffffffffffffffeULL) > 0xfffffffffffffffcULL`,
    //    i.e., `base_regen == INT64_MIN || base_regen == INT64_MIN+1 || base_regen == INT64_MAX`!
    int64_t regen_step = -1;
    const uint64_t ov_chk = static_cast<uint64_t>(base_regen) + 0x7FFFFFFFFFFFFFFEULL;
    if (ov_chk <= 0xFFFFFFFFFFFFFFFCULL) {
        // `(base_regen * 100000) / 1000000` via magic `0x431bde82d7b634db`, `sar 18`, `+ sign`
        const int64_t scaled = static_cast<int64_t>(static_cast<uint64_t>(base_regen) * 100000ULL);
        int64_t hi = 0;
        _mul128(scaled, 0x431BDE82D7B634DBLL, &hi);
        const int64_t q = hi >> 18;
        regen_step = q + static_cast<int64_t>(static_cast<uint64_t>(q) >> 63);
    }

    const int64_t max_craft = static_cast<int64_t>(base_count) * micro_rva::kFixedPointOne;
    int64_t next_craft = *inout_cur_craft + regen_step;
    if (next_craft > max_craft) {
        next_craft = max_craft;
    }
    *inout_cur_craft = next_craft;

    int64_t next_cd = *inout_cur_cooldown + 10000LL; // +0x2710
    if (next_cd >= max_cooldown) {
        next_cd = max_cooldown;
    }
    *inout_cur_cooldown = next_cd;
}

MicroV314StatsSnapshot get_v314_micro_stats() noexcept {
    MicroV314StatsSnapshot s;
    s.enabled                       = g_micro.enabled;
    s.installed                     = g_micro.installed;
    s.s3b_enabled                   = g_micro.s3b_on;
    s.s4_enabled                    = g_micro.s4_on;
    s.hooks_ok                      = g_micro.hooks_ok;
    s.hooks_failed                  = g_micro.hooks_failed;
    s.worker_threads                = g_micro.pool.num_threads();

    s.m1_calls                      = g_micro.m1_calls.load(std::memory_order_relaxed);
    s.m1_noop_skips                 = g_micro.m1_noop_skips.load(std::memory_order_relaxed);

    s.m2a_calls                     = g_micro.m2a_calls.load(std::memory_order_relaxed);
    s.m2a_snap_fast                 = g_micro.m2a_snap_fast.load(std::memory_order_relaxed);

    s.m5a_calls                     = g_micro.m5a_calls.load(std::memory_order_relaxed);
    s.m5a_zero_write_skips          = g_micro.m5a_zero_write_skips.load(std::memory_order_relaxed);

    s.s4m1_ticks                    = g_micro.s4m1_ticks.load(std::memory_order_relaxed);
    s.s4m1_fleets_processed         = g_micro.s4m1_fleets_processed.load(std::memory_order_relaxed);
    s.s4m1_ships_stationary_skipped = g_micro.s4m1_ships_stationary_skipped.load(std::memory_order_relaxed);
    s.s4m1_ships_dirty_copied       = g_micro.s4m1_ships_dirty_copied.load(std::memory_order_relaxed);

    s.s4m2_ticks                    = g_micro.s4m2_ticks.load(std::memory_order_relaxed);
    s.s4m2_fleets_dispatched        = g_micro.s4m2_fleets_dispatched.load(std::memory_order_relaxed);
    s.s4m2_empty_fleets_skipped     = g_micro.s4m2_empty_fleets_skipped.load(std::memory_order_relaxed);

    s.s4m6_calls                    = g_micro.s4m6_calls.load(std::memory_order_relaxed);
    s.s4m6_no_hangar_fast           = g_micro.s4m6_no_hangar_fast.load(std::memory_order_relaxed);
    s.s4m6_full_hangar_zero_write   = g_micro.s4m6_full_hangar_zero_write.load(std::memory_order_relaxed);

    s.verify_checks                 = g_micro.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches             = g_micro.verify_mismatches.load(std::memory_order_relaxed);
    return s;
}

// ============================================================================
// Module Entry Points (mts::v314)
// ============================================================================
OptModuleResult init_opt_micro(const MtContext& ctx) {
    OptModuleResult res;
    res.name = "v314_micro";

    const bool s3b_on = mts_env_bool(L"MTS_OPT_MICRO", false);
    const bool s4_on  = mts_env_bool(L"MTS_OPT_S4_MICRO", false);

    res.enabled = (s3b_on || s4_on);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary),
                      "disabled (set MTS_OPT_MICRO=1 or MTS_OPT_S4_MICRO=1)");
        return res;
    }
    if (ctx.exe_base == 0) {
        std::snprintf(res.summary, sizeof(res.summary), "aborted (exe_base == 0)");
        return res;
    }

    g_micro.exe_base   = ctx.exe_base;
    g_micro.log_fn     = ctx.log_fn;
    g_micro.main_tid   = GetCurrentThreadId();
    g_micro.enabled    = true;
    g_micro.s3b_on     = s3b_on;
    g_micro.s4_on      = s4_on;
    g_micro.verify_s3b = mts_env_bool(L"MTS_MICRO_VERIFY", false);
    g_micro.verify_s4  = mts_env_bool(L"MTS_S4_MICRO_VERIFY", false);

    const bool m1_on   = s3b_on && mts_env_bool(L"MTS_OPT_MICRO_SHIPSER", true);
    const bool m2a_on  = s3b_on && mts_env_bool(L"MTS_OPT_MICRO_FORMSNAP", true);
    const bool m5a_on  = s3b_on && mts_env_bool(L"MTS_OPT_MICRO_SERIALPOST", true);
    const bool s4m1_on = s4_on  && mts_env_bool(L"MTS_OPT_S4_MICRO_FLEETMOVE", true);
    const bool s4m2_on = s4_on  && mts_env_bool(L"MTS_OPT_S4_MICRO_AURA", true);
    const bool s4m6_on = s4_on  && mts_env_bool(L"MTS_OPT_S4_MICRO_SECTION", true);

    g_micro.m2a_on  = m2a_on;
    g_micro.m5a_on  = m5a_on;
    g_micro.s4m6_on = s4m6_on;

    if (s4m1_on || s4m2_on) {
        int env_threads = mts_env_int(L"MTS_S4_MICRO_THREADS", 0);
        if (env_threads <= 0) {
            env_threads = mts_env_int(L"MTS_MICRO_THREADS", 0);
        }
        if (env_threads <= 0) {
            env_threads = mts_env_int(L"MTS_OPT_S4_MICRO_THREADS", 0);
        }
        if (env_threads <= 0) {
            env_threads = mts_env_int(L"MTS_OPT_MICRO_THREADS", 0);
        }
        uint32_t target_threads = 8u;
        if (env_threads > 0) {
            target_threads = static_cast<uint32_t>(std::clamp(env_threads, 2, 16));
        } else if (ctx.physical_cores >= 2) {
            target_threads = std::min<uint32_t>(ctx.physical_cores, 8u);
        }
        const uint64_t aff = (ctx.is_asymmetric_vcache && ctx.vcache_ccd_mask != 0) ? ctx.vcache_ccd_mask : 0ULL;
        g_micro.pool.init(target_threads, aff);

        g_micro.fleet_move_ptrs.reserve(4096);
        g_micro.dirty_ships_flat.reserve(16384);
        g_micro.aura_fleets.reserve(4096);
        for (uint32_t w = 0; w < target_threads; ++w) {
            g_micro.dirty_ships_per_worker[w].reserve(4096);
        }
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

    if (m1_on) {
        install_one("M1_CShipMicroUpdateSerial", micro_rva::kShipMicroUpdateSerial,
                    reinterpret_cast<void*>(&detour_ship_micro_update_serial),
                    reinterpret_cast<void**>(&g_micro.orig_ship_micro_ser),
                    kSigShipMicroSerial, sizeof(kSigShipMicroSerial));
    }
    if (m2a_on) {
        install_one("M2a_CShipMoveTowardsFormation", micro_rva::kShipMoveTowardsFormation,
                    reinterpret_cast<void*>(&detour_ship_move_towards_formation),
                    reinterpret_cast<void**>(&g_micro.orig_move_towards),
                    kSigMoveTowardsForm, sizeof(kSigMoveTowardsForm));
    }
    if (m5a_on) {
        install_one("M5a_CFleetMoveSerialPost", micro_rva::kFleetMoveSerialPost,
                    reinterpret_cast<void*>(&detour_fleet_move_serial_post),
                    reinterpret_cast<void**>(&g_micro.orig_serial_post),
                    kSigFleetMoveSerialPost, sizeof(kSigFleetMoveSerialPost));
    }
    if (s4m1_on) {
        install_one("S4M1_CFleetMoveMgrMicroUpdate", micro_rva::kFleetMoveMgrMicroUpdate,
                    reinterpret_cast<void*>(&detour_fleet_move_mgr_micro_update),
                    reinterpret_cast<void**>(&g_micro.orig_fleet_move_mgr),
                    kSigFleetMoveMgrMicro, sizeof(kSigFleetMoveMgrMicro));
    }
    if (s4m2_on) {
        install_one("S4M2_CShipAuraMgrMicroUpdate", micro_rva::kShipAuraMgrMicroUpdate,
                    reinterpret_cast<void*>(&detour_ship_aura_mgr_micro_update),
                    reinterpret_cast<void**>(&g_micro.orig_aura_mgr),
                    kSigShipAuraMgrMicro, sizeof(kSigShipAuraMgrMicro));
    }
    if (s4m6_on) {
        install_one("S4M6_CShipSectionMicroUpdate", micro_rva::kShipSectionMicroUpdate,
                    reinterpret_cast<void*>(&detour_ship_section_micro_update),
                    reinterpret_cast<void**>(&g_micro.orig_section_micro),
                    kSigShipSectionMicro, sizeof(kSigShipSectionMicro));
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_micro.orig_ship_micro_ser = nullptr;
        g_micro.orig_move_towards   = nullptr;
        g_micro.orig_serial_post    = nullptr;
        g_micro.orig_fleet_move_mgr = nullptr;
        g_micro.orig_aura_mgr       = nullptr;
        g_micro.orig_section_micro  = nullptr;
        res.hooks_ok                = 0u;
    }

    g_micro.hooks_ok     = res.hooks_ok;
    g_micro.hooks_failed = res.hooks_failed;
    res.installed        = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_micro.installed    = res.installed;

    std::snprintf(res.summary, sizeof(res.summary),
                  "s3b=%d s4=%d workers=%u verify=%d/%d",
                  s3b_on ? 1 : 0, s4_on ? 1 : 0,
                  g_micro.pool.num_threads(),
                  g_micro.verify_s3b ? 1 : 0, g_micro.verify_s4 ? 1 : 0);
    return res;
}

void shutdown_opt_micro(bool process_terminating) {
    g_micro.pool.shutdown(process_terminating);
    if (!process_terminating) {
        g_micro.fleet_move_ptrs.clear();
        g_micro.dirty_ships_flat.clear();
        g_micro.aura_fleets.clear();
        for (auto& v : g_micro.dirty_ships_per_worker) {
            v.clear();
        }
    }
    g_micro.installed = false;
}

void append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos) {
    const MicroV314StatsSnapshot s = get_v314_micro_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"s3b\": %s, \"s4\": %s, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, \"workers\": %u, "
        "\"m1_calls\": %llu, \"m1_noop_skips\": %llu, "
        "\"m2a_calls\": %llu, \"m2a_snap_fast\": %llu, "
        "\"m5a_calls\": %llu, \"m5a_zero_write\": %llu, "
        "\"s4m1_ticks\": %llu, \"s4m1_fleets\": %llu, \"s4m1_stat_skips\": %llu, \"s4m1_dirty_copied\": %llu, "
        "\"s4m2_ticks\": %llu, \"s4m2_fleets\": %llu, \"s4m2_empty_skips\": %llu, "
        "\"s4m6_calls\": %llu, \"s4m6_no_hangar\": %llu, \"s4m6_full_zero_write\": %llu, "
        "\"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.s3b_enabled ? "true" : "false",
        s.s4_enabled ? "true" : "false",
        s.hooks_ok, s.hooks_failed, s.worker_threads,
        static_cast<unsigned long long>(s.m1_calls),
        static_cast<unsigned long long>(s.m1_noop_skips),
        static_cast<unsigned long long>(s.m2a_calls),
        static_cast<unsigned long long>(s.m2a_snap_fast),
        static_cast<unsigned long long>(s.m5a_calls),
        static_cast<unsigned long long>(s.m5a_zero_write_skips),
        static_cast<unsigned long long>(s.s4m1_ticks),
        static_cast<unsigned long long>(s.s4m1_fleets_processed),
        static_cast<unsigned long long>(s.s4m1_ships_stationary_skipped),
        static_cast<unsigned long long>(s.s4m1_ships_dirty_copied),
        static_cast<unsigned long long>(s.s4m2_ticks),
        static_cast<unsigned long long>(s.s4m2_fleets_dispatched),
        static_cast<unsigned long long>(s.s4m2_empty_fleets_skipped),
        static_cast<unsigned long long>(s.s4m6_calls),
        static_cast<unsigned long long>(s.s4m6_no_hangar_fast),
        static_cast<unsigned long long>(s.s4m6_full_hangar_zero_write),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::v314
