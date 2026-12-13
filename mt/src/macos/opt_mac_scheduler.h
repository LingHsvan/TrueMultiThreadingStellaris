#pragma once

#include "mac_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <pthread.h>

namespace mts::mac {

// ============================================================================
// Stage M1B: Apple Silicon AMP P/E-Core Scheduler, alignas(128) Lock-Free
// TaskSlab, ISB Spin-Wait, Per-Task CNTVCT_EL0 Timer & MidTick Render Gate
// Target: Stellaris Corona Borealis v4.6.2 (9281) native arm64 Mach-O
// ============================================================================

MacModuleStatus init_opt_mac_scheduler(const MacContext& ctx);
void            shutdown_opt_mac_scheduler();

// Cross-module render pre-gate hook (used by opt_mac_render for fast-forward pacing).
// Returning false suppresses MidTickRender before querying CNTVCT_EL0 or SDL refresh rate.
void mac_set_midtick_pregate(bool (*fn)());
bool mac_check_midtick_pregate();

// ============================================================================
// Verified Stellaris v4.6.2 (9281) arm64 Scheduler RVAs (unslid base 0x100000000)
// Every entry is 4-byte aligned in __TEXT,__text and verified in LC_FUNCTION_STARTS.
// ============================================================================
namespace mac_sched_off {

inline constexpr uintptr_t kWorkerRingDrain        = 0x000125b8ULL; // SharedRing::DrainOnWorkerSubmit (287 worker sites)
inline constexpr uintptr_t kSpinWaitTask           = 0x00019bd8ULL; // SpinWaitTask(STaskHandle*) (154 + 205 WaitGroup sites)
inline constexpr uintptr_t kShouldRenderMidTickQpc = 0x00973d5cULL; // ShouldRenderMidTickQpc(void* idler, double margin_sec)
inline constexpr uintptr_t kTaskSlabAlloc          = 0x0278d794ULL; // TaskSlab::Alloc(this, size, align)
inline constexpr uintptr_t kTaskSlabFree           = 0x0278d8bcULL; // TaskSlab::Free(this, ptr)
inline constexpr uintptr_t kWakeWorkersCount       = 0x02795bacULL; // CPdxTaskSubQueue::WakeWorkersCount(subqueue, count)
inline constexpr uintptr_t kWakeWorkers            = 0x02795c70ULL; // CPdxTaskSubQueue::WakeWorkers(subqueue, mode)
inline constexpr uintptr_t kPdxTaskSpawn           = 0x0279601cULL; // PdxTaskSpawn(int32_t threads_arg)
inline constexpr uintptr_t kWaitGroupAppend        = 0x02796674ULL; // CTaskWaitGroup::AppendResize
inline constexpr uintptr_t kWaitGroupMove          = 0x02796d70ULL; // CTaskWaitGroup::MoveAssignHandles
inline constexpr uintptr_t kWorkerTrampoline       = 0x02797888ULL; // CPdxTaskWorker::ThreadEntry(worker)
inline constexpr uintptr_t kAddWorkers             = 0x02799428ULL; // CPdxTaskPool::AddWorkers(pool, count, prio)
inline constexpr uintptr_t kExecuteTask            = 0x02799dbcULL; // CPdxTaskWorker::ExecuteTask(worker, task)
inline constexpr uintptr_t kWorkerPopOrWait        = 0x0279a100ULL; // CPdxTaskWorker::WorkerPopOrWait(worker, out_task)
inline constexpr uintptr_t kSubmitSingleTask       = 0x0279a68cULL; // CPdxTaskPool::AddTasks<Single>
inline constexpr uintptr_t kSubmitBatchTask        = 0x0279a8b0ULL; // CPdxTaskPool::AddTasks<Batch>
inline constexpr uintptr_t kGetCpuCount            = 0x0279c5e0ULL; // PdxGetCpuCount()

// Verified arm64 struct layout constants (Clang / libc++ ABI)
inline constexpr size_t kPoolSubQueueAboveNormalOff = 0x100u;
inline constexpr size_t kPoolSubQueueNormalOff      = 0x400u;
inline constexpr size_t kPoolSubQueueBelowNormalOff = 0x700u;
inline constexpr size_t kPoolSubQueueStride         = 0x300u;
inline constexpr size_t kPoolAboveNormalCountOff    = 0x3c8u;
inline constexpr size_t kPoolNormalCountOff         = 0x6c8u;
inline constexpr size_t kPoolBelowNormalCountOff    = 0x9c8u;

inline constexpr size_t kSubQueueSlotsPtrOff        = 0x00u;
inline constexpr size_t kSubQueueSlotCountOff       = 0x18u;
inline constexpr size_t kSubQueueExecCountOff       = 0x80u;
inline constexpr size_t kSubQueuePopCountOff        = 0xc0u;
inline constexpr size_t kSubQueueWorkersOff         = 0xc8u;
inline constexpr size_t kSubQueueWorkerCountOff     = 0x2c8u;
inline constexpr size_t kSubQueueContainerPtrOff    = 0x2d8u;

inline constexpr size_t kWaitSlotStride             = 0x78u; // 64B std::mutex + 48B std::condition_variable + 1B state + 7B pad
inline constexpr size_t kWaitSlotMutexOff           = 0x00u;
inline constexpr size_t kWaitSlotCondOff            = 0x40u;
inline constexpr size_t kWaitSlotStateOff           = 0x70u;

inline constexpr size_t kContainerWriteIdxOff       = 0x80u;
inline constexpr size_t kContainerReadIdxOff        = 0xc0u;
inline constexpr size_t kContainerRingBufOff        = 0x100u;

inline constexpr size_t kWorkerPoolPtrOff           = 0x00u;
inline constexpr size_t kWorkerShutdownStateOff     = 0x13u;
inline constexpr size_t kWorkerBusyFlagOff          = 0x14u;
inline constexpr size_t kWorkerSleepFlagOff         = 0x15u;
inline constexpr size_t kWorkerIdxOff               = 0x40u; // int32_t (differs from MSVC +0x48!)
inline constexpr size_t kWorkerPrioOff              = 0x44u; // int32_t (differs from MSVC +0x4c!)
inline constexpr size_t kWorkerActiveUsOff          = 0x48u; // uint64_t atomic active microseconds
inline constexpr size_t kWorkerSleepUsOff           = 0x50u; // uint64_t atomic sleep microseconds
inline constexpr size_t kWorkerPrivWriteIdxOff      = 0x100u;
inline constexpr size_t kWorkerPrivReadIdxOff       = 0x140u;
inline constexpr size_t kWorkerPrivRingBufOff       = 0x180u;

inline constexpr size_t kTaskFunctorPtrOff          = 0x18u;
inline constexpr size_t kTaskSlabPtrOff             = 0x20u;
inline constexpr size_t kTaskRefCountOff            = 0x28u;
inline constexpr size_t kTaskStateOff               = 0x2cu; // uint8_t (differs from MSVC +0x4c!)

inline constexpr size_t kTaskHandleTaskPtrOff       = 0x10u;
inline constexpr size_t kTaskHandleFlagsOff         = 0x18u;

} // namespace mac_sched_off

// ============================================================================
// Hardware CNTVCT_EL0 1-Cycle Counter Helpers (24 MHz on Apple Silicon)
// ============================================================================

#ifndef MTS_MAC_HAS_READ_CNTVCT
#define MTS_MAC_HAS_READ_CNTVCT 1
inline uint64_t mac_read_cntvct() noexcept {
#if defined(__aarch64__)
    uint64_t val = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(val));
    return val;
#else
    return 0;
#endif
}
#endif

inline uint64_t mac_read_cntfrq() noexcept {
#if defined(__aarch64__)
    uint64_t val = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(val));
    return val ? val : 24000000ULL;
#else
    return 24000000ULL;
#endif
}

inline uint64_t mac_cnt_to_us(uint64_t delta_cnt, uint64_t cntfrq_hz) noexcept {
    if (cntfrq_hz == 24000000ULL) {
        return delta_cnt / 24ULL;
    }
    if (cntfrq_hz == 0ULL) {
        return 0ULL;
    }
    return static_cast<uint64_t>((static_cast<__uint128_t>(delta_cnt) * 1000000ULL) / cntfrq_hz);
}

// Exact Clausewitz ring slot dispersion permutation (verified at 0x10279a208 & 0x10279a264).
inline uint32_t mac_scramble_ring_idx(uint32_t idx, uint32_t mask) noexcept {
    const uint32_t base = idx & mask;
    const uint32_t mix  = (idx ^ (idx >> 3u)) & 7u;
    return (base ^ (mix << 3u)) ^ mix;
}

// ============================================================================
// 1. alignas(128) Lock-Free Per-Thread TaskSlab (64B / 128B / 256B classes)
//    Backed by contiguous 80 MiB mmap virtual arena + 40-bit ABA-tagged LSE CAS
// ============================================================================

class alignas(kAppleCacheLine) MacLockFreeTaskSlab {
public:
    static constexpr size_t   kClassCount      = 3;
    static constexpr size_t   kSlotSizes[3]    = { 64u, 128u, 256u };
    static constexpr size_t   kClassBytes[3]   = { 32u * 1024u * 1024u, 32u * 1024u * 1024u, 16u * 1024u * 1024u };
    static constexpr size_t   kClassOffsets[3] = { 0u, 32u * 1024u * 1024u, 64u * 1024u * 1024u };
    static constexpr size_t   kArenaTotalBytes = 80u * 1024u * 1024u;
    static constexpr size_t   kCommitChunk     = 2u * 1024u * 1024u;
    static constexpr uint32_t kBatchSize       = 64u;
    static constexpr uint32_t kMaxThreads      = 256u;

    struct Stats {
        uint64_t fast_allocs     = 0;
        uint64_t fast_frees      = 0;
        uint64_t batch_pops      = 0;
        uint64_t batch_pushes    = 0;
        uint64_t arena_carves    = 0;
        uint64_t fallback_allocs = 0;
        uint64_t fallback_frees  = 0;
        uint64_t committed_bytes = 0;
    };

    bool  init();
    void  shutdown();

    // Fast path: returns 64B-aligned slot (or 128B/256B-aligned when size > 64), nullptr on fallback.
    void* try_alloc(size_t size, uint32_t align) noexcept;

    // Fast path: returns true if ptr belongs to our 80 MiB arena and was recycled; false if foreign.
    bool  try_free(void* ptr) noexcept;

    bool  owns_ptr(const void* ptr) const noexcept;
    void  record_fallback_alloc() noexcept;
    void  record_fallback_free() noexcept;
    Stats get_stats() const noexcept;

private:
    struct alignas(16) FreeNode {
        FreeNode* batch_next;  // global ABA-tagged stack link across batches
        FreeNode* next;        // intra-batch link across up to kBatchSize slots
        uint32_t  batch_count;
        uint32_t  pad0;
    };

    struct LocalClassCache {
        FreeNode* cur_head   = nullptr;
        uint32_t  cur_count  = 0;
        uint32_t  pad0       = 0;
        FreeNode* spare_head = nullptr;
    };

    struct alignas(kAppleCacheLine) ThreadCache {
        LocalClassCache cls[kClassCount] = {};
        uint64_t        fast_allocs      = 0;
        uint64_t        fast_frees       = 0;
        uint64_t        batch_pops       = 0;
        uint64_t        batch_pushes     = 0;
        uint64_t        arena_carves     = 0;
    };
    static_assert(alignof(ThreadCache) == kAppleCacheLine, "Apple Silicon 128B cacheline alignment required");
    static_assert((sizeof(ThreadCache) % kAppleCacheLine) == 0, "ThreadCache stride must be multiple of 128B");

    struct alignas(kAppleCacheLine) SizeClass {
        std::atomic<uint64_t> global_head{0}; // [63:24] 40-bit ABA tag | [23:0] 1-based 64B slot index
        uintptr_t             base_addr{0};
        size_t                capacity_bytes{0};
        size_t                slot_size{0};
        std::atomic<uint64_t> bump_bytes{0};
        std::atomic<uint64_t> committed_bytes{0};
        std::mutex            commit_mutex{};
    };
    static_assert(alignof(SizeClass) == kAppleCacheLine, "Apple Silicon 128B cacheline alignment required");

    ThreadCache* get_thread_cache() noexcept;
    FreeNode*    carve_batch(uint32_t cls_idx) noexcept;
    void         push_global_batch(uint32_t cls_idx, FreeNode* head) noexcept;
    FreeNode*    pop_global_batch(uint32_t cls_idx) noexcept;

    uintptr_t             arena_base_   = 0;
    size_t                threads_bytes_ = 0;
    ThreadCache*          threads_      = nullptr;
    pthread_key_t         tls_key_      = 0;
    bool                  tls_key_ok_   = false;
    std::atomic<bool>     initialized_{false};
    std::atomic<uint32_t> thread_count_{0};
    std::atomic<uint64_t> fallback_allocs_{0};
    std::atomic<uint64_t> fallback_frees_{0};
    SizeClass             classes_[kClassCount]{};
};

// ============================================================================
// 2. AMP P-Core / E-Core Topology Policy Planner
// ============================================================================

struct MacAmpTopologyPlan {
    uint32_t total_cores           = 0;
    uint32_t p_cores               = 0;
    uint32_t e_cores               = 0;
    int32_t  target_normal_total   = 0; // Main + Task_N workers (matches p_cores when unforced)
    int32_t  target_normal_workers = 0; // target_normal_total - 1
    int32_t  bn_worker_cap         = 0; // max(2, e_cores) or MTS_BN_CAP
    bool     p_threads_forced_env  = false;
    bool     use_p_user_initiated  = true; // QOS_CLASS_USER_INITIATED (0x19), NEVER 0x21!
    bool     use_bn_utility_qos    = true; // QOS_CLASS_UTILITY (0x11) -> E-cores
};

MacAmpTopologyPlan compute_mac_amp_plan(
    const MacCpuTopology& topo,
    int32_t               mts_p_threads_env,
    int32_t               mts_bn_cap_env,
    bool                  use_p_user_initiated = true,
    bool                  use_bn_utility_qos   = true) noexcept;

// ============================================================================
// 3. Calibrated ARM64 ISB Spin-Wait (eliminates 2.89% / 29.9% swtch_pri storm)
// ============================================================================

// Spins on task completion byte `state_ptr` until `((*state_ptr) & 0xFEu) == 2u` (state 2 or 3).
// Returns number of throttled `sched_yield()` fallback calls executed.
uint64_t apple_spin_wait_state(
    const std::atomic<uint8_t>* state_ptr,
    uint32_t                    max_outer_iters = 45u,
    uint32_t                    isb_cap         = 512u) noexcept;

// ============================================================================
// 4. Smart SubQueue Wakeup Engine (fixes WakeWorkersCount fallthrough bug +
//    replaces pthread_cond_broadcast with targeted notify_one)
// ============================================================================

struct MacWakeSyncCallbacks {
    void (*mtx_lock)(void* mtx)     = nullptr;
    void (*mtx_unlock)(void* mtx)   = nullptr;
    void (*cnd_signal)(void* cond)  = nullptr; // notify_one (pthread_cond_signal), NOT broadcast!
};

struct MacWakeSmartStats {
    uint64_t calls_total       = 0;
    uint64_t sleeping_woken    = 0;
    uint64_t running_armed     = 0;
    uint64_t skipped_redundant = 0;
    uint64_t nested_calls      = 0;
    uint64_t nested_woken      = 0;
};

void mac_wake_subqueue_smart_impl(
    uint8_t*                    subqueue,
    int32_t                     mode,
    int32_t                     count_hint,
    bool                        only_if_pending,
    bool                        from_nested,
    int32_t                     self_worker_idx,
    const MacWakeSyncCallbacks& cb,
    MacWakeSmartStats*          stats) noexcept;

// ============================================================================
// 5. CNTVCT_EL0 MidTick Render Gate (Hz cap + 5 ms negative cache)
// ============================================================================

struct alignas(kAppleCacheLine) MacMidTickGate {
    int32_t               target_hz{15};          // -1 = monitor Hz + neg cache only, 0 = suppress all, >0 = max Hz
    uint64_t              cntfrq_hz{24000000ULL};
    uint64_t              min_interval_cnt{0};    // cntfrq_hz / target_hz
    uint64_t              neg_cache_cnt{0};       // 5 ms negative cache (cntfrq_hz / 200)
    uint64_t              last_allowed_cnt{0};
    uint64_t              last_neg_cnt{0};
    std::atomic<uint64_t> total_calls{0};
    std::atomic<uint64_t> fast_hz_skips{0};
    std::atomic<uint64_t> neg_cache_skips{0};
    std::atomic<uint64_t> pregate_skips{0};
    std::atomic<uint64_t> orig_calls{0};
    std::atomic<uint64_t> allowed_renders{0};

    void configure(int32_t hz, uint64_t freq_hz, uint32_t neg_cache_ms = 5u) noexcept;

    // Evaluates pregate -> Hz interval -> 5 ms negative cache -> orig_fn(idler, margin_sec).
    uint32_t evaluate(
        void*    idler,
        double   margin_sec,
        uint64_t now_cnt,
        uint32_t (*orig_fn)(void*, double),
        bool     pregate_ok = true) noexcept;
};

// ============================================================================
// Static Hook Verification Table & Diagnostics
// ============================================================================

struct MacSchedHookVerifyEntry {
    const char*    name;
    uintptr_t      rva;
    const uint8_t* expected_sig;
    size_t         sig_len;
};

size_t get_mac_scheduler_verify_table(const MacSchedHookVerifyEntry** out_entries) noexcept;

struct MacSchedulerTelemetry {
    bool                  enabled             = false;
    uint32_t              hooks_ok            = 0;
    uint32_t              hooks_failed        = 0;
    MacAmpTopologyPlan    amp_plan            = {};
    uint64_t              p_qos_applied       = 0;
    uint64_t              bn_qos_utility      = 0;
    uint64_t              normal_capped       = 0;
    uint64_t              bn_capped           = 0;
    uint64_t              exec_tasks_fast     = 0;
    uint64_t              pop_fast_hits       = 0;
    uint64_t              pop_sentinel_sleeps = 0;
    uint64_t              spin_calls          = 0;
    uint64_t              spin_yields         = 0;
    MacWakeSmartStats     wake_stats          = {};
    MacLockFreeTaskSlab::Stats slab_stats     = {};
    uint64_t              midtick_total       = 0;
    uint64_t              midtick_hz_skips    = 0;
    uint64_t              midtick_neg_skips   = 0;
    uint64_t              midtick_pre_skips   = 0;
    uint64_t              midtick_orig_calls  = 0;
    uint64_t              midtick_allowed     = 0;
};

MacSchedulerTelemetry get_mac_scheduler_telemetry() noexcept;

} // namespace mts::mac
