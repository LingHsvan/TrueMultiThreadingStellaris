#pragma once

#include "../mt_module.h"
#include "../topology.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Verified Stellaris Circinus v3.14.1592653 (b9c5) Scheduler & Sync RVAs
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000)
// ============================================================================
namespace sched_rva {

// 1. MTS_OPT_WAKEFIX (Pre-4.0 CPdxTaskPool lock-free MPMC queue + O(1) CAS steal + multi-wake)
constexpr uint32_t kSubmitBatchTask        = 0x01773760u; // SubmitBatchShortTasks(this, fn, count, wg, name_view)
constexpr uint32_t kSubmitSingleTask       = 0x01773540u; // SubmitSingleShortTask(this, fn, wg, byval_name)
constexpr uint32_t kTryStealTask           = 0x01773d30u; // CPdxTaskPool::TryStealAndRunTask(pool, task)
constexpr uint32_t kWorkerLoop             = 0x01773250u; // CPdxTaskWorker::WorkerLoop(worker)

// 2. MTS_OPT_TASKSLAB (Lock-free TLS + SLIST CTask recycler replacing [0x02c18980] 64-cap mutex)
constexpr uint32_t kAllocCTask             = 0x01774c20u; // AllocCTask(const TPdxFunction* fn) -> CTask*
constexpr uint32_t kReleaseCTask           = 0x000a0540u; // CPdxIntrusivePtr<CTask>::Release(CTask** slot)

// 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS (AMD 3D V-Cache CCD0 topology + LongTaskPool demotion)
constexpr uint32_t kGetCpuCount            = 0x01c54c80u; // _Thrd_hardware_concurrency()
constexpr uint32_t kPdxTaskInit            = 0x01774480u; // PdxTaskInit() -> spawns Short & Long task pools
constexpr uint32_t kAddWorkers             = 0x01773f50u; // CPdxTaskPool::AddWorkers(pool, count)
constexpr uint32_t kWorkerTrampoline       = 0x01773240u; // CPdxTaskWorker::ThreadEntry(worker)
constexpr uint32_t kSetThreadPriorityPdx   = 0x01a10460u; // PdxSetThreadPriority(int prio)

// 4. MTS_OPT_ZEN_SPIN (Zen-calibrated WaitGroup barrier replacing blind 65,536-PAUSE oversleep)
constexpr uint32_t kWaitGroupWait          = 0x017743f0u; // CTaskWaitGroup::Wait(wg) (241 call sites)

// 5. MTS_OPT_TTAS (7 verified zero-overflow in-place TTAS CRWSpinLock writer patches)
constexpr uint32_t kTtasCountryRwLock1     = 0x0016c338u; // 24B in 0x0016ba80 [r8+4]  (preserves 0x0016c340 loop target)
constexpr uint32_t kTtasCountryRwLock2     = 0x00bab3a8u; // 24B in 0x00baaeb0 [r8+4]  (preserves 0x00bab3b0 loop target)
constexpr uint32_t kTtasEconRwLock1        = 0x0057a72du; // 19B in 0x0057a5b0 [rbx+4]
constexpr uint32_t kTtasEconRwLock2        = 0x0057ab3du; // 19B in 0x0057a9c0 [rbx+4]
constexpr uint32_t kTtasEconRwLock3        = 0x0057af4du; // 19B in 0x0057add0 [rbx+4]
constexpr uint32_t kTtasEconRwLock4        = 0x0057b35du; // 19B in 0x0057b1e0 [rbx+4]
constexpr uint32_t kTtasTexRwLock          = 0x018e2da4u; // 29B in 0x018e2c80 [rip->0x02be3674]

// 6. MTS_MIDTICK_RENDER_HZ (Mid-tick render Hz limiter + S6 pre-gate across all 44 sites)
constexpr uint32_t kShouldRenderMidTick    = 0x00161940u; // ShouldRenderMidTick(gs, force, offset_sec)
constexpr uint32_t kMidTickRender          = 0x00161a20u; // MidTickRender(...)

// Verified Stellaris v3.14 internal helpers & globals (called/read directly, never hooked)
constexpr uint32_t kCrtMtxLock             = 0x01c54fccu; // _Mtx_lock(void*)
constexpr uint32_t kCrtMtxUnlock           = 0x01c54ff0u; // _Mtx_unlock(void*)
constexpr uint32_t kCrtCndBroadcast        = 0x01c55f5cu; // _Cnd_broadcast(void*) -> WakeAllConditionVariable
constexpr uint32_t kCrtCndSignal           = 0x01c55fd0u; // _Cnd_signal(void*)    -> WakeConditionVariable
constexpr uint32_t kCrtCndWait             = 0x01c560d0u; // _Cnd_wait(void*, void*)
constexpr uint32_t kCrtOpNew               = 0x01c57e70u; // operator new(size_t)
constexpr uint32_t kStdStringAssign        = 0x0009af80u; // std::string::assign(this, ptr, len)
constexpr uint32_t kStdStringDestroy       = 0x0009b170u; // std::string::_Tidy_deallocate(this)
constexpr uint32_t kPdxFuncAssign          = 0x00da7240u; // TPdxFunction<void()>::operator=(this, rhs)
constexpr uint32_t kWaitGroupPushTask      = 0x01774d30u; // CPdxArray<CPdxIntrusivePtr<CTask>>::InsertAt(arr, idx, &task)
constexpr uint32_t kCTaskVtable            = 0x02068240u; // CTask vtable (slot 0 = 0x01774f20 scalar deleting dtor)

// Verified v3.14 TaskPool & Recycler globals
constexpr uint32_t kThreadingEnabledByte   = 0x0228fb40u; // uint8_t g_bThreadingEnabled
constexpr uint32_t kShortTaskPool          = 0x02b0c680u; // CPdxTaskPool g_ShortTaskPool (0x300 bytes)
constexpr uint32_t kLongTaskPool           = 0x02b0c980u; // CPdxTaskPool g_LongTaskPool  (0x300 bytes)
constexpr uint32_t kNumTaskThreads         = 0x02c08268u; // int32_t g_NumTaskThreads
constexpr uint32_t kOrigRecyclerCount      = 0x022900e4u; // int32_t vanilla CTask recycler count (cap 64)
constexpr uint32_t kOrigRecyclerMutex      = 0x02c18980u; // _Mtx_internal_imp_t vanilla CTask recycler mutex
constexpr uint32_t kExeTlsIndex            = 0x02aefd20u; // PE TLS AddressOfIndex (504B /GA slot-0 TLS)

// Verified v3.14 struct field offsets
constexpr size_t   kPoolCondvarOff         = 0x50u;       // _Cnd_internal_imp_t inside CPdxTaskPool
constexpr size_t   kPoolPendingOff         = 0x98u;       // volatile LONG pending_count
constexpr size_t   kPoolDequeMapOff        = 0xa8u;       // CTask*** _Map (2-element blocks)
constexpr size_t   kPoolDequeMapSizeOff    = 0xb0u;       // size_t _Mapsize (power of 2)
constexpr size_t   kPoolDequeMyOff         = 0xb8u;       // size_t _Myoff
constexpr size_t   kPoolDequeMySizeOff     = 0xc0u;       // size_t _Mysize
constexpr size_t   kPoolWorkerCountOff     = 0xdcu;       // int32_t workers._Mysize
constexpr size_t   kWorkerPoolPtrOff       = 0x00u;       // CPdxTaskPool* inside CPdxTaskWorker (0x18B)
constexpr size_t   kWorkerStateOff         = 0x10u;       // int32_t state (0=run, 1=stop_req, 2=stopped)
constexpr size_t   kCTaskSize              = 0x68u;       // 104 bytes
constexpr size_t   kCTaskRefCountOff       = 0x08u;       // volatile LONG refcount
constexpr size_t   kCTaskFuncOff           = 0x10u;       // TPdxFunction<void()> (header @ +0x10, 32B SBO @ +0x18)
constexpr size_t   kCTaskPayloadOff        = 0x18u;       // 32B inline functor storage
constexpr size_t   kCTaskStateOff          = 0x38u;       // volatile LONG state (0=init, 1=queued, 2=exec, 3=done)
constexpr size_t   kCTaskMpmcTagOff        = 0x3cu;       // 4B unused alignment padding -> kMpmcTaskMagic tag
constexpr size_t   kCTaskWaitGroupOff      = 0x40u;       // CTaskWaitGroup* wait_group
constexpr size_t   kCTaskNameOff           = 0x48u;       // std::string debug_name (32B MSVC x64 SSO)
constexpr size_t   kWaitGroupRemOff        = 0x00u;       // volatile LONG remaining
constexpr size_t   kWaitGroupVecOff        = 0x08u;       // CPdxInlineArray<CPdxIntrusivePtr<CTask>, 32>
constexpr size_t   kWaitGroupDataOff       = 0x10u;       // CTask** data
constexpr size_t   kWaitGroupCountOff      = 0x1cu;       // int32_t count

constexpr uint32_t kMpmcTaskMagic          = 0x4D545333u; // 'MTS3' tag in CTask+0x3c padding

} // namespace sched_rva

// ============================================================================
// Reusable & Unit-Testable Core Components (production & test_v314_scheduler)
// ============================================================================

#pragma warning(push)
#pragma warning(disable: 4324)

// Out-of-band lock-free per-thread CTask* object recycler backed by Win32 SLIST
// batches. Never mutates a single byte inside recycled CTask objects (preserving
// vtable, TPdxFunction SBO state, and pre-grown std::string buffers), while
// eliminating 100% of [0x02c18980] global mutex contention and raising the 64-task
// cap to 4,096 tasks across threads.
class LockFreeCTaskRecycler {
public:
    using DestroyFn = void (*)(void* obj, void* user_ctx) noexcept;

    static constexpr uint32_t kBatchSize        = 32u;
    static constexpr uint32_t kLocalCap         = 64u;
    static constexpr uint32_t kMaxGlobalBatches = 128u; // 128 * 32 = 4,096 global cached objects
    static constexpr uint32_t kMaxThreads       = 256u;

    struct Stats {
        uint64_t pop_hits        = 0;
        uint64_t pop_misses      = 0;
        uint64_t push_recycled   = 0;
        uint64_t push_overflow   = 0;
        uint64_t batch_pops      = 0;
        uint64_t batch_pushes    = 0;
    };

    bool  init(DestroyFn destroy_fn, void* destroy_ctx = nullptr);
    void  shutdown(bool process_terminating);

    // Pop a recycled CTask* (fast TLS path: 0 atomics), or nullptr if empty.
    void* try_pop() noexcept;

    // Recycle a refcount==0 CTask* (fast TLS path: 0 atomics). Calls destroy_fn
    // outside any lock if both local cache and global batch pool are full.
    void  recycle(void* obj) noexcept;

    void  record_miss() noexcept;
    Stats get_stats() const noexcept;

private:
    struct alignas(16) BatchNode {
        SLIST_ENTRY slist_entry;
        uint32_t    count;
        uint32_t    pad0;
        void*       items[kBatchSize];
    };

    struct alignas(64) ThreadCache {
        uint32_t count               = 0;
        uint32_t pad0                = 0;
        void*    slots[kLocalCap]    = {};
        uint64_t pop_hits            = 0;
        uint64_t push_recycled       = 0;
        uint64_t push_overflow       = 0;
        uint64_t batch_pops          = 0;
        uint64_t batch_pushes        = 0;
    };

    ThreadCache* get_thread_cache() noexcept;

    alignas(64) SLIST_HEADER free_batch_nodes_ = {};
    alignas(64) SLIST_HEADER full_batches_     = {};

    bool          initialized_  = false;
    DWORD         tls_idx_      = TLS_OUT_OF_INDEXES;
    bool          fast_teb_tls_ = false;
    DestroyFn     destroy_fn_   = nullptr;
    void*         destroy_ctx_  = nullptr;
    volatile LONG thread_count_ = 0;
    volatile LONG64 pop_misses_ = 0;

    BatchNode*    nodes_mem_    = nullptr;
    ThreadCache*  threads_      = nullptr;
};

// Bounded lock-free MPMC ring buffer (Dmitry Vyukov sequence-cell algorithm)
// eliminating [0x02b0c680] pool mutex serialization across ParallelFor batches.
class LockFreeMpmcTaskRing {
public:
    static constexpr size_t kDefaultCapacity = 4096u; // must be power of 2

    bool   init(size_t capacity_pow2 = kDefaultCapacity);
    void   shutdown(bool process_terminating);

    bool   try_push(void* item) noexcept;
    bool   try_pop(void** out_item) noexcept;

    // Signed difference (enqueue_pos - dequeue_pos), clamped >= 0.
    int64_t approx_pending() const noexcept;
    bool    is_initialized() const noexcept { return initialized_; }

private:
    struct alignas(16) Cell {
        volatile LONG64 seq;
        void*           data;
    };

    alignas(64) volatile LONG64 enqueue_pos_ = 0;
    alignas(64) volatile LONG64 dequeue_pos_ = 0;

    Cell*  cells_       = nullptr;
    size_t capacity_    = 0;
    size_t mask_        = 0;
    bool   initialized_ = false;
};

#pragma warning(pop)

// Zen-calibrated WaitGroup / integer-zero spin-wait: checks `*rem_ptr == 0` every
// 8 PAUSE instructions (eliminating vanilla's blind 65,536-PAUSE ~0.9ms oversleep!)
// and throttles kernel SwitchToThread() fallback with 32x PAUSE.
// Returns number of SwitchToThread() fallback yields executed.
uint64_t zen_spin_wait_zero(
    volatile int32_t* rem_ptr,
    uint32_t          max_outer_iters = 32u,
    uint32_t          pause_cap       = 256u) noexcept;

// Configurable QPC-based mid-tick render Hz gate (used by MTS_MIDTICK_RENDER_HZ).
struct MidTickRenderGate {
    int32_t  target_hz        = -1; // -1 = disabled, 0 = suppress all, >0 = max Hz
    int64_t  qpc_freq         = 1;
    int64_t  min_interval_qpc = 0;
    int64_t  last_allowed_qpc = 0;
    uint64_t allowed_count    = 0;
    uint64_t throttled_count  = 0;
    uint64_t render_qpc_total = 0;

    void configure(int32_t hz, int64_t freq) noexcept;
    bool should_allow_peek(int64_t now_qpc) const noexcept;
    bool try_acquire(int64_t now_qpc) noexcept;
};

// Cross-architecture topology planner for v3.14's dual-pool (ShortTask / LongTask) architecture.
struct AffinityPlanV314 {
    uint32_t vcache_lp_count      = 0;
    uint32_t other_lp_count       = 0;
    int32_t  effective_cpu_count  = 0; // >0 overrides _Thrd_hardware_concurrency()
    int32_t  short_pool_cap       = 0; // >0 caps g_ShortTaskPool total workers
    int32_t  long_pool_cap        = 0; // >0 caps g_LongTaskPool total workers
    uint32_t short_vcache_workers = 0; // first K ShortTask workers pinned to primary_mask
    bool     demote_excess_short  = false;
    int32_t  long_worker_win_prio = THREAD_PRIORITY_NORMAL;

    // Stage 7E Hybrid Big.LITTLE / P+E & auto-tuning fields:
    bool     is_hybrid_pe         = false;
    bool     smt_is_auto          = false;
    bool     pin_primary_short    = false;
    uint64_t primary_mask         = 0; // p_core_mask (Hybrid) or vcache_ccd_mask (AMD/Homogeneous)
    uint64_t offload_mask         = 0; // e_core_mask (Hybrid) or other_ccd_mask (Dual-CCD)
    int32_t  zen_spin_mode        = 0;
    bool     zen_spin_on          = false;
    bool     zen_spin_auto_off    = false;
};

AffinityPlanV314 compute_v314_affinity_plan(
    bool     affinity_on,
    int32_t  smt_threads,
    int32_t  belownormal_env,
    bool     is_asymmetric_vcache,
    uint64_t vcache_ccd_mask,
    uint64_t other_ccd_mask) noexcept;

AffinityPlanV314 compute_v314_topology_plan(
    const CpuTopologyInfo& topo,
    bool                   affinity_on,
    bool                   smt_requested,
    int32_t                raw_smt_threads,
    int32_t                belownormal_env,
    int32_t                zen_spin_mode,
    bool                   symmetric_ccd_pin  = false,
    bool                   belownormal_lowest = false) noexcept;

bool run_v314_scheduler_topology_policy_selftest() noexcept;

// Exposed verified descriptor table for static PE verification in test_v314_scheduler.cpp.
struct SchedHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_v314_scheduler_verify_table(const SchedHookVerifyEntry** out_entries) noexcept;

// Exposed TTAS patch descriptors for standalone machine-code live-execution tests.
struct TtasPatchDescriptor {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    const uint8_t* patch_bytes;
    size_t         len;
};

size_t get_v314_ttas_patches(const TtasPatchDescriptor** out_patches) noexcept;

// ============================================================================
// Exact Required Module Entry Points (namespace mts::v314)
// ============================================================================
OptModuleResult init_opt_scheduler(const MtContext& ctx);
void            shutdown_opt_scheduler(bool process_terminating);
void            append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
