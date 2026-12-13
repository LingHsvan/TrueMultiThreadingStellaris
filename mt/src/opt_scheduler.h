#pragma once

#include "mt_module.h"
#include "topology.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Verified Stellaris Corona Borealis v4.6.2 (9281) Scheduler / Sync RVAs
// (ImageBase 0x140000000; every prologue & patch byte statically audited)
// ============================================================================
namespace sched_rva {

// 1. MTS_OPT_WAKEFIX (Nested ParallelFor wakeup + half-wakeup + mutex-storm fix)
constexpr uint32_t kSubmitBatchTask        = 0x0035c6f0u; // CPdxTaskPool::AddTasks<Batch> (skipped by probe when WAKEFIX=1)
constexpr uint32_t kSubmitSingleTask       = 0x0016d850u; // CPdxTaskPool::AddTasks<Single>
constexpr uint32_t kWorkerRingDrain        = 0x0016dbe0u; // SharedRing::DrainOnWorkerSubmit (called by ALL 282 worker branches!)
constexpr uint32_t kWakeWorkers            = 0x01d062a0u; // CPdxTaskSubQueue::WakeWorkers(subqueue, mode)
constexpr uint32_t kWaitGroupMove          = 0x01d02ea0u; // CTaskWaitGroup::MoveAssignHandles (204/211 batch submitter sites!)
constexpr uint32_t kWaitGroupAppend        = 0x01d03120u; // CTaskWaitGroup::AppendResize      (204/211 batch submitter sites!)

// Stellaris CRT sync primitives used by CPdxTaskSubQueue::WaitSlot
constexpr uint32_t kCrtMtxLock             = 0x021eaaa4u; // _Mtx_lock(void*)
constexpr uint32_t kCrtMtxUnlock           = 0x021eaac8u; // _Mtx_unlock(void*)
constexpr uint32_t kCrtCndSignal           = 0x021eba1cu; // _Cnd_signal(void*)

// 2. MTS_OPT_TASKSLAB (Lock-free per-thread TaskSlab allocator)
constexpr uint32_t kTaskSlabAlloc          = 0x01d2e680u; // TaskSlab::Alloc(this, size, align)
constexpr uint32_t kTaskSlabFree           = 0x01d2e7a0u; // TaskSlab::Free(this, ptr)

// 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS (AMD 3D V-Cache topology + SMT unlock)
constexpr uint32_t kGetCpuCount            = 0x01d0a500u; // PdxGetCpuCount()
constexpr uint32_t kPdxTaskSpawn           = 0x01d02ad0u; // pdx_task_spawn(int threads)
constexpr uint32_t kAddWorkers             = 0x01d04cf0u; // CPdxTaskPool::AddWorkers(pool, count, prio)
constexpr uint32_t kWorkerTrampoline       = 0x01d043c0u; // CPdxTaskWorker::ThreadEntry(worker)
constexpr uint32_t kSetThreadPriorityPdx   = 0x01d0a600u; // PdxSetThreadPriority(int prio)

// 4. MTS_OPT_ZEN_SPIN (AMD Zen calibrated PAUSE spin-wait)
constexpr uint32_t kSpinWaitTask           = 0x00171e40u; // SpinWaitTask(STaskHandle*)

// 5. MTS_OPT_TTAS (CModifierNode::MarkDirty & companion RW-spinlock in-place TTAS patches)
constexpr uint32_t kTtasMarkDirty          = 0x002d2decu; // 20B in CModifierNode::MarkDirty (0x002d2d30) [rcx]
constexpr uint32_t kTtasModNodeCompanion   = 0x002ca29cu; // 20B in CModifierNode companion  (0x002ca270) [rax]
constexpr uint32_t kTtasRwLock81feae       = 0x0082393eu; // 18B in RWSpinLock writer        (0x00823920) [rax]
constexpr uint32_t kTtasRwLock1e9b469      = 0x01ea4ff9u; // 23B in RWSpinLock writer        (0x01ea4f50) [rax]
constexpr uint32_t kTtasRwLock1e9b75d      = 0x01ea52edu; // 19B in RWSpinLock writer        (0x01ea5230) [rdi]

// 6. MTS_MIDTICK_RENDER_HZ (Mid-tick render throttling across all 57 sites)
constexpr uint32_t kShouldRenderMidTick    = 0x002e8390u; // ShouldRenderMidTick(game_state, force)
constexpr uint32_t kMidTickRender          = 0x002e8420u; // MidTickRender(...) (skipped by probe when detoured)

// Stellaris PE TLS offsets
constexpr uint32_t kExeTlsIndex            = 0x0334f560u;
constexpr uint32_t kTlsWorkerInit          = 0x10650u;
constexpr uint32_t kTlsWorkerFlag          = 0x10658u;

} // namespace sched_rva

// ============================================================================
// Reusable & Unit-Testable Core Components (used in production & test_scheduler)
// ============================================================================

// Lock-free segregated 64B/128B/256B per-thread slab pool backed by a single
// contiguous lazy-committed virtual arena + ABA-free x64 SLIST_HEADER batching.
#pragma warning(push)
#pragma warning(disable: 4324)
class LockFreeTaskSlab {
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
    void  shutdown(bool process_terminating);

    // Returns 64B-aligned pointer on fast path, or nullptr if size > 256 / align > 64 / full.
    void* try_alloc(size_t size, uint32_t align);

    // Returns true if `ptr` belonged to our arena and was freed; false if foreign/fallback.
    bool  try_free(void* ptr);

    bool  owns_ptr(const void* ptr) const;
    void  record_fallback_alloc();
    void  record_fallback_free();
    Stats get_stats() const;

private:
    struct alignas(16) FreeNode {
        SLIST_ENTRY slist_entry;
        FreeNode*   next;
        uint32_t    batch_count;
    };

    struct LocalClassCache {
        FreeNode* cur_head   = nullptr;
        uint32_t  cur_count  = 0;
        FreeNode* spare_head = nullptr; // either nullptr (0) or exactly kBatchSize nodes
    };

    struct alignas(64) ThreadCache {
        LocalClassCache cls[kClassCount];
        uint64_t        fast_allocs  = 0;
        uint64_t        fast_frees   = 0;
        uint64_t        batch_pops   = 0;
        uint64_t        batch_pushes = 0;
        uint64_t        arena_carves = 0;
    };

    struct alignas(64) SizeClass {
        SLIST_HEADER     global_batches  = {};
        uintptr_t        base_addr       = 0;
        size_t           capacity_bytes  = 0;
        size_t           slot_size       = 0;
        volatile LONG64  bump_bytes      = 0;
        volatile LONG64  committed_bytes = 0;
        SRWLOCK          commit_lock     = SRWLOCK_INIT;
    };

    ThreadCache* get_thread_cache();
    FreeNode*    carve_batch(uint32_t cls_idx);

    uintptr_t      arena_base_       = 0;
    bool           initialized_      = false;
    DWORD          tls_idx_          = TLS_OUT_OF_INDEXES;
    bool           fast_teb_tls_     = false;
    volatile LONG  thread_count_     = 0;
    volatile LONG64 fallback_allocs_ = 0;
    volatile LONG64 fallback_frees_  = 0;

    SizeClass      classes_[kClassCount]    = {};
    ThreadCache*   threads_                 = nullptr; // VirtualAlloc'd aligned array of kMaxThreads
};
#pragma warning(pop)

// Zen-calibrated SpinWaitTask implementation (exact exit condition: (uint8_t)(state - 2) <= 1).
// Returns number of SwitchToThread() fallback yields executed (for telemetry & unit tests).
uint64_t zen_spin_wait_state(volatile uint8_t* state_ptr, uint32_t max_outer_iters = 45u, uint32_t pause_cap = 1024u);

// Configurable QPC-based mid-tick render Hz gate (used by MTS_MIDTICK_RENDER_HZ).
struct MidTickRenderGate {
    int32_t  target_hz        = -1; // -1 = disabled, 0 = suppress all, >0 = max Hz
    int64_t  qpc_freq         = 1;
    int64_t  min_interval_qpc = 0;
    int64_t  last_allowed_qpc = 0;
    uint64_t allowed_count    = 0;
    uint64_t throttled_count  = 0;
    uint64_t render_qpc_total = 0;

    void configure(int32_t hz, int64_t freq);
    bool should_allow_peek(int64_t now_qpc) const;
    bool try_acquire(int64_t now_qpc);
};

// Smart WaitSlot wakeup callback table (for production CRT sync & unit-test mocks).
struct WakeSyncCallbacks {
    int (__cdecl* mtx_lock)(void*)   = nullptr;
    int (__cdecl* mtx_unlock)(void*) = nullptr;
    int (__cdecl* cnd_signal)(void*) = nullptr;
};

struct WakeSmartStats {
    uint64_t calls_total       = 0;
    uint64_t sleeping_woken    = 0;
    uint64_t running_armed     = 0;
    uint64_t skipped_redundant = 0;
    uint64_t nested_calls      = 0;
    uint64_t nested_woken      = 0;
};

// Core smart wakeup engine operating on Stellaris CPdxTaskSubQueue layout.
// `self_worker_idx`: >= 0 when called by a worker thread in this subqueue (excluded from self-wake), -1 otherwise.
void wake_subqueue_smart_impl(
    uint8_t*                 subqueue,
    int32_t                  mode,
    bool                     from_nested,
    int32_t                  self_worker_idx,
    const WakeSyncCallbacks& cb,
    WakeSmartStats*          stats);

// Exposed verified descriptor table for static verification in test_scheduler.cpp.
struct SchedHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_scheduler_verify_table(const SchedHookVerifyEntry** out_entries);

// Exposed TTAS patch descriptors (for standalone live-execution stress test).
bool get_ttas_markdirty_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len);

// Query currently committed LockFreeTaskSlab bytes (0 when disabled) for MTS_MEM_DIAG.
uint64_t get_opt_scheduler_slab_commit_bytes() noexcept;

} // namespace mts
