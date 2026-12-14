#include "opt_scheduler.h"
#include "hook.h"
#include "pal/pal_env.h"
#include "pal/pal_platform.h"
#include "pal/pal_sync.h"
#include "pal/pal_thread.h"
#include "pal/pal_time.h"
#include "target_detect.h"
#include "version_info.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

namespace mts {

// ============================================================================
// Audited Stellaris Cygnus v4.5.2 (9776) macOS ARM64 Scheduler / Sync RVAs
// (Relative to MH_EXECUTE __TEXT vmaddr 0x100000000; every prologue, stub,
//  TLV descriptor, and libc++ struct offset verified against stellaris.orig)
// ============================================================================
namespace cygnus_sched_rva {

// 1. QoS & Threading (5 verified sites)
inline constexpr uint32_t kTaskThreadRun     = 0x0256c188u; // NPdxTaskSchedulerDetail::CTaskThread::Run(void*)
inline constexpr uint32_t kSetMainThread     = 0x02570a70u; // NThreads::SetMainThread()
inline constexpr uint32_t kSetRenderThread   = 0x02570bc0u; // NThreads::SetRenderThread()
inline constexpr uint32_t kGetNumUsable      = 0x02570ee0u; // NThreads::GetNumUsableThreads()
inline constexpr uint32_t kCreateTaskThreads = 0x0256dd28u; // CPdxTaskScheduler::CreateTaskThreads(int, EPriority)

// 2. WakeFix (7 verified sites)
inline constexpr uint32_t kNotifyOne         = 0x0256a570u; // CPdxSimpleSignalQueue::Notify(ENotify)
inline constexpr uint32_t kNotifyCount       = 0x0256a4acu; // CPdxSimpleSignalQueue::Notify(int)
inline constexpr uint32_t kCleanupFinished4k = 0x00012ee0u; // CleanupFinishedTasks<4096, ...> (IsOwnThread nested branch)
inline constexpr uint32_t kTaskArrayAppend   = 0x0256af74u; // CPdxArray<CPdxPtr<CTask>, int>::Append
inline constexpr uint32_t kJobWait           = 0x0256b308u; // CJob::Wait()
inline constexpr uint32_t kJobWaitAndClear   = 0x0256b470u; // CJob::WaitAndClear()
inline constexpr uint32_t kTaskWait          = 0x0001a33cu; // CTask::Wait() const

// 3. MidTickRenderGate (2 verified sites)
inline constexpr uint32_t kIsRenderNeeded    = 0x00707e60u; // CGameState::IsRenderFrameNeeded(bool, double) const
inline constexpr uint32_t kRenderFrame       = 0x00707f2cu; // CGameState::RenderFrame(char const*, int)

// Audited 16-byte ARM64 prologues
inline constexpr uint8_t kSigTaskThreadRun[16] = {
    0xff, 0xc3, 0x00, 0xd1, 0xf4, 0x4f, 0x01, 0xa9,
    0xfd, 0x7b, 0x02, 0xa9, 0xfd, 0x83, 0x00, 0x91
};
inline constexpr uint8_t kSigSetMainThread[16] = {
    0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91,
    0x2a, 0x00, 0x80, 0x52, 0x28, 0x6c, 0x00, 0x90
};
inline constexpr uint8_t kSigSetRenderThread[16] = {
    0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91,
    0xc9, 0x6a, 0x00, 0xb0, 0x29, 0x71, 0x40, 0xf9
};
inline constexpr uint8_t kSigGetNumUsable[16] = {
    0xff, 0x43, 0x03, 0xd1, 0xf4, 0x4f, 0x0b, 0xa9,
    0xfd, 0x7b, 0x0c, 0xa9, 0xfd, 0x03, 0x03, 0x91
};
inline constexpr uint8_t kSigCreateTaskThreads[16] = {
    0xff, 0xc3, 0x04, 0xd1, 0xfc, 0x6f, 0x0d, 0xa9,
    0xfa, 0x67, 0x0e, 0xa9, 0xf8, 0x5f, 0x0f, 0xa9
};
inline constexpr uint8_t kSigNotifyOne[16] = {
    0xf8, 0x5f, 0xbc, 0xa9, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9
};
inline constexpr uint8_t kSigNotifyCount[16] = {
    0xfa, 0x67, 0xbb, 0xa9, 0xf8, 0x5f, 0x01, 0xa9,
    0xf6, 0x57, 0x02, 0xa9, 0xf4, 0x4f, 0x03, 0xa9
};
inline constexpr uint8_t kSigCleanupFinished4k[16] = {
    0xf8, 0x5f, 0xbc, 0xa9, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9
};
inline constexpr uint8_t kSigTaskArrayAppend[16] = {
    0xf8, 0x5f, 0xbc, 0xa9, 0xf6, 0x57, 0x01, 0xa9,
    0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x7b, 0x03, 0xa9
};
inline constexpr uint8_t kSigJobWait[16] = {
    0xf6, 0x57, 0xbd, 0xa9, 0xf4, 0x4f, 0x01, 0xa9,
    0xfd, 0x7b, 0x02, 0xa9, 0xfd, 0x83, 0x00, 0x91
};
inline constexpr uint8_t kSigJobWaitAndClear[16] = {
    0xf6, 0x57, 0xbd, 0xa9, 0xf4, 0x4f, 0x01, 0xa9,
    0xfd, 0x7b, 0x02, 0xa9, 0xfd, 0x83, 0x00, 0x91
};
inline constexpr uint8_t kSigTaskWait[16] = {
    0xf4, 0x4f, 0xbe, 0xa9, 0xfd, 0x7b, 0x01, 0xa9,
    0xfd, 0x43, 0x00, 0x91, 0xf3, 0x03, 0x00, 0xaa
};
inline constexpr uint8_t kSigIsRenderNeeded[16] = {
    0xf6, 0x57, 0xbd, 0xa9, 0xf4, 0x4f, 0x01, 0xa9,
    0xfd, 0x7b, 0x02, 0xa9, 0xfd, 0x83, 0x00, 0x91
};
inline constexpr uint8_t kSigRenderFrame[16] = {
    0xfc, 0x6f, 0xba, 0xa9, 0xfa, 0x67, 0x01, 0xa9,
    0xf8, 0x5f, 0x02, 0xa9, 0xf6, 0x57, 0x03, 0xa9
};

// Host libc++ __stubs (verified at 0x0256a514, 0x0256a524, 0x0256a534)
inline constexpr uint32_t kStubMutexLock       = 0x029982bcu; // std::__1::mutex::lock()
inline constexpr uint32_t kStubMutexUnlock     = 0x029982c8u; // std::__1::mutex::unlock()
inline constexpr uint32_t kStubCvNotifyAll     = 0x02998250u; // std::__1::condition_variable::notify_all()

// Mach-O __DATA,__thread_vars descriptor for TaskThreadMetaData (0x025709f4)
inline constexpr uint32_t kTlvTaskThreadMetaDesc = 0x032c8ef8u;

// Verified libc++ CPdxSignal & STaskThreads & CTaskThread offsets
inline constexpr size_t kSignalStride          = 0x78u;  // 120 bytes (vs 0xa0 MSVC)
inline constexpr size_t kSignalCvOff           = 0x40u;  // std::__1::condition_variable
inline constexpr size_t kSignalStateOff        = 0x70u;  // uint8_t (0=idle, 1=sleep, 2=woken)
inline constexpr size_t kSubqSlotsOff          = 0x00u;
inline constexpr size_t kSubqNumSignalsOff     = 0x18u;
inline constexpr size_t kSubqWorkersOff        = 0xc8u;
inline constexpr size_t kSubqSharedRingOff     = 0x2d8u;
inline constexpr size_t kRingWriteIdxOff       = 0x80u;
inline constexpr size_t kRingReadIdxOff        = 0xc0u;
inline constexpr size_t kTaskPoolBnCountOff    = 0x9c8u; // STaskThreads[BN=0] (+0x700 + 0x2c8)
inline constexpr size_t kTaskThreadPoolOff     = 0x00u;
inline constexpr size_t kTaskThreadBusyOff     = 0x14u;
inline constexpr size_t kTaskThreadIdxOff      = 0x40u;
inline constexpr size_t kTaskThreadPrioOff     = 0x44u;  // 0=BN, 1=N, 2=AN

} // namespace cygnus_sched_rva

namespace {

constexpr SchedHookVerifyEntry kVerifyTable[] = {
    { "Sched_TaskThreadRun",     cygnus_sched_rva::kTaskThreadRun,     cygnus_sched_rva::kSigTaskThreadRun,     sizeof(cygnus_sched_rva::kSigTaskThreadRun),     false },
    { "Sched_SetMainThread",     cygnus_sched_rva::kSetMainThread,     cygnus_sched_rva::kSigSetMainThread,     sizeof(cygnus_sched_rva::kSigSetMainThread),     false },
    { "Sched_SetRenderThread",   cygnus_sched_rva::kSetRenderThread,   cygnus_sched_rva::kSigSetRenderThread,   sizeof(cygnus_sched_rva::kSigSetRenderThread),   false },
    { "Sched_GetNumUsable",      cygnus_sched_rva::kGetNumUsable,      cygnus_sched_rva::kSigGetNumUsable,      sizeof(cygnus_sched_rva::kSigGetNumUsable),      false },
    { "Sched_CreateTaskThreads", cygnus_sched_rva::kCreateTaskThreads, cygnus_sched_rva::kSigCreateTaskThreads, sizeof(cygnus_sched_rva::kSigCreateTaskThreads), false },
    { "Sched_NotifyOne",         cygnus_sched_rva::kNotifyOne,         cygnus_sched_rva::kSigNotifyOne,         sizeof(cygnus_sched_rva::kSigNotifyOne),         false },
    { "Sched_NotifyCount",       cygnus_sched_rva::kNotifyCount,       cygnus_sched_rva::kSigNotifyCount,       sizeof(cygnus_sched_rva::kSigNotifyCount),       false },
    { "Sched_CleanupFinished4k", cygnus_sched_rva::kCleanupFinished4k, cygnus_sched_rva::kSigCleanupFinished4k, sizeof(cygnus_sched_rva::kSigCleanupFinished4k), false },
    { "Sched_TaskArrayAppend",   cygnus_sched_rva::kTaskArrayAppend,   cygnus_sched_rva::kSigTaskArrayAppend,   sizeof(cygnus_sched_rva::kSigTaskArrayAppend),   false },
    { "Sched_JobWait",           cygnus_sched_rva::kJobWait,           cygnus_sched_rva::kSigJobWait,           sizeof(cygnus_sched_rva::kSigJobWait),           false },
    { "Sched_JobWaitAndClear",   cygnus_sched_rva::kJobWaitAndClear,   cygnus_sched_rva::kSigJobWaitAndClear,   sizeof(cygnus_sched_rva::kSigJobWaitAndClear),   false },
    { "Sched_TaskWait",          cygnus_sched_rva::kTaskWait,          cygnus_sched_rva::kSigTaskWait,          sizeof(cygnus_sched_rva::kSigTaskWait),          false },
    { "Sched_IsRenderNeeded",    cygnus_sched_rva::kIsRenderNeeded,    cygnus_sched_rva::kSigIsRenderNeeded,    sizeof(cygnus_sched_rva::kSigIsRenderNeeded),    false },
    { "Sched_RenderFrame",       cygnus_sched_rva::kRenderFrame,       cygnus_sched_rva::kSigRenderFrame,       sizeof(cygnus_sched_rva::kSigRenderFrame),       false },
};

using LibcxxVoidMethodFn = void (*)(void*);
LibcxxVoidMethodFn g_host_mtx_lock   = nullptr;
LibcxxVoidMethodFn g_host_mtx_unlock = nullptr;
LibcxxVoidMethodFn g_host_cv_notify  = nullptr;

int host_mtx_lock_thunk(void* m) {
    if (g_host_mtx_lock) g_host_mtx_lock(m);
    return 0;
}

int host_mtx_unlock_thunk(void* m) {
    if (g_host_mtx_unlock) g_host_mtx_unlock(m);
    return 0;
}

int host_cv_notify_thunk(void* cv) {
    if (g_host_cv_notify) g_host_cv_notify(cv);
    return 0;
}

void wake_subqueue_smart_core(
    uint8_t*                 subqueue,
    int32_t                  mode,
    bool                     from_nested,
    int32_t                  self_worker_idx,
    int32_t                  min_want,
    const WakeSyncCallbacks& cb,
    WakeSmartStats*          stats)
{
    if (!subqueue || !cb.mtx_lock || !cb.mtx_unlock || !cb.cnd_signal) {
        return;
    }

    if (stats) {
        ++stats->calls_total;
        if (from_nested) {
            ++stats->nested_calls;
        }
    }

    const int32_t count = __atomic_load_n(
        reinterpret_cast<const int32_t*>(subqueue + cygnus_sched_rva::kSubqNumSignalsOff),
        __ATOMIC_ACQUIRE);
    uint8_t* const slots = __atomic_load_n(
        reinterpret_cast<uint8_t* const*>(subqueue + cygnus_sched_rva::kSubqSlotsOff),
        __ATOMIC_ACQUIRE);
    if (count <= 0 || !slots) {
        return;
    }
    const int32_t clamped_count = (count > 64) ? 64 : count;

    auto wake_slot = [&cb](uint8_t* slot) -> bool {
        cb.mtx_lock(slot);
        const uint8_t prev = *reinterpret_cast<volatile uint8_t*>(slot + cygnus_sched_rva::kSignalStateOff);
        *reinterpret_cast<volatile uint8_t*>(slot + cygnus_sched_rva::kSignalStateOff) = 2u;
        cb.mtx_unlock(slot);
        if (prev == 1u) {
            cb.cnd_signal(slot + cygnus_sched_rva::kSignalCvOff);
            return true;
        }
        return false;
    };

    if (mode == 1) {
        for (int32_t i = 0; i < clamped_count; ++i) {
            uint8_t* slot = slots + static_cast<size_t>(i) * cygnus_sched_rva::kSignalStride;
            if (__atomic_load_n(slot + cygnus_sched_rva::kSignalStateOff, __ATOMIC_ACQUIRE) == 2u) {
                if (stats) ++stats->skipped_redundant;
                continue;
            }
            if (wake_slot(slot)) {
                if (stats) ++stats->sleeping_woken;
            } else {
                if (stats) ++stats->running_armed;
            }
        }
        return;
    }

    if (mode != 0) {
        return;
    }

    int32_t pending = 0;
    uint8_t* container = __atomic_load_n(
        reinterpret_cast<uint8_t* const*>(subqueue + cygnus_sched_rva::kSubqSharedRingOff),
        __ATOMIC_ACQUIRE);
    if (container) {
        const uint32_t w = __atomic_load_n(
            reinterpret_cast<const uint32_t*>(container + cygnus_sched_rva::kRingWriteIdxOff),
            __ATOMIC_ACQUIRE);
        const uint32_t r = __atomic_load_n(
            reinterpret_cast<const uint32_t*>(container + cygnus_sched_rva::kRingReadIdxOff),
            __ATOMIC_ACQUIRE);
        const int32_t diff = static_cast<int32_t>(w - r);
        if (diff > 0) {
            pending = diff;
        }
    }

    if (from_nested && pending <= 0) {
        if (stats) ++stats->skipped_redundant;
        return;
    }

    const int32_t floor_want = (min_want > 1) ? min_want : 1;
    int32_t want = from_nested ? pending : ((pending > floor_want) ? pending : floor_want);
    const int32_t max_peers = (from_nested && self_worker_idx >= 0 && self_worker_idx < clamped_count)
                                  ? (clamped_count - 1)
                                  : clamped_count;
    if (max_peers <= 0) {
        return;
    }
    if (want > max_peers) {
        want = max_peers;
    }

    // Full sequential-consistency barrier on ARM64 weak memory model before lock-free
    // state scan to prevent missing a concurrent worker entering ClearAndWaitForSignal().
    std::atomic_thread_fence(std::memory_order_seq_cst);

    int32_t ready = 0;
    int32_t sleep_idx[64];
    int32_t trans_idx[64];
    int32_t busy_idx[64];
    int32_t n_sleep = 0;
    int32_t n_trans = 0;
    int32_t n_busy  = 0;

    for (int32_t i = 0; i < clamped_count; ++i) {
        if (from_nested && i == self_worker_idx) {
            continue;
        }
        const uint8_t st = __atomic_load_n(
            slots + static_cast<size_t>(i) * cygnus_sched_rva::kSignalStride + cygnus_sched_rva::kSignalStateOff,
            __ATOMIC_ACQUIRE);
        if (st == 2u) {
            ++ready;
        } else if (st == 1u) {
            sleep_idx[n_sleep++] = i;
        } else {
            uint8_t* wptr = __atomic_load_n(
                reinterpret_cast<uint8_t* const*>(subqueue + cygnus_sched_rva::kSubqWorkersOff + static_cast<size_t>(i) * 8u),
                __ATOMIC_ACQUIRE);
            const bool is_busy = (wptr != nullptr) &&
                                 (__atomic_load_n(wptr + cygnus_sched_rva::kTaskThreadBusyOff, __ATOMIC_RELAXED) != 0u);
            if (is_busy) {
                busy_idx[n_busy++] = i;
            } else {
                trans_idx[n_trans++] = i;
            }
        }
    }

    if (ready >= want) {
        if (stats) ++stats->skipped_redundant;
        return;
    }

    for (int32_t k = 0; k < n_sleep && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(sleep_idx[k]) * cygnus_sched_rva::kSignalStride;
        const bool signaled = wake_slot(slot);
        ++ready;
        if (stats) {
            if (signaled) {
                ++stats->sleeping_woken;
                if (from_nested) ++stats->nested_woken;
            } else {
                ++stats->running_armed;
            }
        }
    }

    for (int32_t k = 0; k < n_trans && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(trans_idx[k]) * cygnus_sched_rva::kSignalStride;
        const bool signaled = wake_slot(slot);
        ++ready;
        if (stats) {
            if (signaled) {
                ++stats->sleeping_woken;
                if (from_nested) ++stats->nested_woken;
            } else {
                ++stats->running_armed;
            }
        }
    }

    if (!from_nested && ready < want && n_busy > 0) {
        for (int32_t k = 0; k < n_busy && ready < want; ++k) {
            uint8_t* slot = slots + static_cast<size_t>(busy_idx[k]) * cygnus_sched_rva::kSignalStride;
            const bool signaled = wake_slot(slot);
            ++ready;
            if (stats) {
                if (signaled) {
                    ++stats->sleeping_woken;
                } else {
                    ++stats->running_armed;
                }
            }
        }
    }
}

} // namespace

// ============================================================================
// Portable Core Implementations (declared in opt_scheduler.h)
// ============================================================================

uint64_t zen_spin_wait_state(volatile uint8_t* state_ptr, uint32_t max_outer_iters, uint32_t pause_cap) {
    if (!state_ptr) {
        return 0;
    }
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        return 0;
    }

    uint32_t pause_count = 1u;
    for (uint32_t iter = 0; iter < max_outer_iters; ++iter) {
        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
            return 0;
        }
        if (pause_count < pause_cap) {
            uint32_t shifted = (iter < 15u) ? (1u << (iter + 1u)) : pause_cap;
            pause_count = (shifted < pause_cap) ? shifted : pause_cap;
        }
        for (uint32_t p = 0; p < pause_count; ++p) {
            mts_cpu_relax();
            if ((p & 63u) == 63u) {
                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                    return 0;
                }
            }
        }
    }

    uint64_t yields = 0;
    for (;;) {
        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
            return yields;
        }
        ::sched_yield();
        ++yields;
        for (uint32_t p = 0; p < 32u; ++p) {
            mts_cpu_relax();
            if ((p & 7u) == 7u) {
                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                    return yields;
                }
            }
        }
    }
}

void MidTickRenderGate::configure(int32_t hz, int64_t freq) {
    target_hz        = hz;
    qpc_freq         = (freq > 0) ? freq : 1;
    min_interval_qpc = (hz > 0) ? (qpc_freq / static_cast<int64_t>(hz)) : 0;
    last_allowed_qpc = 0;
    allowed_count    = 0;
    throttled_count  = 0;
    render_qpc_total = 0;
}

bool MidTickRenderGate::should_allow_peek(int64_t now_qpc) const {
    if (target_hz < 0) {
        return true;
    }
    if (target_hz == 0) {
        return false;
    }
    if (last_allowed_qpc == 0) {
        return true;
    }
    return (now_qpc - last_allowed_qpc) >= min_interval_qpc;
}

bool MidTickRenderGate::try_acquire(int64_t now_qpc) {
    if (target_hz < 0) {
        ++allowed_count;
        return true;
    }
    if (target_hz == 0) {
        ++throttled_count;
        return false;
    }
    if (last_allowed_qpc != 0 && (now_qpc - last_allowed_qpc) < min_interval_qpc) {
        ++throttled_count;
        return false;
    }
    last_allowed_qpc = now_qpc;
    ++allowed_count;
    return true;
}

void wake_subqueue_smart_impl(
    uint8_t*                 subqueue,
    int32_t                  mode,
    bool                     from_nested,
    int32_t                  self_worker_idx,
    const WakeSyncCallbacks& cb,
    WakeSmartStats*          stats)
{
    wake_subqueue_smart_core(subqueue, mode, from_nested, self_worker_idx, 1, cb, stats);
}

size_t get_scheduler_verify_table(const SchedHookVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

bool get_ttas_markdirty_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len)
{
    if (out_expected) *out_expected = nullptr;
    if (out_patch)    *out_patch    = nullptr;
    if (out_len)      *out_len      = 0u;
    return false;
}

// ============================================================================
// Runtime State & ARM64 Detours
// ============================================================================
namespace {

constexpr uint32_t kMaxSchedThreads = 256u;

struct MachoTlvDescriptor {
    void* (*thunk)(MachoTlvDescriptor*);
    uintptr_t key;
    uintptr_t offset;
};

struct alignas(MTS_CACHELINE_SIZE) SchedThreadState {
    uint8_t*       pending_nested_subqueue = nullptr;
    int32_t        pending_worker_idx      = -1;
    uint32_t       pad0                    = 0;
    WakeSmartStats wake_stats              = {};
};

using TaskThreadRunFn     = void* (*)(void* worker);
using SetMainThreadFn     = void (*)();
using SetRenderThreadFn   = void (*)();
using GetNumUsableFn      = uint32_t (*)();
using CreateTaskThreadsFn = void (*)(void* sched, int32_t count, int32_t prio);
using NotifyOneFn         = void (*)(void* subqueue, int32_t mode);
using NotifyCountFn       = void (*)(void* subqueue, int32_t count);
using CleanupFinished4kFn = uint8_t (*)(void* atomic_queue);
using TaskArrayAppendFn   = void (*)(void* dst_arr, void* src_arr);
using JobWaitFn           = void (*)(void* job);
using TaskWaitFn          = void (*)(const void* task);
using IsRenderNeededFn    = uint8_t (*)(const void* gs, uint8_t force, double dt);
using RenderFrameFn       = void (*)(void* gs, const char* file, int32_t line);

struct SchedulerState {
    bool      any_enabled         = false;
    bool      qos_on              = false;
    bool      wakefix_on          = false;
    bool      bn_utility_qos      = false;
    int32_t   smt_threads         = 0;
    int32_t   bn_total_cap        = 0;
    int32_t   midtick_hz          = -1;

    uintptr_t exe_base            = 0;
    MtLogFn   log_fn              = nullptr;
    uint32_t  perf_cores          = 0;
    uint32_t  efficiency_cores    = 0;
    uint32_t  physical_cores      = 0;
    uint32_t  logical_processors  = 0;

    uint32_t  hooks_ok            = 0;
    uint32_t  hooks_failed        = 0;

    std::atomic<uint32_t> qos_main_calls       { 0u };
    std::atomic<uint32_t> qos_render_calls     { 0u };
    std::atomic<uint32_t> qos_normal_workers   { 0u };
    std::atomic<uint32_t> qos_bn_workers       { 0u };
    std::atomic<uint32_t> bn_workers_capped    { 0u };

    MtsTlsKey             tls_key{};
    std::atomic<uint32_t> thread_count         { 0u };
    SchedThreadState*     threads              = nullptr;

    WakeSyncCallbacks     wake_cb              = {};
    MidTickRenderGate     midtick_gate         = {};

    TaskThreadRunFn       orig_task_thread_run = nullptr;
    SetMainThreadFn       orig_set_main        = nullptr;
    SetRenderThreadFn     orig_set_render      = nullptr;
    GetNumUsableFn        orig_get_num_usable  = nullptr;
    CreateTaskThreadsFn   orig_create_threads  = nullptr;
    NotifyOneFn           orig_notify_one      = nullptr;
    NotifyCountFn         orig_notify_count    = nullptr;
    CleanupFinished4kFn   orig_cleanup_4k      = nullptr;
    TaskArrayAppendFn     orig_arr_append      = nullptr;
    JobWaitFn             orig_job_wait        = nullptr;
    JobWaitFn             orig_job_wait_clear  = nullptr;
    TaskWaitFn            orig_task_wait       = nullptr;
    IsRenderNeededFn      orig_is_render       = nullptr;
    RenderFrameFn         orig_render_frame    = nullptr;

    void reset() noexcept {
        if (threads != nullptr) {
            tls_key.destroy();
            for (uint32_t i = 0u; i < kMaxSchedThreads; ++i) {
                threads[i].~SchedThreadState();
            }
            std::free(threads);
            threads = nullptr;
        }
        this->~SchedulerState();
        ::new (static_cast<void*>(this)) SchedulerState();
    }
};

SchedulerState g_sched{};

static inline SchedThreadState* get_sched_tls_fast() noexcept {
    return static_cast<SchedThreadState*>(g_sched.tls_key.get());
}

static SchedThreadState* get_or_alloc_sched_tls() noexcept {
    SchedThreadState* ts = get_sched_tls_fast();
    if (ts) {
        return ts;
    }
    if (!g_sched.tls_key.valid() || !g_sched.threads) {
        return nullptr;
    }
    uint32_t cur = g_sched.thread_count.load(std::memory_order_relaxed);
    while (cur < kMaxSchedThreads) {
        if (g_sched.thread_count.compare_exchange_weak(
                cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            ts = &g_sched.threads[cur];
            g_sched.tls_key.set(ts);
            return ts;
        }
    }
    return nullptr;
}

static inline bool read_stellaris_worker_subqueue(uint8_t** out_subqueue, int32_t* out_worker_idx) noexcept {
    if (!g_sched.exe_base) {
        return false;
    }
    auto* desc = reinterpret_cast<MachoTlvDescriptor*>(g_sched.exe_base + cygnus_sched_rva::kTlvTaskThreadMetaDesc);
    if (!desc || !desc->thunk) {
        return false;
    }
    const auto* meta = static_cast<const uint8_t*>(desc->thunk(desc));
    if (!meta || meta[0] == 0u) {
        return false;
    }
    const int32_t worker_idx = *reinterpret_cast<const int32_t*>(meta + 4u);
    uint8_t* worker = *reinterpret_cast<uint8_t* const*>(meta + 8u);
    if (!worker) {
        return false;
    }
    uint8_t* pool = *reinterpret_cast<uint8_t* const*>(worker + cygnus_sched_rva::kTaskThreadPoolOff);
    if (!pool) {
        return false;
    }
    const int32_t prio = *reinterpret_cast<const int32_t*>(worker + cygnus_sched_rva::kTaskThreadPrioOff);
    const uintptr_t sq_off = (prio == 2) ? 0x100ULL : ((prio == 0) ? 0x700ULL : 0x400ULL);
    *out_subqueue   = pool + sq_off;
    *out_worker_idx = worker_idx;
    return true;
}

static inline void flush_pending_nested_wake() {
    SchedThreadState* ts = get_sched_tls_fast();
    if (!ts || !ts->pending_nested_subqueue) {
        return;
    }
    uint8_t* sq   = ts->pending_nested_subqueue;
    int32_t  widx = ts->pending_worker_idx;
    ts->pending_nested_subqueue = nullptr;
    ts->pending_worker_idx      = -1;
    wake_subqueue_smart_core(sq, 0, true, widx, 1, g_sched.wake_cb, &ts->wake_stats);
}

// ============================================================================
// 1. Apple Silicon QoS & Worker Pool Detours
// ============================================================================

static void* hk_TaskThreadRun(void* worker_ptr) {
    if (g_sched.qos_on && worker_ptr) {
        const int32_t prio = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(worker_ptr) + cygnus_sched_rva::kTaskThreadPrioOff);
        if (prio == 0) {
            const MtsThreadRole role = g_sched.bn_utility_qos
                ? MtsThreadRole::UtilityProbe
                : MtsThreadRole::ComputeWorker;
            if (mts_set_current_thread_qos(role)) {
                g_sched.qos_bn_workers.fetch_add(1u, std::memory_order_relaxed);
            }
        } else {
            if (mts_set_current_thread_qos(MtsThreadRole::ComputeWorker)) {
                g_sched.qos_normal_workers.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }
    return g_sched.orig_task_thread_run(worker_ptr);
}

static void hk_SetMainThread() {
    if (g_sched.qos_on && mts_set_current_thread_qos(MtsThreadRole::MainOrRender)) {
        g_sched.qos_main_calls.fetch_add(1u, std::memory_order_relaxed);
    }
    g_sched.orig_set_main();
}

static void hk_SetRenderThread() {
    if (g_sched.qos_on && mts_set_current_thread_qos(MtsThreadRole::MainOrRender)) {
        g_sched.qos_render_calls.fetch_add(1u, std::memory_order_relaxed);
    }
    g_sched.orig_set_render();
}

static uint32_t hk_GetNumUsable() {
    if (g_sched.smt_threads > 0) {
        return static_cast<uint32_t>(g_sched.smt_threads);
    }
    return g_sched.orig_get_num_usable();
}

static void hk_CreateTaskThreads(void* sched_ptr, int32_t count, int32_t prio) {
    if (prio == 0 && g_sched.bn_total_cap > 0 && sched_ptr) {
        const int32_t cur_bn = __atomic_load_n(
            reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(sched_ptr) + cygnus_sched_rva::kTaskPoolBnCountOff),
            __ATOMIC_ACQUIRE);
        int32_t allow = g_sched.bn_total_cap - cur_bn;
        if (allow < 0) allow = 0;
        if (count > allow) {
            g_sched.bn_workers_capped.fetch_add(static_cast<uint32_t>(count - allow), std::memory_order_relaxed);
            count = allow;
        }
        if (count <= 0) {
            return;
        }
    }
    g_sched.orig_create_threads(sched_ptr, count, prio);
}

// ============================================================================
// 2. WakeFix Detours
// ============================================================================

static void hk_NotifyOne(void* subqueue, int32_t mode) {
    SchedThreadState* ts = get_or_alloc_sched_tls();
    WakeSmartStats* st = ts ? &ts->wake_stats : nullptr;
    wake_subqueue_smart_core(static_cast<uint8_t*>(subqueue), mode, false, -1, 1, g_sched.wake_cb, st);
}

static void hk_NotifyCount(void* subqueue, int32_t count) {
    if (!subqueue || count <= 0) {
        return;
    }
    const auto* sq = static_cast<const uint8_t*>(subqueue);
    const int32_t num_signals = __atomic_load_n(
        reinterpret_cast<const int32_t*>(sq + cygnus_sched_rva::kSubqNumSignalsOff),
        __ATOMIC_ACQUIRE);
    SchedThreadState* ts = get_or_alloc_sched_tls();
    WakeSmartStats* st = ts ? &ts->wake_stats : nullptr;
    if (num_signals <= count) {
        wake_subqueue_smart_core(static_cast<uint8_t*>(subqueue), 1, false, -1, 1, g_sched.wake_cb, st);
    } else {
        wake_subqueue_smart_core(static_cast<uint8_t*>(subqueue), 0, false, -1, count, g_sched.wake_cb, st);
    }
}

static uint8_t hk_CleanupFinished4k(void* atomic_queue) {
    const uint8_t ret = g_sched.orig_cleanup_4k(atomic_queue);
    uint8_t* sq = nullptr;
    int32_t  widx = -1;
    if (read_stellaris_worker_subqueue(&sq, &widx)) {
        SchedThreadState* ts = get_or_alloc_sched_tls();
        if (ts) {
            ts->pending_nested_subqueue = sq;
            ts->pending_worker_idx      = widx;
        }
    }
    return ret;
}

static void hk_TaskArrayAppend(void* dst_arr, void* src_arr) {
    flush_pending_nested_wake();
    g_sched.orig_arr_append(dst_arr, src_arr);
}

static void hk_JobWait(void* job) {
    flush_pending_nested_wake();
    g_sched.orig_job_wait(job);
}

static void hk_JobWaitAndClear(void* job) {
    flush_pending_nested_wake();
    g_sched.orig_job_wait_clear(job);
}

static void hk_TaskWait(const void* task) {
    flush_pending_nested_wake();
    g_sched.orig_task_wait(task);
}

// ============================================================================
// 3. MidTickRenderGate Detours
// ============================================================================

static uint8_t hk_IsRenderNeeded(const void* gs, uint8_t force_flag, double dt) {
    if (g_sched.midtick_gate.target_hz == 0) {
        return 0u;
    }
    if (!mts_check_midtick_pregate()) {
        return 0u;
    }
    const int64_t now = static_cast<int64_t>(mts_qpc_now());
    if (!g_sched.midtick_gate.should_allow_peek(now)) {
        return 0u;
    }
    return g_sched.orig_is_render(gs, force_flag, dt);
}

static void hk_RenderFrame(void* gs, const char* file, int32_t line) {
    const int64_t now = static_cast<int64_t>(mts_qpc_now());
    if (!g_sched.midtick_gate.try_acquire(now)) {
        return;
    }
    g_sched.orig_render_frame(gs, file, line);
    const int64_t end = static_cast<int64_t>(mts_qpc_now());
    if (end > now) {
        g_sched.midtick_gate.render_qpc_total += static_cast<uint64_t>(end - now);
    }
}

template <typename FnPtr>
static bool install_sched_detour(
    const char*    name,
    uint32_t       rva,
    FnPtr          detour_fn,
    FnPtr*         out_orig,
    const uint8_t* sig,
    size_t         sig_len)
{
    void* orig_tramp = nullptr;
    const bool ok = mts_install_detour(
        name,
        g_sched.exe_base + rva,
        reinterpret_cast<void*>(detour_fn),
        &orig_tramp,
        sig,
        sig_len);
    if (ok && orig_tramp) {
        *out_orig = reinterpret_cast<FnPtr>(orig_tramp);
        ++g_sched.hooks_ok;
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

} // namespace

// ============================================================================
// Public Module Interface (declared in mt_module.h)
// ============================================================================

OptModuleResult init_opt_scheduler(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "scheduler";

    g_sched.reset();
    g_sched.exe_base           = ctx.exe_base;
    g_sched.log_fn             = ctx.log_fn;
    g_sched.perf_cores         = ctx.perf_cores;
    g_sched.efficiency_cores   = ctx.efficiency_cores;
    g_sched.physical_cores     = ctx.physical_cores;
    g_sched.logical_processors = ctx.logical_processors;

    const bool master     = mts_env_bool("MTS_OPT_SCHEDULER", false);
    g_sched.qos_on        = mts_env_bool("MTS_OPT_QOS", master || mts_env_bool("MTS_OPT_AFFINITY", false));
    g_sched.wakefix_on    = mts_env_bool("MTS_OPT_WAKEFIX", master);
    g_sched.bn_utility_qos = mts_env_bool("MTS_BELOWNORMAL_UTILITY", false);
    g_sched.smt_threads   = mts_env_int("MTS_SMT_THREADS", 0);
    g_sched.midtick_hz    = mts_env_int("MTS_MIDTICK_RENDER_HZ", -1);

    if (g_sched.smt_threads > 0) {
        if (g_sched.smt_threads < 4)  g_sched.smt_threads = 4;
        if (g_sched.smt_threads > 60) g_sched.smt_threads = 60;
    }

    const bool s6_pregate_need =
        mts_env_bool("MTS_OPT_S6_RENDER", false) ||
        (mts_env_int("MTS_RENDER_FAST_HZ", -1) >= 0);

    const bool any = g_sched.qos_on ||
                     g_sched.wakefix_on ||
                     (g_sched.smt_threads > 0) ||
                     (g_sched.midtick_hz >= 0) ||
                     s6_pregate_need;

    g_sched.any_enabled = any;
    res.enabled = any;
    if (!any) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled");
        return res;
    }

    if (ctx.exe_base == 0u ||
        detect_stellaris_target(ctx.exe_base).target != StellarisTarget::V452_9776_MACOS) {
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "skipped (unrecognized host Mach-O target)");
        return res;
    }

    if (g_sched.wakefix_on) {
        void* raw_threads = nullptr;
        if (::posix_memalign(&raw_threads, MTS_CACHELINE_SIZE, sizeof(SchedThreadState) * kMaxSchedThreads) == 0 && raw_threads) {
            auto* arr = static_cast<SchedThreadState*>(raw_threads);
            for (uint32_t i = 0u; i < kMaxSchedThreads; ++i) {
                new (&arr[i]) SchedThreadState();
            }
            g_sched.threads = arr;
            g_sched.tls_key.init();
        }
    }

    // 1. Apple Silicon QoS & thread pool policy
    // Note: ctx.perf_cores already merges all non-"Efficiency" clusters (e.g., Super + Performance).
    if (g_sched.qos_on || g_sched.smt_threads > 0) {
        const int32_t bn_env = mts_env_int("MTS_BELOWNORMAL_MAX", 0);
        if (bn_env > 0) {
            g_sched.bn_total_cap = (std::max<int32_t>)(2, bn_env);
        } else if (g_sched.qos_on && g_sched.efficiency_cores > 0u) {
            g_sched.bn_total_cap = (std::max<int32_t>)(2, static_cast<int32_t>(g_sched.efficiency_cores));
        } else if (g_sched.qos_on) {
            g_sched.bn_total_cap = 4;
        }

        if (g_sched.qos_on) {
            if (mts_set_current_thread_qos(MtsThreadRole::MainOrRender)) {
                g_sched.qos_main_calls.fetch_add(1u, std::memory_order_relaxed);
            }
            install_sched_detour("Sched_TaskThreadRun",   cygnus_sched_rva::kTaskThreadRun,   &hk_TaskThreadRun,   &g_sched.orig_task_thread_run, cygnus_sched_rva::kSigTaskThreadRun,   sizeof(cygnus_sched_rva::kSigTaskThreadRun));
            install_sched_detour("Sched_SetMainThread",   cygnus_sched_rva::kSetMainThread,   &hk_SetMainThread,   &g_sched.orig_set_main,        cygnus_sched_rva::kSigSetMainThread,   sizeof(cygnus_sched_rva::kSigSetMainThread));
            install_sched_detour("Sched_SetRenderThread", cygnus_sched_rva::kSetRenderThread, &hk_SetRenderThread, &g_sched.orig_set_render,      cygnus_sched_rva::kSigSetRenderThread, sizeof(cygnus_sched_rva::kSigSetRenderThread));
        }

        if (g_sched.smt_threads > 0) {
            install_sched_detour("Sched_GetNumUsable", cygnus_sched_rva::kGetNumUsable, &hk_GetNumUsable, &g_sched.orig_get_num_usable, cygnus_sched_rva::kSigGetNumUsable, sizeof(cygnus_sched_rva::kSigGetNumUsable));
        }

        if (g_sched.bn_total_cap > 0) {
            install_sched_detour("Sched_CreateTaskThreads", cygnus_sched_rva::kCreateTaskThreads, &hk_CreateTaskThreads, &g_sched.orig_create_threads, cygnus_sched_rva::kSigCreateTaskThreads, sizeof(cygnus_sched_rva::kSigCreateTaskThreads));
        }
    }

    // 2. WakeFix
    if (g_sched.wakefix_on) {
        g_host_mtx_lock   = reinterpret_cast<LibcxxVoidMethodFn>(ctx.exe_base + cygnus_sched_rva::kStubMutexLock);
        g_host_mtx_unlock = reinterpret_cast<LibcxxVoidMethodFn>(ctx.exe_base + cygnus_sched_rva::kStubMutexUnlock);
        g_host_cv_notify  = reinterpret_cast<LibcxxVoidMethodFn>(ctx.exe_base + cygnus_sched_rva::kStubCvNotifyAll);

        g_sched.wake_cb.mtx_lock   = &host_mtx_lock_thunk;
        g_sched.wake_cb.mtx_unlock = &host_mtx_unlock_thunk;
        g_sched.wake_cb.cnd_signal = &host_cv_notify_thunk;

        install_sched_detour("Sched_NotifyOne",         cygnus_sched_rva::kNotifyOne,         &hk_NotifyOne,         &g_sched.orig_notify_one,     cygnus_sched_rva::kSigNotifyOne,         sizeof(cygnus_sched_rva::kSigNotifyOne));
        install_sched_detour("Sched_NotifyCount",       cygnus_sched_rva::kNotifyCount,       &hk_NotifyCount,       &g_sched.orig_notify_count,   cygnus_sched_rva::kSigNotifyCount,       sizeof(cygnus_sched_rva::kSigNotifyCount));
        install_sched_detour("Sched_CleanupFinished4k", cygnus_sched_rva::kCleanupFinished4k, &hk_CleanupFinished4k, &g_sched.orig_cleanup_4k,     cygnus_sched_rva::kSigCleanupFinished4k, sizeof(cygnus_sched_rva::kSigCleanupFinished4k));
        install_sched_detour("Sched_TaskArrayAppend",   cygnus_sched_rva::kTaskArrayAppend,   &hk_TaskArrayAppend,   &g_sched.orig_arr_append,     cygnus_sched_rva::kSigTaskArrayAppend,   sizeof(cygnus_sched_rva::kSigTaskArrayAppend));
        install_sched_detour("Sched_JobWait",           cygnus_sched_rva::kJobWait,           &hk_JobWait,           &g_sched.orig_job_wait,       cygnus_sched_rva::kSigJobWait,           sizeof(cygnus_sched_rva::kSigJobWait));
        install_sched_detour("Sched_JobWaitAndClear",   cygnus_sched_rva::kJobWaitAndClear,   &hk_JobWaitAndClear,   &g_sched.orig_job_wait_clear, cygnus_sched_rva::kSigJobWaitAndClear,   sizeof(cygnus_sched_rva::kSigJobWaitAndClear));
        install_sched_detour("Sched_TaskWait",          cygnus_sched_rva::kTaskWait,          &hk_TaskWait,          &g_sched.orig_task_wait,      cygnus_sched_rva::kSigTaskWait,          sizeof(cygnus_sched_rva::kSigTaskWait));
    }

    // 3. MidTickRenderGate
    if (g_sched.midtick_hz >= 0) {
        g_sched.midtick_gate.configure(g_sched.midtick_hz, static_cast<int64_t>(mts_qpc_freq()));
        install_sched_detour("Sched_IsRenderNeeded", cygnus_sched_rva::kIsRenderNeeded, &hk_IsRenderNeeded, &g_sched.orig_is_render,    cygnus_sched_rva::kSigIsRenderNeeded, sizeof(cygnus_sched_rva::kSigIsRenderNeeded));
        install_sched_detour("Sched_RenderFrame",    cygnus_sched_rva::kRenderFrame,    &hk_RenderFrame,    &g_sched.orig_render_frame, cygnus_sched_rva::kSigRenderFrame,    sizeof(cygnus_sched_rva::kSigRenderFrame));
    } else if (s6_pregate_need) {
        g_sched.midtick_gate.target_hz = -1;
        install_sched_detour("Sched_IsRenderNeeded", cygnus_sched_rva::kIsRenderNeeded, &hk_IsRenderNeeded, &g_sched.orig_is_render, cygnus_sched_rva::kSigIsRenderNeeded, sizeof(cygnus_sched_rva::kSigIsRenderNeeded));
    }

    res.hooks_ok     = g_sched.hooks_ok;
    res.hooks_failed = g_sched.hooks_failed;
    res.installed    = (g_sched.hooks_ok > 0u && g_sched.hooks_failed == 0u);

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "qos=%d(perf=%u,eff=%u,bn_cap=%d,bn_util=%d) wakefix=%d smt=%d midtick_hz=%d",
        g_sched.qos_on ? 1 : 0,
        g_sched.perf_cores,
        g_sched.efficiency_cores,
        g_sched.bn_total_cap,
        g_sched.bn_utility_qos ? 1 : 0,
        g_sched.wakefix_on ? 1 : 0,
        g_sched.smt_threads,
        g_sched.midtick_hz);

    if (ctx.log_fn) {
        ctx.log_fn("opt_scheduler_macos [ver=%s]: %s", kMtsPluginVersion, res.summary);
    }

    return res;
}

void shutdown_opt_scheduler(bool process_terminating) {
    if (!g_sched.any_enabled) {
        return;
    }
    if (!process_terminating) {
        g_sched.tls_key.destroy();
        if (g_sched.threads) {
            g_sched.thread_count.store(0u, std::memory_order_release);
            for (uint32_t i = 0u; i < kMaxSchedThreads; ++i) {
                g_sched.threads[i].~SchedThreadState();
            }
            std::free(g_sched.threads);
            g_sched.threads = nullptr;
        }
    }
}

void append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_sched.any_enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    WakeSmartStats w_agg{};
    if (g_sched.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            g_sched.thread_count.load(std::memory_order_acquire),
            kMaxSchedThreads);
        for (uint32_t i = 0u; i < nt; ++i) {
            const auto& t = g_sched.threads[i];
            w_agg.calls_total       += t.wake_stats.calls_total;
            w_agg.sleeping_woken    += t.wake_stats.sleeping_woken;
            w_agg.running_armed     += t.wake_stats.running_armed;
            w_agg.skipped_redundant += t.wake_stats.skipped_redundant;
            w_agg.nested_calls      += t.wake_stats.nested_calls;
            w_agg.nested_woken      += t.wake_stats.nested_woken;
        }
    }

    const double midtick_ms = (g_sched.midtick_gate.qpc_freq > 0)
                                  ? (static_cast<double>(g_sched.midtick_gate.render_qpc_total) * 1000.0 /
                                     static_cast<double>(g_sched.midtick_gate.qpc_freq))
                                  : 0.0;

    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"qos\": {\"on\": %s, \"perf_cores\": %u, \"eff_cores\": %u, \"bn_cap\": %d, "
        "\"main_calls\": %u, \"render_calls\": %u, \"normal_workers\": %u, \"bn_workers\": %u, \"bn_capped\": %u}, "
        "\"wakefix\": {\"on\": %s, \"calls\": %llu, \"woken\": %llu, \"nested_calls\": %llu, \"nested_woken\": %llu, \"skipped_redundant\": %llu}, "
        "\"smt\": %d, "
        "\"midtick\": {\"hz\": %d, \"allowed\": %llu, \"throttled\": %llu, \"render_ms\": %.2f}}",
        g_sched.hooks_ok,
        g_sched.hooks_failed,
        g_sched.qos_on ? "true" : "false",
        g_sched.perf_cores,
        g_sched.efficiency_cores,
        g_sched.bn_total_cap,
        g_sched.qos_main_calls.load(std::memory_order_relaxed),
        g_sched.qos_render_calls.load(std::memory_order_relaxed),
        g_sched.qos_normal_workers.load(std::memory_order_relaxed),
        g_sched.qos_bn_workers.load(std::memory_order_relaxed),
        g_sched.bn_workers_capped.load(std::memory_order_relaxed),
        g_sched.wakefix_on ? "true" : "false",
        static_cast<unsigned long long>(w_agg.calls_total),
        static_cast<unsigned long long>(w_agg.sleeping_woken),
        static_cast<unsigned long long>(w_agg.nested_calls),
        static_cast<unsigned long long>(w_agg.nested_woken),
        static_cast<unsigned long long>(w_agg.skipped_redundant),
        g_sched.smt_threads,
        g_sched.midtick_hz,
        static_cast<unsigned long long>(g_sched.midtick_gate.allowed_count),
        static_cast<unsigned long long>(g_sched.midtick_gate.throttled_count),
        midtick_ms);
}

bool run_scheduler_macos_policy_selftest() {
    static int32_t s_run_calls    = 0;
    static int32_t s_main_calls   = 0;
    static int32_t s_render_calls = 0;
    static int32_t s_last_created = 0;

    auto mock_run = [](void*) -> void* {
        ++s_run_calls;
        return nullptr;
    };
    auto mock_main   = []() { ++s_main_calls; };
    auto mock_render = []() { ++s_render_calls; };
    auto mock_create = [](void*, int32_t count, int32_t) { s_last_created = count; };

    g_sched.reset();
    g_sched.qos_on               = true;
    g_sched.perf_cores           = 18u; // e.g. 6 Super + 12 Performance merged
    g_sched.efficiency_cores     = 6u;
    g_sched.bn_total_cap         = 6;
    g_sched.orig_task_thread_run = +mock_run;
    g_sched.orig_set_main        = +mock_main;
    g_sched.orig_set_render      = +mock_render;
    g_sched.orig_create_threads  = +mock_create;

    hk_SetMainThread();
    hk_SetRenderThread();

    alignas(16) uint8_t fake_worker[0x60] = {};
    *reinterpret_cast<int32_t*>(fake_worker + cygnus_sched_rva::kTaskThreadPrioOff) = 1; // Normal
    hk_TaskThreadRun(fake_worker);
    *reinterpret_cast<int32_t*>(fake_worker + cygnus_sched_rva::kTaskThreadPrioOff) = 2; // AboveNormal
    hk_TaskThreadRun(fake_worker);
    *reinterpret_cast<int32_t*>(fake_worker + cygnus_sched_rva::kTaskThreadPrioOff) = 0; // BelowNormal
    hk_TaskThreadRun(fake_worker);

    alignas(16) uint8_t fake_sched[0xa00] = {};
    *reinterpret_cast<int32_t*>(fake_sched + cygnus_sched_rva::kTaskPoolBnCountOff) = 2;
    s_last_created = -1;
    hk_CreateTaskThreads(fake_sched, 10, 0); // cap=6, cur=2 -> allow=4

    const bool ok =
        (s_main_calls == 1) &&
        (s_render_calls == 1) &&
        (s_run_calls == 3) &&
        (g_sched.qos_main_calls.load() == 1u) &&
        (g_sched.qos_render_calls.load() == 1u) &&
        (g_sched.qos_normal_workers.load() == 2u) &&
        (g_sched.qos_bn_workers.load() == 1u) &&
        (s_last_created == 4) &&
        (g_sched.bn_workers_capped.load() == 6u);

    g_sched.reset();
    return ok;
}

} // namespace mts
