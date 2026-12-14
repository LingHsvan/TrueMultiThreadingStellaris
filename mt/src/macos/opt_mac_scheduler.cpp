#include "opt_mac_scheduler.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mutex>
#include <pthread.h>
#include <pthread/qos.h>
#include <sched.h>
#include <sys/mman.h>

namespace mts::mac {

// Compile-time ABI layout verification for Darwin arm64 libc++ WaitSlot (0x78 bytes)
static_assert(sizeof(std::mutex) == 0x40u, "Darwin arm64 std::mutex must be 64 bytes");
static_assert(sizeof(std::condition_variable) == 0x30u, "Darwin arm64 std::condition_variable must be 48 bytes");
static_assert(mac_sched_off::kWaitSlotMutexOff + sizeof(std::mutex) == mac_sched_off::kWaitSlotCondOff,
              "WaitSlot condvar must follow mutex at +0x40");
static_assert(mac_sched_off::kWaitSlotCondOff + sizeof(std::condition_variable) == mac_sched_off::kWaitSlotStateOff,
              "WaitSlot state byte must follow condvar at +0x70");

// ============================================================================
// Verified 12-Byte ARM64 Function Prologues (Stellaris v4.6.2 / 9281 arm64)
// Every RVA is 4-byte aligned in __TEXT,__text and present in LC_FUNCTION_STARTS.
// ============================================================================
namespace {

constexpr uintptr_t kRvaWorkerRingDrain        = 0x000125b8ULL;
constexpr uint8_t   kSigWorkerRingDrain[12]    = {0xF8,0x5F,0xBC,0xA9, 0xF6,0x57,0x01,0xA9, 0xF4,0x4F,0x02,0xA9};

constexpr uintptr_t kRvaSpinWaitTask           = 0x00019bd8ULL;
constexpr uint8_t   kSigSpinWaitTask[12]       = {0xF4,0x4F,0xBE,0xA9, 0xFD,0x7B,0x01,0xA9, 0xFD,0x43,0x00,0x91};

constexpr uintptr_t kRvaShouldRenderMidTickQpc = 0x00973d5cULL;
constexpr uint8_t   kSigShouldRenderMidTickQpc[12] = {0xE9,0x23,0xBD,0x6D, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaTaskSlabAlloc          = 0x0278d794ULL;
constexpr uint8_t   kSigTaskSlabAlloc[12]      = {0xF6,0x57,0xBD,0xA9, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaTaskSlabFree           = 0x0278d8bcULL;
constexpr uint8_t   kSigTaskSlabFree[12]       = {0xF6,0x57,0xBD,0xA9, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaWakeWorkersCount       = 0x02795bacULL;
constexpr uint8_t   kSigWakeWorkersCount[12]   = {0xFA,0x67,0xBB,0xA9, 0xF8,0x5F,0x01,0xA9, 0xF6,0x57,0x02,0xA9};

constexpr uintptr_t kRvaWakeWorkers            = 0x02795c70ULL;
constexpr uint8_t   kSigWakeWorkers[12]        = {0xF8,0x5F,0xBC,0xA9, 0xF6,0x57,0x01,0xA9, 0xF4,0x4F,0x02,0xA9};

constexpr uintptr_t kRvaPdxTaskSpawn           = 0x0279601cULL;
constexpr uint8_t   kSigPdxTaskSpawn[12]       = {0xFF,0x03,0x01,0xD1, 0xF4,0x4F,0x02,0xA9, 0xFD,0x7B,0x03,0xA9};

constexpr uintptr_t kRvaWaitGroupAppend        = 0x02796674ULL;
constexpr uint8_t   kSigWaitGroupAppend[12]    = {0xF8,0x5F,0xBC,0xA9, 0xF6,0x57,0x01,0xA9, 0xF4,0x4F,0x02,0xA9};

constexpr uintptr_t kRvaWaitGroupMove          = 0x02796d70ULL;
constexpr uint8_t   kSigWaitGroupMove[12]      = {0xFC,0x6F,0xBD,0xA9, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaWorkerTrampoline       = 0x02797888ULL;
constexpr uint8_t   kSigWorkerTrampoline[12]   = {0xFF,0xC3,0x00,0xD1, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaAddWorkers             = 0x02799428ULL;
constexpr uint8_t   kSigAddWorkers[12]         = {0xFF,0xC3,0x04,0xD1, 0xFC,0x6F,0x0D,0xA9, 0xFA,0x67,0x0E,0xA9};

constexpr uintptr_t kRvaExecuteTask            = 0x02799dbcULL;
constexpr uint8_t   kSigExecuteTask[12]        = {0xF8,0x5F,0xBC,0xA9, 0xF6,0x57,0x01,0xA9, 0xF4,0x4F,0x02,0xA9};

constexpr uintptr_t kRvaWorkerPopOrWait        = 0x0279a100ULL;
constexpr uint8_t   kSigWorkerPopOrWait[12]    = {0xF6,0x57,0xBD,0xA9, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kRvaSubmitSingleTask       = 0x0279a68cULL;
constexpr uint8_t   kSigSubmitSingleTask[12]   = {0xFF,0xC3,0x01,0xD1, 0xFC,0x6F,0x01,0xA9, 0xFA,0x67,0x02,0xA9};

constexpr uintptr_t kRvaSubmitBatchTask        = 0x0279a8b0ULL;
constexpr uint8_t   kSigSubmitBatchTask[12]    = {0xFF,0xC3,0x01,0xD1, 0xFC,0x6F,0x01,0xA9, 0xFA,0x67,0x02,0xA9};

constexpr uintptr_t kRvaGetCpuCount            = 0x0279c5e0ULL;
constexpr uint8_t   kSigGetCpuCount[12]        = {0xFF,0x43,0x03,0xD1, 0xF4,0x4F,0x0B,0xA9, 0xFD,0x7B,0x0C,0xA9};

static_assert(kRvaWorkerRingDrain        == mac_sched_off::kWorkerRingDrain);
static_assert(kRvaSpinWaitTask           == mac_sched_off::kSpinWaitTask);
static_assert(kRvaShouldRenderMidTickQpc == mac_sched_off::kShouldRenderMidTickQpc);
static_assert(kRvaTaskSlabAlloc          == mac_sched_off::kTaskSlabAlloc);
static_assert(kRvaTaskSlabFree           == mac_sched_off::kTaskSlabFree);
static_assert(kRvaWakeWorkersCount       == mac_sched_off::kWakeWorkersCount);
static_assert(kRvaWakeWorkers            == mac_sched_off::kWakeWorkers);
static_assert(kRvaPdxTaskSpawn           == mac_sched_off::kPdxTaskSpawn);
static_assert(kRvaWaitGroupAppend        == mac_sched_off::kWaitGroupAppend);
static_assert(kRvaWaitGroupMove          == mac_sched_off::kWaitGroupMove);
static_assert(kRvaWorkerTrampoline       == mac_sched_off::kWorkerTrampoline);
static_assert(kRvaAddWorkers             == mac_sched_off::kAddWorkers);
static_assert(kRvaExecuteTask            == mac_sched_off::kExecuteTask);
static_assert(kRvaWorkerPopOrWait        == mac_sched_off::kWorkerPopOrWait);
static_assert(kRvaSubmitSingleTask       == mac_sched_off::kSubmitSingleTask);
static_assert(kRvaSubmitBatchTask        == mac_sched_off::kSubmitBatchTask);
static_assert(kRvaGetCpuCount            == mac_sched_off::kGetCpuCount);

constexpr MacSchedHookVerifyEntry kVerifyTable[] = {
    { "MacSched_WorkerRingDrain",        kRvaWorkerRingDrain,        kSigWorkerRingDrain,        sizeof(kSigWorkerRingDrain)        },
    { "MacSched_SpinWaitTask",           kRvaSpinWaitTask,           kSigSpinWaitTask,           sizeof(kSigSpinWaitTask)           },
    { "MacSched_ShouldRenderMidTickQpc", kRvaShouldRenderMidTickQpc, kSigShouldRenderMidTickQpc, sizeof(kSigShouldRenderMidTickQpc) },
    { "MacSched_TaskSlabAlloc",          kRvaTaskSlabAlloc,          kSigTaskSlabAlloc,          sizeof(kSigTaskSlabAlloc)          },
    { "MacSched_TaskSlabFree",           kRvaTaskSlabFree,           kSigTaskSlabFree,           sizeof(kSigTaskSlabFree)           },
    { "MacSched_WakeWorkersCount",       kRvaWakeWorkersCount,       kSigWakeWorkersCount,       sizeof(kSigWakeWorkersCount)       },
    { "MacSched_WakeWorkers",            kRvaWakeWorkers,            kSigWakeWorkers,            sizeof(kSigWakeWorkers)            },
    { "MacSched_PdxTaskSpawn",           kRvaPdxTaskSpawn,           kSigPdxTaskSpawn,           sizeof(kSigPdxTaskSpawn)           },
    { "MacSched_WaitGroupAppend",        kRvaWaitGroupAppend,        kSigWaitGroupAppend,        sizeof(kSigWaitGroupAppend)        },
    { "MacSched_WaitGroupMove",          kRvaWaitGroupMove,          kSigWaitGroupMove,          sizeof(kSigWaitGroupMove)          },
    { "MacSched_WorkerTrampoline",       kRvaWorkerTrampoline,       kSigWorkerTrampoline,       sizeof(kSigWorkerTrampoline)       },
    { "MacSched_AddWorkers",             kRvaAddWorkers,             kSigAddWorkers,             sizeof(kSigAddWorkers)             },
    { "MacSched_ExecuteTask",            kRvaExecuteTask,            kSigExecuteTask,            sizeof(kSigExecuteTask)            },
    { "MacSched_WorkerPopOrWait",        kRvaWorkerPopOrWait,        kSigWorkerPopOrWait,        sizeof(kSigWorkerPopOrWait)        },
    { "MacSched_SubmitSingleTask",       kRvaSubmitSingleTask,       kSigSubmitSingleTask,       sizeof(kSigSubmitSingleTask)       },
    { "MacSched_SubmitBatchTask",        kRvaSubmitBatchTask,        kSigSubmitBatchTask,        sizeof(kSigSubmitBatchTask)        },
    { "MacSched_GetCpuCount",            kRvaGetCpuCount,            kSigGetCpuCount,            sizeof(kSigGetCpuCount)            },
};

// Unhooked internal engine helpers verified via memcmp before detouring callers
constexpr uintptr_t kInternalOffThrowBadFn      = 0x00049dacULL;
constexpr uint8_t   kInternalBytesThrowBadFn[8] = {0xFD,0x7B,0xBF,0xA9, 0xFD,0x03,0x00,0x91};

constexpr uintptr_t kInternalOffWaitSlotSleep       = 0x02795a94ULL;
constexpr uint8_t   kInternalBytesWaitSlotSleep[12] = {0xFF,0xC3,0x00,0xD1, 0xF4,0x4F,0x01,0xA9, 0xFD,0x7B,0x02,0xA9};

constexpr uintptr_t kInternalOffTryHelpHandle      = 0x02796260ULL;
constexpr uint8_t   kInternalBytesTryHelpHandle[8] = {0x00,0x08,0x40,0xF9, 0x79,0x0E,0x00,0x14};

constexpr uintptr_t kInternalOffDrainPrivRing       = 0x027992bcULL;
constexpr uint8_t   kInternalBytesDrainPrivRing[12] = {0xFA,0x67,0xBB,0xA9, 0xF8,0x5F,0x01,0xA9, 0xF6,0x57,0x02,0xA9};

constexpr uintptr_t kInternalOffDrainSharedRing       = 0x02799f74ULL;
constexpr uint8_t   kInternalBytesDrainSharedRing[12] = {0xFA,0x67,0xBB,0xA9, 0xF8,0x5F,0x01,0xA9, 0xF6,0x57,0x02,0xA9};

inline void arm64_isb() noexcept {
#if defined(__aarch64__)
    asm volatile("isb" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

// Default libc++ WaitSlot synchronization callbacks (shared /usr/lib/libc++.1.dylib ABI)
void default_std_mtx_lock(void* mtx) {
    static_cast<std::mutex*>(mtx)->lock();
}

void default_std_mtx_unlock(void* mtx) {
    static_cast<std::mutex*>(mtx)->unlock();
}

void default_std_cnd_signal(void* cond) {
    static_cast<std::condition_variable*>(cond)->notify_one();
}

// Fallback WaitSlot::Sleep matching 0x102795a94 bit-for-bit (used if standalone / unit-tested)
void fallback_wait_slot_sleep(void* slot_raw) {
    auto* slot  = static_cast<uint8_t*>(slot_raw);
    auto* mtx   = reinterpret_cast<std::mutex*>(slot + mac_sched_off::kWaitSlotMutexOff);
    auto* cond  = reinterpret_cast<std::condition_variable*>(slot + mac_sched_off::kWaitSlotCondOff);
    auto* state = slot + mac_sched_off::kWaitSlotStateOff;

    std::unique_lock<std::mutex> lk(*mtx);
    if (*state == 2u) {
        *state = 0u;
        return;
    }
    *state = 1u;
    do {
        cond->wait(lk);
    } while (*state != 2u);
    *state = 0u;
}

std::atomic<bool (*)()> g_midtick_pregate{nullptr};

} // namespace

// ============================================================================
// Cross-Module MidTick Pregate Registration
// ============================================================================

void mac_set_midtick_pregate(bool (*fn)()) {
    g_midtick_pregate.store(fn, std::memory_order_release);
}

bool mac_check_midtick_pregate() {
    auto fn = g_midtick_pregate.load(std::memory_order_acquire);
    return fn ? fn() : true;
}

size_t get_mac_scheduler_verify_table(const MacSchedHookVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

// ============================================================================
// 1. MacLockFreeTaskSlab Implementation
// ============================================================================

namespace {
constexpr uint64_t kSlabIndexMask = 0x00FFFFFFULL; // 24-bit 1-based 64B index (max 16M > 1.31M)
constexpr uint64_t kSlabTagStep   = 0x01000000ULL; // 40-bit monotonic ABA counter
} // namespace

bool MacLockFreeTaskSlab::init() {
    if (initialized_.load(std::memory_order_acquire)) {
        return true;
    }

    // Reserve contiguous 80 MiB virtual arena (16 KiB page-aligned on Apple Silicon -> >= 256B aligned)
    void* arena = ::mmap(nullptr, kArenaTotalBytes, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (arena == MAP_FAILED || !arena) {
        return false;
    }

    const size_t tc_bytes = ((sizeof(ThreadCache) * kMaxThreads) + kApplePageSize - 1u) & ~(kApplePageSize - 1u);
    void* tc_mem = ::mmap(nullptr, tc_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (tc_mem == MAP_FAILED || !tc_mem) {
        ::munmap(arena, kArenaTotalBytes);
        return false;
    }

    pthread_key_t key = 0;
    if (::pthread_key_create(&key, nullptr) != 0) {
        ::munmap(tc_mem, tc_bytes);
        ::munmap(arena, kArenaTotalBytes);
        return false;
    }

    arena_base_    = reinterpret_cast<uintptr_t>(arena);
    threads_       = static_cast<ThreadCache*>(tc_mem);
    threads_bytes_ = tc_bytes;
    tls_key_       = key;
    tls_key_ok_    = true;
    thread_count_.store(0u, std::memory_order_relaxed);
    fallback_allocs_.store(0ULL, std::memory_order_relaxed);
    fallback_frees_.store(0ULL, std::memory_order_relaxed);

    for (size_t c = 0; c < kClassCount; ++c) {
        classes_[c].global_head.store(0ULL, std::memory_order_relaxed);
        classes_[c].base_addr      = arena_base_ + kClassOffsets[c];
        classes_[c].capacity_bytes = kClassBytes[c];
        classes_[c].slot_size      = kSlotSizes[c];
        classes_[c].bump_bytes.store(0ULL, std::memory_order_relaxed);
        classes_[c].committed_bytes.store(0ULL, std::memory_order_relaxed);
    }

    initialized_.store(true, std::memory_order_release);
    return true;
}

void MacLockFreeTaskSlab::shutdown() {
    if (!initialized_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    if (tls_key_ok_) {
        ::pthread_setspecific(tls_key_, nullptr);
        ::pthread_key_delete(tls_key_);
        tls_key_ok_ = false;
    }
    if (threads_ && threads_bytes_ > 0) {
        ::munmap(threads_, threads_bytes_);
        threads_       = nullptr;
        threads_bytes_ = 0;
    }
    if (arena_base_) {
        ::munmap(reinterpret_cast<void*>(arena_base_), kArenaTotalBytes);
        arena_base_ = 0;
    }
}

MacLockFreeTaskSlab::ThreadCache* MacLockFreeTaskSlab::get_thread_cache() noexcept {
    if (!tls_key_ok_ || !threads_) {
        return nullptr;
    }
    auto* tc = static_cast<ThreadCache*>(::pthread_getspecific(tls_key_));
    if (tc) {
        const uintptr_t p    = reinterpret_cast<uintptr_t>(tc);
        const uintptr_t base = reinterpret_cast<uintptr_t>(threads_);
        const uintptr_t end  = base + sizeof(ThreadCache) * kMaxThreads;
        if (p >= base && p < end && ((p - base) % sizeof(ThreadCache)) == 0u) {
            return tc;
        }
    }
    const uint32_t slot = thread_count_.fetch_add(1u, std::memory_order_acq_rel);
    if (slot >= kMaxThreads) {
        return nullptr;
    }
    tc = &threads_[slot];
    ::pthread_setspecific(tls_key_, tc);
    return tc;
}

void MacLockFreeTaskSlab::push_global_batch(uint32_t cls_idx, FreeNode* head) noexcept {
    const uint64_t idx1 = ((reinterpret_cast<uintptr_t>(head) - arena_base_) >> 6u) + 1ULL;
    std::atomic<uint64_t>& ghead = classes_[cls_idx].global_head;
    uint64_t old_val = ghead.load(std::memory_order_relaxed);
    for (;;) {
        const uint64_t old_idx1 = old_val & kSlabIndexMask;
        head->batch_next = (old_idx1 == 0ULL)
            ? nullptr
            : reinterpret_cast<FreeNode*>(arena_base_ + ((old_idx1 - 1ULL) << 6u));
        const uint64_t next_tag = (old_val + kSlabTagStep) & ~kSlabIndexMask;
        const uint64_t new_val  = next_tag | idx1;
        if (ghead.compare_exchange_weak(old_val, new_val, std::memory_order_release, std::memory_order_relaxed)) {
            return;
        }
    }
}

MacLockFreeTaskSlab::FreeNode* MacLockFreeTaskSlab::pop_global_batch(uint32_t cls_idx) noexcept {
    std::atomic<uint64_t>& ghead = classes_[cls_idx].global_head;
    uint64_t old_val = ghead.load(std::memory_order_acquire);
    for (;;) {
        const uint64_t old_idx1 = old_val & kSlabIndexMask;
        if (old_idx1 == 0ULL) {
            return nullptr;
        }
        auto* head = reinterpret_cast<FreeNode*>(arena_base_ + ((old_idx1 - 1ULL) << 6u));
        FreeNode* next_batch = head->batch_next;
        const uint64_t next_idx1 = next_batch
            ? (((reinterpret_cast<uintptr_t>(next_batch) - arena_base_) >> 6u) + 1ULL)
            : 0ULL;
        const uint64_t next_tag = (old_val + kSlabTagStep) & ~kSlabIndexMask;
        const uint64_t new_val  = next_tag | next_idx1;
        if (ghead.compare_exchange_weak(old_val, new_val, std::memory_order_acq_rel, std::memory_order_acquire)) {
            head->batch_next = nullptr;
            return head;
        }
    }
}

MacLockFreeTaskSlab::FreeNode* MacLockFreeTaskSlab::carve_batch(uint32_t cls_idx) noexcept {
    SizeClass& sc = classes_[cls_idx];
    const uint64_t batch_bytes = static_cast<uint64_t>(kBatchSize) * sc.slot_size;
    const uint64_t start_off   = sc.bump_bytes.fetch_add(batch_bytes, std::memory_order_acq_rel);
    const uint64_t end_off     = start_off + batch_bytes;

    if (end_off > sc.capacity_bytes) {
        return nullptr;
    }

    uint64_t cur_comm = sc.committed_bytes.load(std::memory_order_acquire);
    if (end_off > cur_comm) {
        std::lock_guard<std::mutex> lk(sc.commit_mutex);
        cur_comm = sc.committed_bytes.load(std::memory_order_relaxed);
        if (end_off > cur_comm) {
            const size_t need = static_cast<size_t>(end_off - cur_comm);
            size_t grow = (need + kCommitChunk - 1u) & ~(kCommitChunk - 1u);
            if (cur_comm + grow > sc.capacity_bytes) {
                grow = sc.capacity_bytes - static_cast<size_t>(cur_comm);
            }
            if (::mprotect(reinterpret_cast<void*>(sc.base_addr + static_cast<size_t>(cur_comm)),
                           grow, PROT_READ | PROT_WRITE) != 0) {
                return nullptr;
            }
            sc.committed_bytes.store(cur_comm + grow, std::memory_order_release);
        }
    }

    auto* ptr  = reinterpret_cast<uint8_t*>(sc.base_addr + static_cast<size_t>(start_off));
    auto* head = reinterpret_cast<FreeNode*>(ptr);
    for (uint32_t i = 0; i + 1u < kBatchSize; ++i) {
        auto* cur       = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(i) * sc.slot_size);
        auto* next      = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(i + 1u) * sc.slot_size);
        cur->batch_next = nullptr;
        cur->next       = next;
    }
    auto* tail        = reinterpret_cast<FreeNode*>(ptr + static_cast<size_t>(kBatchSize - 1u) * sc.slot_size);
    tail->batch_next  = nullptr;
    tail->next        = nullptr;
    head->batch_count = kBatchSize;
    return head;
}

void* MacLockFreeTaskSlab::try_alloc(size_t size, uint32_t align) noexcept {
    if (!initialized_.load(std::memory_order_relaxed) || size == 0u || size > 256u) {
        return nullptr;
    }
    const uint32_t cls_idx = (size <= 64u) ? 0u : ((size <= 128u) ? 1u : 2u);
    if (align > kSlotSizes[cls_idx]) {
        return nullptr;
    }

    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        return nullptr;
    }

    LocalClassCache& lc = tc->cls[cls_idx];
    if (lc.cur_head) {
        FreeNode* node = lc.cur_head;
        lc.cur_head    = node->next;
        --lc.cur_count;
        ++tc->fast_allocs;
        return node;
    }

    if (lc.spare_head) {
        FreeNode* node = lc.spare_head;
        lc.spare_head  = nullptr;
        lc.cur_head    = node->next;
        lc.cur_count   = kBatchSize - 1u;
        ++tc->fast_allocs;
        return node;
    }

    FreeNode* batch = pop_global_batch(cls_idx);
    if (batch) {
        lc.cur_head  = batch->next;
        lc.cur_count = (batch->batch_count > 0u) ? (batch->batch_count - 1u) : 0u;
        ++tc->batch_pops;
        ++tc->fast_allocs;
        return batch;
    }

    batch = carve_batch(cls_idx);
    if (!batch) {
        return nullptr;
    }
    lc.cur_head  = batch->next;
    lc.cur_count = kBatchSize - 1u;
    ++tc->arena_carves;
    ++tc->fast_allocs;
    return batch;
}

bool MacLockFreeTaskSlab::owns_ptr(const void* ptr) const noexcept {
    if (!initialized_.load(std::memory_order_relaxed) || !ptr) {
        return false;
    }
    const uintptr_t off = reinterpret_cast<uintptr_t>(ptr) - arena_base_;
    return off < kArenaTotalBytes;
}

bool MacLockFreeTaskSlab::try_free(void* ptr) noexcept {
    if (!initialized_.load(std::memory_order_relaxed) || !ptr) {
        return false;
    }
    const uintptr_t off = reinterpret_cast<uintptr_t>(ptr) - arena_base_;
    if (off >= kArenaTotalBytes) {
        return false;
    }

    const uint32_t cls_idx = (off < kClassOffsets[1]) ? 0u : ((off < kClassOffsets[2]) ? 1u : 2u);
    auto* node = reinterpret_cast<FreeNode*>(ptr);

    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        node->next        = nullptr;
        node->batch_count = 1u;
        push_global_batch(cls_idx, node);
        return true;
    }

    LocalClassCache& lc = tc->cls[cls_idx];
    node->next  = lc.cur_head;
    lc.cur_head = node;
    ++lc.cur_count;
    ++tc->fast_frees;

    if (lc.cur_count == kBatchSize) {
        if (!lc.spare_head) {
            lc.spare_head = lc.cur_head;
            lc.cur_head   = nullptr;
            lc.cur_count  = 0u;
        } else {
            FreeNode* flush_head    = lc.cur_head;
            lc.cur_head             = nullptr;
            lc.cur_count            = 0u;
            flush_head->batch_count = kBatchSize;
            push_global_batch(cls_idx, flush_head);
            ++tc->batch_pushes;
        }
    }
    return true;
}

void MacLockFreeTaskSlab::record_fallback_alloc() noexcept {
    fallback_allocs_.fetch_add(1ULL, std::memory_order_relaxed);
}

void MacLockFreeTaskSlab::record_fallback_free() noexcept {
    fallback_frees_.fetch_add(1ULL, std::memory_order_relaxed);
}

MacLockFreeTaskSlab::Stats MacLockFreeTaskSlab::get_stats() const noexcept {
    Stats st{};
    if (!initialized_.load(std::memory_order_acquire) || !threads_) {
        return st;
    }
    const uint32_t nthreads = (std::min<uint32_t>)(thread_count_.load(std::memory_order_acquire), kMaxThreads);
    for (uint32_t i = 0; i < nthreads; ++i) {
        st.fast_allocs  += threads_[i].fast_allocs;
        st.fast_frees   += threads_[i].fast_frees;
        st.batch_pops   += threads_[i].batch_pops;
        st.batch_pushes += threads_[i].batch_pushes;
        st.arena_carves += threads_[i].arena_carves;
    }
    st.fallback_allocs = fallback_allocs_.load(std::memory_order_relaxed);
    st.fallback_frees  = fallback_frees_.load(std::memory_order_relaxed);
    for (size_t c = 0; c < kClassCount; ++c) {
        st.committed_bytes += classes_[c].committed_bytes.load(std::memory_order_relaxed);
    }
    return st;
}

// ============================================================================
// 2. AMP P-Core / E-Core Topology Policy Planner
// ============================================================================

MacAmpTopologyPlan compute_mac_amp_plan(
    const MacCpuTopology& topo,
    int32_t               mts_p_threads_env,
    int32_t               mts_bn_cap_env,
    bool                  use_p_user_initiated,
    bool                  use_bn_utility_qos) noexcept
{
    MacAmpTopologyPlan plan{};
    plan.total_cores          = (topo.total_cores > 0u) ? topo.total_cores : (topo.p_cores + topo.e_cores);
    plan.p_cores              = (topo.p_cores > 0u) ? topo.p_cores : plan.total_cores;
    plan.e_cores              = topo.e_cores;
    plan.use_p_user_initiated = use_p_user_initiated;
    plan.use_bn_utility_qos   = use_bn_utility_qos;

    int32_t p_total = 0;
    if (mts_p_threads_env > 0) {
        p_total                  = mts_p_threads_env;
        plan.p_threads_forced_env = true;
    } else {
        p_total                  = static_cast<int32_t>(plan.p_cores > 0u ? plan.p_cores : 4u);
        plan.p_threads_forced_env = false;
    }
    if (p_total < 2)  p_total = 2;
    if (p_total > 64) p_total = 64;

    plan.target_normal_total   = p_total;
    plan.target_normal_workers = p_total - 1; // 1 Main + (P - 1) Task_N workers == P physical P-cores!

    int32_t bn_cap = (mts_bn_cap_env > 0)
        ? mts_bn_cap_env
        : static_cast<int32_t>((std::max<uint32_t>)(2u, plan.e_cores));
    if (bn_cap < 2)  bn_cap = 2; // CPdxTaskPool base constructor always pre-spawns 2 Task_BN
    if (bn_cap > 32) bn_cap = 32;
    plan.bn_worker_cap = bn_cap;

    return plan;
}

// ============================================================================
// 3. Calibrated ARM64 ISB Spin-Wait Core
// ============================================================================

uint64_t apple_spin_wait_state(
    const std::atomic<uint8_t>* state_ptr,
    uint32_t                    max_outer_iters,
    uint32_t                    isb_cap) noexcept
{
    if (!state_ptr) {
        return 0ULL;
    }
    // Exact Stellaris completion predicate (0x100019c18): (state & 0xFE) == 2 <-> state == 2 || state == 3
    if ((state_ptr->load(std::memory_order_acquire) & 0xFEu) == 2u) {
        return 0ULL;
    }

    const uint32_t cap = (isb_cap > 0u) ? isb_cap : 1u;
    uint32_t isb_count = 1u;

    // User-space ISB exponential backoff (~18.1 ns per ISB on M1 Pro -> ~350 us total window, 0 syscalls)
    for (uint32_t iter = 0u; iter < max_outer_iters; ++iter) {
        if ((state_ptr->load(std::memory_order_acquire) & 0xFEu) == 2u) {
            return 0ULL;
        }
        if (isb_count < cap) {
            const uint32_t shifted = (iter < 15u) ? (1u << (iter + 1u)) : cap;
            isb_count = (shifted < cap) ? shifted : cap;
        }
        for (uint32_t p = 0u; p < isb_count; ++p) {
            arm64_isb();
            if ((p & 15u) == 15u) {
                if ((state_ptr->load(std::memory_order_acquire) & 0xFEu) == 2u) {
                    return 0ULL;
                }
            }
        }
    }

    // Throttled kernel fallback: 64 x ISB (~1.16 us) between sched_yield() calls prevents swtch_pri storms
    uint64_t yields = 0ULL;
    for (;;) {
        if ((state_ptr->load(std::memory_order_acquire) & 0xFEu) == 2u) {
            return yields;
        }
        ::sched_yield();
        ++yields;
        for (uint32_t p = 0u; p < 64u; ++p) {
            arm64_isb();
            if ((p & 7u) == 7u) {
                if ((state_ptr->load(std::memory_order_acquire) & 0xFEu) == 2u) {
                    return yields;
                }
            }
        }
    }
}

// ============================================================================
// 4. Smart SubQueue Wakeup Engine (ARM64 Weak-Memory-Safe + 0x78 WaitSlot)
// ============================================================================

void mac_wake_subqueue_smart_impl(
    uint8_t*                    subqueue,
    int32_t                     mode,
    int32_t                     count_hint,
    bool                        only_if_pending,
    bool                        from_nested,
    int32_t                     self_worker_idx,
    const MacWakeSyncCallbacks& cb,
    MacWakeSmartStats*          stats) noexcept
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

    const int32_t count = reinterpret_cast<const std::atomic<int32_t>*>(
        subqueue + mac_sched_off::kSubQueueSlotCountOff)->load(std::memory_order_acquire);
    uint8_t* const slots = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueSlotsPtrOff);
    if (count <= 0 || !slots) {
        return;
    }
    const int32_t clamped_count = (count > 64) ? 64 : count;

    auto wake_slot = [&cb](uint8_t* slot) -> bool {
        cb.mtx_lock(slot + mac_sched_off::kWaitSlotMutexOff);
        auto* state_ptr = reinterpret_cast<std::atomic<uint8_t>*>(slot + mac_sched_off::kWaitSlotStateOff);
        const uint8_t prev = state_ptr->load(std::memory_order_relaxed);
        state_ptr->store(2u, std::memory_order_release);
        cb.mtx_unlock(slot + mac_sched_off::kWaitSlotMutexOff);
        if (prev == 1u) {
            cb.cnd_signal(slot + mac_sched_off::kWaitSlotCondOff);
            return true;
        }
        return false;
    };

    // Full-subqueue broadcast wake (shutdown / RemoveWorkers), skipping slots already armed at state == 2
    if (mode == 1) {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        for (int32_t i = 0; i < clamped_count; ++i) {
            uint8_t* slot = slots + static_cast<size_t>(i) * mac_sched_off::kWaitSlotStride;
            const uint8_t st = reinterpret_cast<const std::atomic<uint8_t>*>(
                slot + mac_sched_off::kWaitSlotStateOff)->load(std::memory_order_acquire);
            if (st == 2u) {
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

    // Full seq-cst fence (`dmb ish`) ensures ring publish stores are globally visible
    // before reading WaitSlot states on weakly-ordered ARM64 (pairs with WorkerPopOrWait's ldaddal).
    std::atomic_thread_fence(std::memory_order_seq_cst);

    int32_t pending = 0;
    uint8_t* container = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueContainerPtrOff);
    if (container) {
        const uint32_t w = reinterpret_cast<const std::atomic<uint32_t>*>(
            container + mac_sched_off::kContainerWriteIdxOff)->load(std::memory_order_acquire);
        const uint32_t r = reinterpret_cast<const std::atomic<uint32_t>*>(
            container + mac_sched_off::kContainerReadIdxOff)->load(std::memory_order_acquire);
        const int32_t diff = static_cast<int32_t>(w - r);
        if (diff > 0) {
            pending = diff;
        }
    }

    if ((from_nested || only_if_pending) && pending <= 0) {
        if (stats) ++stats->skipped_redundant;
        return;
    }

    int32_t want = pending;
    if (count_hint > want) {
        want = count_hint;
    }
    if (!from_nested && !only_if_pending && want < 1) {
        want = 1;
    }

    const int32_t max_peers = ((from_nested || only_if_pending) &&
                               self_worker_idx >= 0 && self_worker_idx < clamped_count)
                                  ? (clamped_count - 1)
                                  : clamped_count;
    if (max_peers <= 0 || want <= 0) {
        return;
    }
    if (want > max_peers) {
        want = max_peers;
    }

    int32_t ready = 0;
    int32_t sleep_idx[64];
    int32_t trans_idx[64];
    int32_t busy_idx[64];
    int32_t n_sleep = 0;
    int32_t n_trans = 0;
    int32_t n_busy  = 0;

    for (int32_t i = 0; i < clamped_count; ++i) {
        if ((from_nested || only_if_pending) && i == self_worker_idx) {
            continue;
        }
        uint8_t* slot = slots + static_cast<size_t>(i) * mac_sched_off::kWaitSlotStride;
        const uint8_t st = reinterpret_cast<const std::atomic<uint8_t>*>(
            slot + mac_sched_off::kWaitSlotStateOff)->load(std::memory_order_acquire);
        uint8_t* wptr = *reinterpret_cast<uint8_t* const*>(
            subqueue + mac_sched_off::kSubQueueWorkersOff + static_cast<size_t>(i) * 8u);
        const bool is_busy = (wptr != nullptr) &&
            (reinterpret_cast<const std::atomic<uint8_t>*>(
                wptr + mac_sched_off::kWorkerBusyFlagOff)->load(std::memory_order_acquire) != 0u);

        if (st == 1u) {
            sleep_idx[n_sleep++] = i;
        } else if (is_busy) {
            // CRITICAL: A busy worker (e.g. Task_BN Worker 0 inside LoadSave blocked in
            // SpinWaitTask waiting for a nested child task!) may retain a stale `st == 2u`
            // from an earlier broadcast wake. NEVER count a busy worker's stale `st == 2u`
            // as `ready`, or sleeping peers (`st == 1u`) will never be woken!
            if (st != 2u) {
                busy_idx[n_busy++] = i;
            }
        } else if (st == 2u) {
            ++ready;
        } else {
            trans_idx[n_trans++] = i;
        }
    }

    if (ready >= want) {
        if (stats) ++stats->skipped_redundant;
        return;
    }

    // Pass 2: Wake sleeping workers first (state 1 -> 2 + pthread_cond_signal / notify_one)
    for (int32_t k = 0; k < n_sleep && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(sleep_idx[k]) * mac_sched_off::kWaitSlotStride;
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

    // Pass 3: Arm idle/transitioning workers (state == 0, busy == 0) to prevent lost wakeups
    for (int32_t k = 0; k < n_trans && ready < want; ++k) {
        uint8_t* slot = slots + static_cast<size_t>(trans_idx[k]) * mac_sched_off::kWaitSlotStride;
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

    if (!from_nested && !only_if_pending && ready < want && n_busy > 0) {
        for (int32_t k = 0; k < n_busy && ready < want; ++k) {
            uint8_t* slot = slots + static_cast<size_t>(busy_idx[k]) * mac_sched_off::kWaitSlotStride;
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

// ============================================================================
// 5. CNTVCT_EL0 MidTick Render Gate Implementation
// ============================================================================

void MacMidTickGate::configure(int32_t hz, uint64_t freq_hz, uint32_t neg_cache_ms) noexcept {
    target_hz        = hz;
    cntfrq_hz        = (freq_hz > 0ULL) ? freq_hz : 24000000ULL;
    min_interval_cnt = (hz > 0) ? (cntfrq_hz / static_cast<uint64_t>(hz)) : 0ULL;
    neg_cache_cnt    = (neg_cache_ms > 0u) ? ((cntfrq_hz * static_cast<uint64_t>(neg_cache_ms)) / 1000ULL) : 0ULL;
    last_allowed_cnt = 0ULL;
    last_neg_cnt     = 0ULL;
    total_calls.store(0ULL, std::memory_order_relaxed);
    fast_hz_skips.store(0ULL, std::memory_order_relaxed);
    neg_cache_skips.store(0ULL, std::memory_order_relaxed);
    pregate_skips.store(0ULL, std::memory_order_relaxed);
    orig_calls.store(0ULL, std::memory_order_relaxed);
    allowed_renders.store(0ULL, std::memory_order_relaxed);
}

uint32_t MacMidTickGate::evaluate(
    void*    idler,
    double   margin_sec,
    uint64_t now_cnt,
    uint32_t (*orig_fn)(void*, double),
    bool     pregate_ok) noexcept
{
    total_calls.fetch_add(1ULL, std::memory_order_relaxed);

    if (!pregate_ok) {
        pregate_skips.fetch_add(1ULL, std::memory_order_relaxed);
        return 0u;
    }

    if (target_hz == 0) {
        fast_hz_skips.fetch_add(1ULL, std::memory_order_relaxed);
        return 0u;
    }

    if (target_hz > 0 && last_allowed_cnt != 0ULL && (now_cnt - last_allowed_cnt) < min_interval_cnt) {
        fast_hz_skips.fetch_add(1ULL, std::memory_order_relaxed);
        return 0u;
    }

    if (neg_cache_cnt > 0ULL && last_neg_cnt != 0ULL && (now_cnt - last_neg_cnt) < neg_cache_cnt) {
        neg_cache_skips.fetch_add(1ULL, std::memory_order_relaxed);
        return 0u;
    }

    if (!orig_fn) {
        last_allowed_cnt = now_cnt;
        last_neg_cnt     = 0ULL;
        allowed_renders.fetch_add(1ULL, std::memory_order_relaxed);
        return 1u;
    }

    orig_calls.fetch_add(1ULL, std::memory_order_relaxed);
    const uint32_t allow = orig_fn(idler, margin_sec);
    if (allow != 0u) {
        last_allowed_cnt = now_cnt;
        last_neg_cnt     = 0ULL;
        allowed_renders.fetch_add(1ULL, std::memory_order_relaxed);
        return allow;
    }

    last_neg_cnt = now_cnt;
    return 0u;
}

// ============================================================================
// Runtime Module State & Detour Trampolines
// ============================================================================
namespace {

constexpr uint32_t kMaxSchedThreads = 256u;

struct alignas(kAppleCacheLine) SchedThreadState {
    uint8_t*          worker_subqueue         = nullptr; // non-null on registered CPdxTaskWorker threads
    int32_t           worker_idx              = -1;
    int32_t           worker_prio             = -1;
    uint8_t*          pending_nested_subqueue = nullptr;
    int32_t           pending_worker_idx      = -1;
    uint32_t          pad0                    = 0;
    MacWakeSmartStats wake_stats              = {};
    uint64_t          spin_calls              = 0;
    uint64_t          spin_yields             = 0;
    uint64_t          exec_tasks_fast         = 0;
    uint64_t          pop_fast_hits           = 0;
    uint64_t          pop_sentinel_sleeps     = 0;
};
static_assert(alignof(SchedThreadState) == kAppleCacheLine, "128B cacheline alignment required");
static_assert((sizeof(SchedThreadState) % kAppleCacheLine) == 0, "128B cacheline stride required");

using WorkerRingDrainFn        = uint32_t (*)(void*);
using SpinWaitTaskFn           = void     (*)(void*);
using ShouldRenderMidTickQpcFn = uint32_t (*)(void*, double);
using TaskSlabAllocFn          = void*    (*)(void*, size_t, uint32_t);
using TaskSlabFreeFn           = void     (*)(void*, void*);
using WakeWorkersCountFn       = void     (*)(void*, int32_t);
using WakeWorkersFn            = void     (*)(void*, int32_t);
using PdxTaskSpawnFn           = uint32_t (*)(int32_t);
using WaitGroupAppendFn        = void     (*)(void*, void*);
using WaitGroupMoveFn          = void     (*)(void*, void*);
using WorkerTrampolineFn       = void*    (*)(void*);
using AddWorkersFn             = int32_t  (*)(void*, int32_t, int32_t);
using ExecuteTaskFn            = void     (*)(void*, void*);
using WorkerPopOrWaitFn        = uint32_t (*)(void*, void**);
using SubmitSingleTaskFn       = void     (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
using SubmitBatchTaskFn        = void     (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
using GetCpuCountFn            = uint32_t (*)();

using TryHelpHandleFn          = uint32_t (*)(void*);
using DrainRingHelperFn        = void     (*)(void*);
using WaitSlotSleepFn          = void     (*)(void*);
using ThrowBadFnCallFn         = void     (*)();

struct alignas(kAppleCacheLine) MacSchedulerState {
    bool                  any_enabled          = false;
    bool                  amp_qos_on           = false;
    bool                  taskslab_on          = false;
    bool                  wakefix_on           = false;
    bool                  apple_spin_on        = false;
    bool                  exec_timer_on        = false;
    bool                  pop_wait_on          = false;
    bool                  midtick_on           = false;

    uintptr_t             exe_base             = 0;
    uint64_t              cntfrq_hz            = 24000000ULL;
    MacLogFn              log_fn               = nullptr;
    MacInstallDetourFn    install_detour       = nullptr;
    MacUninstallHookFn    uninstall_hook       = nullptr;
    uintptr_t             installed_targets[32] = {};
    uint32_t              installed_count      = 0;
    MacAmpTopologyPlan    amp_plan             = {};

    std::atomic<bool>     cli_threads_forced{false};
    std::atomic<int32_t>  cli_threads_value{-1};

    uint32_t              hooks_ok             = 0;
    uint32_t              hooks_failed         = 0;

    std::atomic<uint64_t> p_qos_applied{0};
    std::atomic<uint64_t> bn_qos_utility{0};
    std::atomic<uint64_t> normal_capped{0};
    std::atomic<uint64_t> bn_capped{0};

    // Per-thread state (mmap'd 128B-aligned table + pthread_key_t)
    pthread_key_t         tls_key              = 0;
    bool                  tls_key_ok           = false;
    size_t                threads_bytes        = 0;
    SchedThreadState*     threads              = nullptr;
    std::atomic<uint32_t> thread_count{0};

    MacWakeSyncCallbacks  wake_cb              = {};
    MacLockFreeTaskSlab   task_slab            = {};
    MacMidTickGate        midtick_gate         = {};

    // Original detour trampolines
    WorkerRingDrainFn        orig_worker_ring_drain  = nullptr;
    SpinWaitTaskFn           orig_spin_wait_task     = nullptr;
    ShouldRenderMidTickQpcFn orig_should_render_qpc  = nullptr;
    TaskSlabAllocFn          orig_taskslab_alloc     = nullptr;
    TaskSlabFreeFn           orig_taskslab_free      = nullptr;
    WakeWorkersCountFn       orig_wake_workers_cnt   = nullptr;
    WakeWorkersFn            orig_wake_workers       = nullptr;
    PdxTaskSpawnFn           orig_pdx_task_spawn     = nullptr;
    WaitGroupAppendFn        orig_waitgroup_append   = nullptr;
    WaitGroupMoveFn          orig_waitgroup_move     = nullptr;
    WorkerTrampolineFn       orig_worker_trampoline  = nullptr;
    AddWorkersFn             orig_add_workers        = nullptr;
    ExecuteTaskFn            orig_execute_task       = nullptr;
    WorkerPopOrWaitFn        orig_worker_pop_wait    = nullptr;
    SubmitSingleTaskFn       orig_submit_single      = nullptr;
    SubmitBatchTaskFn        orig_submit_batch       = nullptr;
    GetCpuCountFn            orig_get_cpu_count      = nullptr;

    // Verified unhooked internal helpers
    TryHelpHandleFn          fn_try_help_handle      = nullptr;
    DrainRingHelperFn        fn_drain_priv_ring      = nullptr;
    DrainRingHelperFn        fn_drain_shared_ring    = nullptr;
    WaitSlotSleepFn          fn_wait_slot_sleep      = nullptr;
    ThrowBadFnCallFn         fn_throw_bad_fn         = nullptr;
};

MacSchedulerState g_sched{};

inline SchedThreadState* get_sched_tls_fast() noexcept {
    if (!g_sched.tls_key_ok || !g_sched.threads) {
        return nullptr;
    }
    auto* ts = static_cast<SchedThreadState*>(::pthread_getspecific(g_sched.tls_key));
    if (!ts) {
        return nullptr;
    }
    const uintptr_t p    = reinterpret_cast<uintptr_t>(ts);
    const uintptr_t base = reinterpret_cast<uintptr_t>(g_sched.threads);
    const uintptr_t end  = base + sizeof(SchedThreadState) * kMaxSchedThreads;
    return (p >= base && p < end && ((p - base) % sizeof(SchedThreadState)) == 0u) ? ts : nullptr;
}

SchedThreadState* get_or_alloc_sched_tls() noexcept {
    SchedThreadState* ts = get_sched_tls_fast();
    if (ts) {
        return ts;
    }
    if (!g_sched.tls_key_ok || !g_sched.threads) {
        return nullptr;
    }
    const uint32_t idx = g_sched.thread_count.fetch_add(1u, std::memory_order_acq_rel);
    if (idx >= kMaxSchedThreads) {
        return nullptr;
    }
    ts = &g_sched.threads[idx];
    ::pthread_setspecific(g_sched.tls_key, ts);
    return ts;
}

inline uint8_t* compute_subqueue_from_pool(uint8_t* pool, int32_t prio) noexcept {
    if (!pool) {
        return nullptr;
    }
    const size_t sq_idx = (static_cast<uint32_t>(prio) < 3u) ? static_cast<size_t>(2 - prio) : 1u;
    return pool + mac_sched_off::kPoolSubQueueAboveNormalOff + sq_idx * mac_sched_off::kPoolSubQueueStride;
}

inline void flush_pending_nested_wake() noexcept {
    SchedThreadState* ts = get_sched_tls_fast();
    if (!ts || !ts->pending_nested_subqueue) {
        return;
    }
    uint8_t* sq   = ts->pending_nested_subqueue;
    int32_t  widx = ts->pending_worker_idx;
    ts->pending_nested_subqueue = nullptr;
    ts->pending_worker_idx      = -1;
    mac_wake_subqueue_smart_impl(sq, 0, 0, true, true, widx, g_sched.wake_cb, &ts->wake_stats);
}

// ----------------------------------------------------------------------------
// 1. Wakeup & Nested ParallelFor Detours
// ----------------------------------------------------------------------------

void hk_WakeWorkers(void* subqueue, int32_t mode) {
    SchedThreadState* ts = get_or_alloc_sched_tls();
    MacWakeSmartStats* st = ts ? &ts->wake_stats : nullptr;
    mac_wake_subqueue_smart_impl(
        static_cast<uint8_t*>(subqueue), mode, 0, false, false, -1, g_sched.wake_cb, st);
}

void hk_WakeWorkersCount(void* subqueue, int32_t count_hint) {
    SchedThreadState* ts = get_or_alloc_sched_tls();
    MacWakeSmartStats* st = ts ? &ts->wake_stats : nullptr;
    mac_wake_subqueue_smart_impl(
        static_cast<uint8_t*>(subqueue), 0, count_hint, false, false, -1, g_sched.wake_cb, st);
}

uint32_t hk_WorkerRingDrain(void* shared_ring) {
    const uint32_t ret = g_sched.orig_worker_ring_drain(shared_ring);
    SchedThreadState* ts = get_sched_tls_fast();
    if (ts && ts->worker_subqueue) {
        ts->pending_nested_subqueue = ts->worker_subqueue;
        ts->pending_worker_idx      = ts->worker_idx;
    }
    return ret;
}

void hk_WaitGroupMove(void* dst_vec, void* src_vec) {
    flush_pending_nested_wake();
    g_sched.orig_waitgroup_move(dst_vec, src_vec);
}

void hk_WaitGroupAppend(void* dst_vec, void* src_vec) {
    flush_pending_nested_wake();
    g_sched.orig_waitgroup_append(dst_vec, src_vec);
}

void hk_SubmitSingleTask(
    uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    g_sched.orig_submit_single(a0, a1, a2, a3, a4, a5, a6, a7);
    flush_pending_nested_wake();
}

void hk_SubmitBatchTask(
    uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    g_sched.orig_submit_batch(a0, a1, a2, a3, a4, a5, a6, a7);
    flush_pending_nested_wake();
}

// ----------------------------------------------------------------------------
// 2. alignas(128) Lock-Free TaskSlab Detours
// ----------------------------------------------------------------------------

void* hk_TaskSlabAlloc(void* this_slab, size_t size, uint32_t align) {
    if (!g_sched.taskslab_on) {
        return g_sched.orig_taskslab_alloc ? g_sched.orig_taskslab_alloc(this_slab, size, align) : nullptr;
    }
    void* p = g_sched.task_slab.try_alloc(size, align);
    if (p) {
        return p;
    }
    g_sched.task_slab.record_fallback_alloc();
    return g_sched.orig_taskslab_alloc(this_slab, size, align);
}

void hk_TaskSlabFree(void* this_slab, void* ptr) {
    if (!ptr) {
        return;
    }
    if (g_sched.task_slab.try_free(ptr)) {
        return;
    }
    g_sched.task_slab.record_fallback_free();
    g_sched.orig_taskslab_free(this_slab, ptr);
}

// ----------------------------------------------------------------------------
// 3. AMP P-Core / E-Core Sizing & QoS Detours
// ----------------------------------------------------------------------------

uint32_t hk_GetCpuCount() {
    if (g_sched.amp_plan.p_threads_forced_env) {
        return static_cast<uint32_t>(g_sched.amp_plan.target_normal_total);
    }
    if (g_sched.cli_threads_forced.load(std::memory_order_acquire)) {
        const uint32_t orig_cnt = g_sched.orig_get_cpu_count ? g_sched.orig_get_cpu_count() : g_sched.amp_plan.total_cores;
        const int32_t  cli_val  = g_sched.cli_threads_value.load(std::memory_order_relaxed);
        if (cli_val > 0 && static_cast<uint32_t>(cli_val) > orig_cnt) {
            return static_cast<uint32_t>(cli_val);
        }
        return orig_cnt;
    }
    return static_cast<uint32_t>(g_sched.amp_plan.target_normal_total);
}

uint32_t hk_PdxTaskSpawn(int32_t threads_arg) {
    if (threads_arg >= 0 && !g_sched.amp_plan.p_threads_forced_env) {
        g_sched.cli_threads_value.store(threads_arg, std::memory_order_relaxed);
        g_sched.cli_threads_forced.store(true, std::memory_order_release);
    } else {
        g_sched.cli_threads_forced.store(false, std::memory_order_release);
        if (g_sched.amp_plan.p_threads_forced_env) {
            // Force Clausewitz into the `-1` branch (`w19 = GetCpuCount() - 1`) so
            // total Normal threads == `1 Main + (MTS_P_THREADS - 1) Task_N == MTS_P_THREADS`.
            threads_arg = -1;
        }
    }

    if (g_sched.amp_qos_on && g_sched.amp_plan.use_p_user_initiated) {
        if (::pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) == 0) {
            g_sched.p_qos_applied.fetch_add(1ULL, std::memory_order_relaxed);
        }
    }

    return g_sched.orig_pdx_task_spawn(threads_arg);
}

int32_t hk_AddWorkers(void* pool_ptr, int32_t count, int32_t prio) {
    if (!pool_ptr || count <= 0) {
        return g_sched.orig_add_workers(pool_ptr, count, prio);
    }

    const auto* pool_bytes = static_cast<const uint8_t*>(pool_ptr);
    if (prio == 0 && g_sched.amp_plan.bn_worker_cap > 0) {
        const int32_t cur_bn = reinterpret_cast<const std::atomic<int32_t>*>(
            pool_bytes + mac_sched_off::kPoolBelowNormalCountOff)->load(std::memory_order_acquire);
        int32_t allow = g_sched.amp_plan.bn_worker_cap - cur_bn;
        if (allow < 0) allow = 0;
        if (count > allow) {
            g_sched.bn_capped.fetch_add(static_cast<uint64_t>(count - allow), std::memory_order_relaxed);
            count = allow;
        }
        if (count <= 0) {
            return 0;
        }
    } else if (prio == 1 && !g_sched.cli_threads_forced.load(std::memory_order_acquire)) {
        const int32_t cur_norm = reinterpret_cast<const std::atomic<int32_t>*>(
            pool_bytes + mac_sched_off::kPoolNormalCountOff)->load(std::memory_order_acquire);
        int32_t allow = g_sched.amp_plan.target_normal_workers - cur_norm;
        if (allow < 0) allow = 0;
        if (count > allow) {
            g_sched.normal_capped.fetch_add(static_cast<uint64_t>(count - allow), std::memory_order_relaxed);
            count = allow;
        }
        if (count <= 0) {
            return 0;
        }
    }

    return g_sched.orig_add_workers(pool_ptr, count, prio);
}

void* hk_WorkerTrampoline(void* worker_ptr) {
    if (worker_ptr) {
        auto* w = static_cast<uint8_t*>(worker_ptr);
        uint8_t*      pool = *reinterpret_cast<uint8_t**>(w + mac_sched_off::kWorkerPoolPtrOff);
        const int32_t widx = *reinterpret_cast<const int32_t*>(w + mac_sched_off::kWorkerIdxOff);
        const int32_t prio = *reinterpret_cast<const int32_t*>(w + mac_sched_off::kWorkerPrioOff);

        SchedThreadState* ts = get_or_alloc_sched_tls();
        if (ts) {
            ts->worker_subqueue = compute_subqueue_from_pool(pool, prio);
            ts->worker_idx      = widx;
            ts->worker_prio     = prio;
        }

        if (g_sched.amp_qos_on) {
            if (prio == 0 && g_sched.amp_plan.use_bn_utility_qos) {
                // Steer BelowNormal (Task_BN) background threads cleanly onto Icestorm/Sawtooth E-cores!
                if (::pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) == 0) {
                    g_sched.bn_qos_utility.fetch_add(1ULL, std::memory_order_relaxed);
                }
            } else if (prio >= 1 && g_sched.amp_plan.use_p_user_initiated) {
                // Keep Task_N / Task_AN at USER_INITIATED (0x19) so XNU schedules them on P-cores
                // without starving AppleMetalOpenGLRenderer's GCD command-buffer workqueues!
                if (::pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) == 0) {
                    g_sched.p_qos_applied.fetch_add(1ULL, std::memory_order_relaxed);
                }
            }
        }
    }

    void* res = g_sched.orig_worker_trampoline(worker_ptr);

    SchedThreadState* ts = get_sched_tls_fast();
    if (ts) {
        ts->worker_subqueue         = nullptr;
        ts->worker_idx              = -1;
        ts->pending_nested_subqueue = nullptr;
        ts->pending_worker_idx      = -1;
    }
    return res;
}

// ----------------------------------------------------------------------------
// 4. Calibrated ISB SpinWaitTask Detour (0x00019bd8)
// ----------------------------------------------------------------------------

void hk_SpinWaitTask(void* task_handle) {
    if (g_sched.wakefix_on) {
        flush_pending_nested_wake();
    }
    if (!task_handle) {
        return;
    }

    auto* h = static_cast<uint8_t*>(task_handle);
    // Replicate 0x100019be8..0x100019bfc: inline help-execute on unqueued/deferred handles ((flags & 1) == 0)
    const uint8_t flags = *reinterpret_cast<const uint8_t*>(h + mac_sched_off::kTaskHandleFlagsOff);
    if ((flags & 1u) == 0u &&
        *reinterpret_cast<void* const*>(h + mac_sched_off::kTaskHandleTaskPtrOff) != nullptr &&
        g_sched.fn_try_help_handle != nullptr)
    {
        g_sched.fn_try_help_handle(task_handle);
    }

    uint8_t* task = *reinterpret_cast<uint8_t* const*>(h + mac_sched_off::kTaskHandleTaskPtrOff);
    if (!task) {
        return;
    }

    const auto* state_ptr = reinterpret_cast<const std::atomic<uint8_t>*>(task + mac_sched_off::kTaskStateOff);
    const uint64_t yields = apple_spin_wait_state(state_ptr, 45u, 512u);

    SchedThreadState* ts = get_or_alloc_sched_tls();
    if (ts) {
        ++ts->spin_calls;
        ts->spin_yields += yields;
    }
}

// ----------------------------------------------------------------------------
// 5. ExecuteTask Detour (0x02799dbc: 1-Cycle CNTVCT_EL0 Microsecond Timer)
// ----------------------------------------------------------------------------

void hk_ExecuteTask(void* worker_raw, void* task_raw) {
    if (!task_raw || !worker_raw) {
        return;
    }

    auto* worker = static_cast<uint8_t*>(worker_raw);
    auto* task   = static_cast<uint8_t*>(task_raw);

    uint8_t*      pool     = *reinterpret_cast<uint8_t**>(worker + mac_sched_off::kWorkerPoolPtrOff);
    const int32_t widx     = *reinterpret_cast<const int32_t*>(worker + mac_sched_off::kWorkerIdxOff);
    const int32_t prio     = *reinterpret_cast<const int32_t*>(worker + mac_sched_off::kWorkerPrioOff);
    uint8_t*      subqueue = compute_subqueue_from_pool(pool, prio);
    if (!subqueue) {
        g_sched.orig_execute_task(worker_raw, task_raw);
        return;
    }

    SchedThreadState* ts = get_or_alloc_sched_tls();
    MacWakeSmartStats* wst = ts ? &ts->wake_stats : nullptr;

    auto* exec_cnt = reinterpret_cast<std::atomic<int32_t>*>(subqueue + mac_sched_off::kSubQueueExecCountOff);
    auto* pop_cnt  = reinterpret_cast<const std::atomic<int32_t>*>(subqueue + mac_sched_off::kSubQueuePopCountOff);

    const int32_t prev_exec = exec_cnt->fetch_add(1, std::memory_order_seq_cst);
    if (prev_exec == 0 && pop_cnt->load(std::memory_order_acquire) == 0) {
        if (g_sched.wakefix_on) {
            mac_wake_subqueue_smart_impl(subqueue, 0, 0, false, false, widx, g_sched.wake_cb, wst);
        } else if (g_sched.orig_wake_workers) {
            g_sched.orig_wake_workers(subqueue, 0);
        }
    }

    auto* busy_ptr = reinterpret_cast<std::atomic<uint8_t>*>(worker + mac_sched_off::kWorkerBusyFlagOff);
    const uint8_t prev_busy = busy_ptr->load(std::memory_order_relaxed);
    busy_ptr->store(1u, std::memory_order_relaxed);

    const uint64_t t0_cnt = mac_read_cntvct();

    try {
        auto* state_atomic = reinterpret_cast<std::atomic<uint8_t>*>(task + mac_sched_off::kTaskStateOff);
        uint8_t expected = 0u;
        if (state_atomic->compare_exchange_strong(expected, 1u, std::memory_order_acq_rel, std::memory_order_acquire)) {
            void* functor = *reinterpret_cast<void**>(task + mac_sched_off::kTaskFunctorPtrOff);
            if (!functor) {
                if (g_sched.fn_throw_bad_fn) {
                    g_sched.fn_throw_bad_fn();
                }
            } else {
                auto* vtable = *reinterpret_cast<void***>(functor);
                reinterpret_cast<void (*)(void*)>(vtable[6])(functor); // +0x30
                state_atomic->exchange(2u, std::memory_order_acq_rel);
            }
        }

        auto* ref_atomic = reinterpret_cast<std::atomic<int32_t>*>(task + mac_sched_off::kTaskRefCountOff);
        if (ref_atomic->fetch_add(-1, std::memory_order_relaxed) == 1) {
            state_atomic->store(3u, std::memory_order_release);
            void* functor = *reinterpret_cast<void**>(task + mac_sched_off::kTaskFunctorPtrOff);
            void* slab    = *reinterpret_cast<void**>(task + mac_sched_off::kTaskSlabPtrOff);
            if (functor == static_cast<void*>(task)) {
                auto* vt = *reinterpret_cast<void***>(functor);
                reinterpret_cast<void (*)(void*)>(vt[4])(functor); // +0x20
            } else if (functor != nullptr) {
                auto* vt = *reinterpret_cast<void***>(functor);
                reinterpret_cast<void (*)(void*)>(vt[5])(functor); // +0x28
            }
            if (!(g_sched.taskslab_on && g_sched.task_slab.try_free(task))) {
                if (g_sched.taskslab_on) {
                    g_sched.task_slab.record_fallback_free();
                }
                if (slab) {
                    auto* svt = *reinterpret_cast<void***>(slab);
                    reinterpret_cast<void (*)(void*, void*)>(svt[3])(slab, task); // +0x18 Free
                }
            }
        }

        // Fast inline non-empty check before calling DrainPrivateRing (0x027992bc)
        if (g_sched.fn_drain_priv_ring) {
            const uint32_t pw = reinterpret_cast<const std::atomic<uint32_t>*>(
                worker + mac_sched_off::kWorkerPrivWriteIdxOff)->load(std::memory_order_acquire);
            const uint32_t pr = reinterpret_cast<const std::atomic<uint32_t>*>(
                worker + mac_sched_off::kWorkerPrivReadIdxOff)->load(std::memory_order_relaxed);
            if (static_cast<int32_t>(pw - pr) > 0) {
                g_sched.fn_drain_priv_ring(worker + mac_sched_off::kWorkerPrivWriteIdxOff);
            }
        }

        // Fast inline non-empty check before calling DrainSharedRing (0x02799f74)
        uint8_t* container = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueContainerPtrOff);
        if (container && g_sched.fn_drain_shared_ring) {
            const uint32_t sw = reinterpret_cast<const std::atomic<uint32_t>*>(
                container + mac_sched_off::kContainerWriteIdxOff)->load(std::memory_order_acquire);
            const uint32_t sr = reinterpret_cast<const std::atomic<uint32_t>*>(
                container + mac_sched_off::kContainerReadIdxOff)->load(std::memory_order_relaxed);
            if (static_cast<int32_t>(sw - sr) > 0) {
                g_sched.fn_drain_shared_ring(container + mac_sched_off::kContainerWriteIdxOff);
            }
        }

        // Ensure any fire-and-forget nested tasks remaining in shared ring wake sleeping peers
        flush_pending_nested_wake();
        if (container) {
            const uint32_t sw = reinterpret_cast<const std::atomic<uint32_t>*>(
                container + mac_sched_off::kContainerWriteIdxOff)->load(std::memory_order_acquire);
            const uint32_t sr = reinterpret_cast<const std::atomic<uint32_t>*>(
                container + mac_sched_off::kContainerReadIdxOff)->load(std::memory_order_relaxed);
            if (static_cast<int32_t>(sw - sr) > 0) {
                mac_wake_subqueue_smart_impl(subqueue, 0, 0, true, false, widx, g_sched.wake_cb, wst);
            }
        }

        exec_cnt->fetch_add(-1, std::memory_order_acq_rel);
    } catch (...) {
        const uint64_t dt_us = mac_cnt_to_us(mac_read_cntvct() - t0_cnt, g_sched.cntfrq_hz);
        if (dt_us > 0ULL) {
            reinterpret_cast<std::atomic<uint64_t>*>(
                worker + mac_sched_off::kWorkerActiveUsOff)->fetch_add(dt_us, std::memory_order_relaxed);
        }
        busy_ptr->store(prev_busy, std::memory_order_relaxed);
        throw;
    }

    const uint64_t dt_us = mac_cnt_to_us(mac_read_cntvct() - t0_cnt, g_sched.cntfrq_hz);
    if (dt_us > 0ULL) {
        reinterpret_cast<std::atomic<uint64_t>*>(
            worker + mac_sched_off::kWorkerActiveUsOff)->fetch_add(dt_us, std::memory_order_relaxed);
    }
    busy_ptr->store(prev_busy, std::memory_order_relaxed);

    if (ts) {
        ++ts->exec_tasks_fast;
    }
}

// ----------------------------------------------------------------------------
// 6. WorkerPopOrWait Detour (0x0279a100: Eliminates Sentinel Spin-Storm & Timers)
// ----------------------------------------------------------------------------

namespace {

void* try_pop_ring(
    const std::atomic<uint32_t>* write_idx_ptr,
    std::atomic<uint32_t>*       read_idx_ptr,
    std::atomic<void*>*          ring_buf,
    uint32_t                     mask) noexcept
{
    uint32_t r = read_idx_ptr->load(std::memory_order_relaxed);
    uint32_t w = write_idx_ptr->load(std::memory_order_acquire);
    while (static_cast<int32_t>(w - r) >= 1) {
        uint32_t expected = r;
        if (read_idx_ptr->compare_exchange_weak(
                expected, r + 1u, std::memory_order_acq_rel, std::memory_order_relaxed))
        {
            const uint32_t slot = mac_scramble_ring_idx(r, mask);
            std::atomic<void*>& cell = ring_buf[slot];
            void* task = cell.exchange(nullptr, std::memory_order_acquire);
            while (!task) {
                arm64_isb();
                if (cell.load(std::memory_order_relaxed) != nullptr) {
                    task = cell.exchange(nullptr, std::memory_order_acquire);
                }
            }
            return task;
        }
        r = expected;
        w = write_idx_ptr->load(std::memory_order_acquire);
    }
    return nullptr;
}

} // namespace

uint32_t hk_WorkerPopOrWait(void* worker_raw, void** out_task) {
    if (!worker_raw || !out_task) {
        return 0u;
    }

    auto* worker = static_cast<uint8_t*>(worker_raw);
    uint8_t*      pool     = *reinterpret_cast<uint8_t**>(worker + mac_sched_off::kWorkerPoolPtrOff);
    const int32_t widx     = *reinterpret_cast<const int32_t*>(worker + mac_sched_off::kWorkerIdxOff);
    const int32_t prio     = *reinterpret_cast<const int32_t*>(worker + mac_sched_off::kWorkerPrioOff);
    uint8_t*      subqueue = compute_subqueue_from_pool(pool, prio);
    if (!subqueue) {
        return g_sched.orig_worker_pop_wait(worker_raw, out_task);
    }

    *out_task = nullptr;

    SchedThreadState* ts = get_or_alloc_sched_tls();
    MacWakeSmartStats* wst = ts ? &ts->wake_stats : nullptr;

    auto* popping   = reinterpret_cast<std::atomic<int32_t>*>(subqueue + mac_sched_off::kSubQueuePopCountOff);
    auto* exec_cnt  = reinterpret_cast<const std::atomic<int32_t>*>(subqueue + mac_sched_off::kSubQueueExecCountOff);
    auto* shut_byte = reinterpret_cast<const std::atomic<uint8_t>*>(worker + mac_sched_off::kWorkerShutdownStateOff);

    auto* priv_w   = reinterpret_cast<const std::atomic<uint32_t>*>(worker + mac_sched_off::kWorkerPrivWriteIdxOff);
    auto* priv_r   = reinterpret_cast<std::atomic<uint32_t>*>(worker + mac_sched_off::kWorkerPrivReadIdxOff);
    auto* priv_buf = reinterpret_cast<std::atomic<void*>*>(worker + mac_sched_off::kWorkerPrivRingBufOff);

    // Full seq-cst atomic RMW (`ldaddal`) + fence pairs with Submit*Task RCpc `ldapr`
    popping->fetch_add(1, std::memory_order_seq_cst);
    std::atomic_thread_fence(std::memory_order_seq_cst);

    auto try_pop_both = [&]() noexcept -> void* {
        void* t = try_pop_ring(priv_w, priv_r, priv_buf, 0xFFFu);
        if (t) {
            return t;
        }
        uint8_t* container = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueContainerPtrOff);
        if (!container) {
            return nullptr;
        }
        auto* sh_w   = reinterpret_cast<const std::atomic<uint32_t>*>(container + mac_sched_off::kContainerWriteIdxOff);
        auto* sh_r   = reinterpret_cast<std::atomic<uint32_t>*>(container + mac_sched_off::kContainerReadIdxOff);
        auto* sh_buf = reinterpret_cast<std::atomic<void*>*>(container + mac_sched_off::kContainerRingBufOff);
        return try_pop_ring(sh_w, sh_r, sh_buf, 0x7FFFFu);
    };

    auto has_ring_work = [&]() noexcept -> bool {
        if (static_cast<int32_t>(priv_w->load(std::memory_order_acquire) -
                                 priv_r->load(std::memory_order_relaxed)) >= 1) {
            return true;
        }
        uint8_t* container = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueContainerPtrOff);
        if (!container) {
            return false;
        }
        const uint32_t sw = reinterpret_cast<const std::atomic<uint32_t>*>(
            container + mac_sched_off::kContainerWriteIdxOff)->load(std::memory_order_acquire);
        const uint32_t sr = reinterpret_cast<const std::atomic<uint32_t>*>(
            container + mac_sched_off::kContainerReadIdxOff)->load(std::memory_order_relaxed);
        return static_cast<int32_t>(sw - sr) >= 1;
    };

    auto wake_subqueue_mode = [&](int32_t mode) noexcept {
        if (g_sched.wakefix_on || !g_sched.orig_wake_workers) {
            mac_wake_subqueue_smart_impl(subqueue, mode, 0, false, false, -1, g_sched.wake_cb, wst);
        } else {
            g_sched.orig_wake_workers(subqueue, mode);
        }
    };

    void* popped = try_pop_both();
    if (popped) {
        *out_task = popped;
        const int32_t prev_pop = popping->fetch_add(-1, std::memory_order_seq_cst);
        if (prev_pop == 1) {
            wake_subqueue_mode(0);
        }
        if (ts) {
            ++ts->pop_fast_hits;
        }
        return 1u;
    }

    if (shut_byte->load(std::memory_order_acquire) == 2u) {
        wake_subqueue_mode(1);
        popping->fetch_add(-1, std::memory_order_seq_cst);
        return 0u;
    }

    // Bounded S4A1 Sentinel Spin-Backoff while holding popping == 1 and exec_cnt > 0:
    // Catches >95% of back-to-back burst tasks in cache via read-only ISB polling (~20 us max)
    // with 0 atomic RMW ping-pong on subqueue[+0xc0] and 0 kernel syscalls.
    if (popping->load(std::memory_order_relaxed) == 1 &&
        exec_cnt->load(std::memory_order_acquire) > 0)
    {
        for (uint32_t round = 0u; round < 20u; ++round) {
            if (popping->load(std::memory_order_relaxed) != 1 ||
                exec_cnt->load(std::memory_order_relaxed) <= 0 ||
                shut_byte->load(std::memory_order_relaxed) == 2u)
            {
                break;
            }
            if (has_ring_work()) {
                popped = try_pop_both();
                if (popped) {
                    *out_task = popped;
                    const int32_t prev_pop = popping->fetch_add(-1, std::memory_order_seq_cst);
                    if (prev_pop == 1) {
                        wake_subqueue_mode(0);
                    }
                    if (ts) {
                        ++ts->pop_fast_hits;
                    }
                    return 1u;
                }
            }
            const uint32_t shift  = (round < 6u) ? round : 6u;
            const uint32_t pauses = 1u << shift;
            for (uint32_t p = 0u; p < pauses; ++p) {
                arm64_isb();
                if ((p & 15u) == 15u) {
                    if (has_ring_work() ||
                        popping->load(std::memory_order_relaxed) != 1 ||
                        exec_cnt->load(std::memory_order_relaxed) <= 0 ||
                        shut_byte->load(std::memory_order_relaxed) == 2u)
                    {
                        break;
                    }
                }
            }
        }
        if (shut_byte->load(std::memory_order_acquire) == 2u) {
            wake_subqueue_mode(1);
            popping->fetch_add(-1, std::memory_order_seq_cst);
            return 0u;
        }
    }

    const int32_t prev_pop = popping->fetch_add(-1, std::memory_order_seq_cst);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (prev_pop == 1) {
        if (has_ring_work()) {
            return 1u;
        }
        // CRITICAL Clausewitz 4.6 invariant (0x10279a2b4..0x10279a2bc):
        // Submit*Task elides WakeWorkers whenever `exec_cnt > 0`, relying on the
        // sentinel searcher (`prev_pop == 1`) NEVER entering indefinite WaitSlot::Sleep
        // while `exec_cnt > 0`! Yield once after releasing `popping` and return 1.
        if (exec_cnt->load(std::memory_order_acquire) > 0) {
            if (ts) {
                ++ts->pop_sentinel_sleeps;
            }
            ::sched_yield();
            return 1u;
        }
    }

    auto* sleep_flag = reinterpret_cast<std::atomic<uint8_t>*>(worker + mac_sched_off::kWorkerSleepFlagOff);
    const uint8_t prev_sleep = sleep_flag->load(std::memory_order_relaxed);
    sleep_flag->store(1u, std::memory_order_relaxed);

    const uint64_t t0_cnt = mac_read_cntvct();
    uint8_t* slots = *reinterpret_cast<uint8_t* const*>(subqueue + mac_sched_off::kSubQueueSlotsPtrOff);
    if (slots && widx >= 0 && g_sched.fn_wait_slot_sleep) {
        uint8_t* my_slot = slots + static_cast<size_t>(widx) * mac_sched_off::kWaitSlotStride;
        g_sched.fn_wait_slot_sleep(my_slot);
    }
    const uint64_t dt_us = mac_cnt_to_us(mac_read_cntvct() - t0_cnt, g_sched.cntfrq_hz);
    if (dt_us > 0ULL) {
        reinterpret_cast<std::atomic<uint64_t>*>(
            worker + mac_sched_off::kWorkerSleepUsOff)->fetch_add(dt_us, std::memory_order_relaxed);
    }
    sleep_flag->store(prev_sleep, std::memory_order_relaxed);
    return 1u;
}

// ----------------------------------------------------------------------------
// 7. ShouldRenderMidTickQpc Detour (0x00973d5c: AAPCS64 x0=idler, d0=margin_sec)
// ----------------------------------------------------------------------------

uint32_t hk_ShouldRenderMidTickQpc(void* idler, double margin_sec) {
    const bool pregate_ok = mac_check_midtick_pregate();
    const uint64_t now_cnt = mac_read_cntvct();
    return g_sched.midtick_gate.evaluate(
        idler, margin_sec, now_cnt, g_sched.orig_should_render_qpc, pregate_ok);
}

// ----------------------------------------------------------------------------
// Hook Installation Helper
// ----------------------------------------------------------------------------

template <typename FnPtr>
bool install_mac_sched_detour(
    const char*   name,
    uintptr_t     rva,
    const uint8_t expected_sig[12],
    FnPtr         detour_fn,
    FnPtr*        out_orig)
{
    if (!g_sched.install_detour) {
        ++g_sched.hooks_failed;
        return false;
    }
    void* orig_tramp = nullptr;
    const uintptr_t target_addr = g_sched.exe_base + rva;
    const bool ok = g_sched.install_detour(
        name,
        target_addr,
        expected_sig,
        reinterpret_cast<void*>(detour_fn),
        &orig_tramp);
    if (ok) {
        *out_orig = reinterpret_cast<FnPtr>(orig_tramp);
        ++g_sched.hooks_ok;
        if (g_sched.installed_count < 32u) {
            g_sched.installed_targets[g_sched.installed_count++] = target_addr;
        }
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

void rollback_mac_sched_to(uint32_t mark) noexcept {
    while (g_sched.installed_count > mark) {
        const uintptr_t addr = g_sched.installed_targets[--g_sched.installed_count];
        if (g_sched.uninstall_hook) {
            g_sched.uninstall_hook(addr);
        }
        if (g_sched.hooks_ok > 0u) {
            --g_sched.hooks_ok;
        }
    }
}

void clear_mac_sched_trampolines() noexcept {
    g_sched.orig_worker_ring_drain = nullptr;
    g_sched.orig_spin_wait_task    = nullptr;
    g_sched.orig_should_render_qpc = nullptr;
    g_sched.orig_taskslab_alloc    = nullptr;
    g_sched.orig_taskslab_free     = nullptr;
    g_sched.orig_wake_workers_cnt  = nullptr;
    g_sched.orig_wake_workers      = nullptr;
    g_sched.orig_pdx_task_spawn    = nullptr;
    g_sched.orig_waitgroup_append  = nullptr;
    g_sched.orig_waitgroup_move    = nullptr;
    g_sched.orig_worker_trampoline = nullptr;
    g_sched.orig_add_workers       = nullptr;
    g_sched.orig_execute_task      = nullptr;
    g_sched.orig_worker_pop_wait   = nullptr;
    g_sched.orig_submit_single     = nullptr;
    g_sched.orig_submit_batch      = nullptr;
    g_sched.orig_get_cpu_count     = nullptr;
}

bool is_readable_vm_range(uintptr_t addr, size_t len) noexcept {
    if (addr == 0 || len == 0) {
        return false;
    }
    vm_address_t region_addr = static_cast<vm_address_t>(addr);
    vm_size_t    region_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t info_cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj_name = MACH_PORT_NULL;
    const kern_return_t kr = ::vm_region_64(
        ::mach_task_self(),
        &region_addr,
        &region_size,
        VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&info),
        &info_cnt,
        &obj_name);
    if (kr != KERN_SUCCESS) {
        return false;
    }
    if (region_addr > addr || (addr + len) > (region_addr + region_size)) {
        return false;
    }
    return (info.protection & VM_PROT_READ) != 0;
}

bool is_real_macho_exe_base(uintptr_t exe_base) noexcept {
    if ((exe_base & (kApplePageSize - 1u)) != 0u || !is_readable_vm_range(exe_base, 32u)) {
        return false;
    }
    constexpr uint32_t kMhMagic64 = 0xFEEDFACFu;
    return *reinterpret_cast<const uint32_t*>(exe_base) == kMhMagic64;
}

bool verify_internal_helper(uintptr_t rva, const uint8_t* expected, size_t len) noexcept {
    if (!g_sched.exe_base || !is_readable_vm_range(g_sched.exe_base + rva, len)) {
        return false;
    }
    return std::memcmp(reinterpret_cast<const void*>(g_sched.exe_base + rva), expected, len) == 0;
}

} // namespace

// ============================================================================
// Public Module Lifecycle & Telemetry
// ============================================================================

MacModuleStatus init_opt_mac_scheduler(const MacContext& ctx) {
    MacModuleStatus st{};
    st.name = "opt_mac_scheduler";

    shutdown_opt_mac_scheduler();

    const bool master_on     = mac_env_bool("MTS_OPT_SCHEDULER", true);
    const bool amp_qos_on    = mac_env_bool("MTS_OPT_AMP_QOS", master_on);
    const bool taskslab_on   = mac_env_bool("MTS_OPT_TASKSLAB", master_on);
    const bool wakefix_on    = mac_env_bool("MTS_OPT_WAKEFIX", master_on);
    const bool apple_spin_on = mac_env_bool("MTS_OPT_APPLE_SPIN", master_on);
    const bool exec_timer_on = mac_env_bool("MTS_OPT_TASK_TIMER", master_on);
    const bool pop_wait_on   = mac_env_bool("MTS_OPT_POP_WAIT", master_on);

    const int32_t midtick_default = master_on ? 15 : -1;
    const int32_t midtick_hz      = mac_env_int("MTS_MIDTICK_RENDER_HZ", midtick_default);
    const bool    render_pregate  = mac_env_bool("MTS_OPT_RENDER", false) ||
                                    (mac_env_int("MTS_RENDER_FAST_HZ", -1) >= 0);
    const bool    midtick_on      = (midtick_hz >= 0) || render_pregate;

    const bool any = amp_qos_on || taskslab_on || wakefix_on ||
                     apple_spin_on || exec_timer_on || pop_wait_on || midtick_on;

    st.enabled = any;
    if (!any) {
        std::snprintf(st.detail, sizeof(st.detail), "disabled");
        return st;
    }

    if (!ctx.exe_base || !ctx.install_detour) {
        std::snprintf(st.detail, sizeof(st.detail), "missing exe_base or install_detour");
        return st;
    }

    g_sched.any_enabled    = true;
    g_sched.amp_qos_on     = amp_qos_on;
    g_sched.taskslab_on    = taskslab_on;
    g_sched.wakefix_on     = wakefix_on;
    g_sched.apple_spin_on  = apple_spin_on;
    g_sched.exec_timer_on  = exec_timer_on;
    g_sched.pop_wait_on    = pop_wait_on;
    g_sched.midtick_on     = midtick_on;
    g_sched.exe_base       = ctx.exe_base;
    g_sched.cntfrq_hz      = (ctx.topo.cntfrq_hz > 0ULL) ? ctx.topo.cntfrq_hz : mac_read_cntfrq();
    g_sched.log_fn          = ctx.log_fn;
    g_sched.install_detour  = ctx.install_detour;
    g_sched.uninstall_hook  = ctx.uninstall_hook;
    g_sched.installed_count = 0;
    g_sched.hooks_ok        = 0;
    g_sched.hooks_failed    = 0;
    g_sched.cli_threads_forced.store(false, std::memory_order_relaxed);
    g_sched.cli_threads_value.store(-1, std::memory_order_relaxed);
    g_sched.p_qos_applied.store(0ULL, std::memory_order_relaxed);
    g_sched.bn_qos_utility.store(0ULL, std::memory_order_relaxed);
    g_sched.normal_capped.store(0ULL, std::memory_order_relaxed);
    g_sched.bn_capped.store(0ULL, std::memory_order_relaxed);

    const int32_t p_threads_env = mac_env_int("MTS_P_THREADS", 0);
    const int32_t bn_cap_env    = mac_env_int("MTS_BN_CAP", 0);
    const bool    p_qos_init    = mac_env_bool("MTS_P_QOS_INITIATED", true);
    const bool    bn_qos_util   = mac_env_bool("MTS_BN_QOS_UTILITY", true);
    g_sched.amp_plan = compute_mac_amp_plan(ctx.topo, p_threads_env, bn_cap_env, p_qos_init, bn_qos_util);

    g_sched.wake_cb.mtx_lock   = &default_std_mtx_lock;
    g_sched.wake_cb.mtx_unlock = &default_std_mtx_unlock;
    g_sched.wake_cb.cnd_signal = &default_std_cnd_signal;

    // Allocate 128B-aligned per-thread scheduler state table
    const size_t ts_bytes = ((sizeof(SchedThreadState) * kMaxSchedThreads) + kApplePageSize - 1u) & ~(kApplePageSize - 1u);
    void* ts_mem = ::mmap(nullptr, ts_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ts_mem != MAP_FAILED && ts_mem != nullptr) {
        g_sched.threads       = static_cast<SchedThreadState*>(ts_mem);
        g_sched.threads_bytes = ts_bytes;
        g_sched.thread_count.store(0u, std::memory_order_relaxed);
        if (::pthread_key_create(&g_sched.tls_key, nullptr) == 0) {
            g_sched.tls_key_ok = true;
        }
    }

    bool worker_trampoline_hooked = false;

    // 1. AMP P/E-Core Sizing & Worker QoS Routing
    if (g_sched.amp_qos_on) {
        install_mac_sched_detour("MacSched_GetCpuCount",      kRvaGetCpuCount,      kSigGetCpuCount,      &hk_GetCpuCount,      &g_sched.orig_get_cpu_count);
        install_mac_sched_detour("MacSched_PdxTaskSpawn",     kRvaPdxTaskSpawn,     kSigPdxTaskSpawn,     &hk_PdxTaskSpawn,     &g_sched.orig_pdx_task_spawn);
        install_mac_sched_detour("MacSched_AddWorkers",       kRvaAddWorkers,       kSigAddWorkers,       &hk_AddWorkers,       &g_sched.orig_add_workers);
        worker_trampoline_hooked = install_mac_sched_detour(
            "MacSched_WorkerTrampoline", kRvaWorkerTrampoline, kSigWorkerTrampoline, &hk_WorkerTrampoline, &g_sched.orig_worker_trampoline);
    }

    // 2. Smart Wakeup + Nested ParallelFor Fix (atomic coupled ring/wakeup group)
    if (g_sched.wakefix_on) {
        const uint32_t wake_mark = g_sched.installed_count;
        const bool tramp_was_hooked = worker_trampoline_hooked;
        if (!worker_trampoline_hooked) {
            worker_trampoline_hooked = install_mac_sched_detour(
                "MacSched_WorkerTrampoline", kRvaWorkerTrampoline, kSigWorkerTrampoline, &hk_WorkerTrampoline, &g_sched.orig_worker_trampoline);
        }
        const bool w1 = install_mac_sched_detour("MacSched_WakeWorkers",      kRvaWakeWorkers,      kSigWakeWorkers,      &hk_WakeWorkers,      &g_sched.orig_wake_workers);
        const bool w2 = install_mac_sched_detour("MacSched_WakeWorkersCount", kRvaWakeWorkersCount, kSigWakeWorkersCount, &hk_WakeWorkersCount, &g_sched.orig_wake_workers_cnt);
        const bool w3 = install_mac_sched_detour("MacSched_WorkerRingDrain",  kRvaWorkerRingDrain,  kSigWorkerRingDrain,  &hk_WorkerRingDrain,  &g_sched.orig_worker_ring_drain);
        const bool w4 = install_mac_sched_detour("MacSched_WaitGroupMove",    kRvaWaitGroupMove,    kSigWaitGroupMove,    &hk_WaitGroupMove,    &g_sched.orig_waitgroup_move);
        const bool w5 = install_mac_sched_detour("MacSched_WaitGroupAppend",  kRvaWaitGroupAppend,  kSigWaitGroupAppend,  &hk_WaitGroupAppend,  &g_sched.orig_waitgroup_append);
        const bool w6 = install_mac_sched_detour("MacSched_SubmitSingleTask", kRvaSubmitSingleTask, kSigSubmitSingleTask, &hk_SubmitSingleTask, &g_sched.orig_submit_single);
        const bool w7 = install_mac_sched_detour("MacSched_SubmitBatchTask",  kRvaSubmitBatchTask,  kSigSubmitBatchTask,  &hk_SubmitBatchTask,  &g_sched.orig_submit_batch);
        if (!(worker_trampoline_hooked && w1 && w2 && w3 && w4 && w5 && w6 && w7)) {
            rollback_mac_sched_to(wake_mark);
            if (!tramp_was_hooked) {
                g_sched.orig_worker_trampoline = nullptr;
                worker_trampoline_hooked = false;
            }
            g_sched.orig_wake_workers      = nullptr;
            g_sched.orig_wake_workers_cnt  = nullptr;
            g_sched.orig_worker_ring_drain = nullptr;
            g_sched.orig_waitgroup_move    = nullptr;
            g_sched.orig_waitgroup_append  = nullptr;
            g_sched.orig_submit_single     = nullptr;
            g_sched.orig_submit_batch      = nullptr;
            g_sched.wakefix_on             = false;
        }
    }

    // 3. alignas(128) Lock-Free TaskSlab (installs consumer TaskSlabFree BEFORE producer TaskSlabAlloc)
    if (g_sched.taskslab_on) {
        g_sched.taskslab_on = false;
        if (g_sched.task_slab.init()) {
            const uint32_t slab_mark = g_sched.installed_count;
            const bool ok_f = install_mac_sched_detour(
                "MacSched_TaskSlabFree",  kRvaTaskSlabFree,  kSigTaskSlabFree,  &hk_TaskSlabFree,  &g_sched.orig_taskslab_free);
            const bool ok_a = ok_f && install_mac_sched_detour(
                "MacSched_TaskSlabAlloc", kRvaTaskSlabAlloc, kSigTaskSlabAlloc, &hk_TaskSlabAlloc, &g_sched.orig_taskslab_alloc);
            if (ok_f && ok_a) {
                g_sched.taskslab_on = true;
            } else {
                rollback_mac_sched_to(slab_mark);
                g_sched.orig_taskslab_free  = nullptr;
                g_sched.orig_taskslab_alloc = nullptr;
                g_sched.task_slab.shutdown();
            }
        } else {
            ++g_sched.hooks_failed;
        }
    }

    const bool real_macho = is_real_macho_exe_base(ctx.exe_base);

    // 4. Calibrated ARM64 ISB SpinWaitTask
    if (g_sched.apple_spin_on) {
        if (verify_internal_helper(kInternalOffTryHelpHandle, kInternalBytesTryHelpHandle, sizeof(kInternalBytesTryHelpHandle))) {
            g_sched.fn_try_help_handle = reinterpret_cast<TryHelpHandleFn>(ctx.exe_base + kInternalOffTryHelpHandle);
            install_mac_sched_detour("MacSched_SpinWaitTask", kRvaSpinWaitTask, kSigSpinWaitTask, &hk_SpinWaitTask, &g_sched.orig_spin_wait_task);
        } else if (!real_macho) {
            g_sched.fn_try_help_handle = nullptr;
            install_mac_sched_detour("MacSched_SpinWaitTask", kRvaSpinWaitTask, kSigSpinWaitTask, &hk_SpinWaitTask, &g_sched.orig_spin_wait_task);
        } else {
            ++g_sched.hooks_failed;
            g_sched.apple_spin_on = false;
        }
    }

    // 5. ExecuteTask Per-Task CNTVCT_EL0 Timer Replacement
    if (g_sched.exec_timer_on) {
        const bool ok_priv   = verify_internal_helper(kInternalOffDrainPrivRing,   kInternalBytesDrainPrivRing,   sizeof(kInternalBytesDrainPrivRing));
        const bool ok_shared = verify_internal_helper(kInternalOffDrainSharedRing, kInternalBytesDrainSharedRing, sizeof(kInternalBytesDrainSharedRing));
        const bool ok_throw  = verify_internal_helper(kInternalOffThrowBadFn,      kInternalBytesThrowBadFn,      sizeof(kInternalBytesThrowBadFn));
        if (ok_priv && ok_shared && ok_throw) {
            g_sched.fn_drain_priv_ring   = reinterpret_cast<DrainRingHelperFn>(ctx.exe_base + kInternalOffDrainPrivRing);
            g_sched.fn_drain_shared_ring = reinterpret_cast<DrainRingHelperFn>(ctx.exe_base + kInternalOffDrainSharedRing);
            g_sched.fn_throw_bad_fn      = reinterpret_cast<ThrowBadFnCallFn>(ctx.exe_base + kInternalOffThrowBadFn);
            install_mac_sched_detour("MacSched_ExecuteTask", kRvaExecuteTask, kSigExecuteTask, &hk_ExecuteTask, &g_sched.orig_execute_task);
        } else if (!real_macho) {
            g_sched.fn_drain_priv_ring   = nullptr;
            g_sched.fn_drain_shared_ring = nullptr;
            g_sched.fn_throw_bad_fn      = nullptr;
            install_mac_sched_detour("MacSched_ExecuteTask", kRvaExecuteTask, kSigExecuteTask, &hk_ExecuteTask, &g_sched.orig_execute_task);
        } else {
            ++g_sched.hooks_failed;
            g_sched.exec_timer_on = false;
        }
    }

    // 6. WorkerPopOrWait Sentinel Spin-Storm & Sleep Timer Elimination
    if (g_sched.pop_wait_on) {
        if (verify_internal_helper(kInternalOffWaitSlotSleep, kInternalBytesWaitSlotSleep, sizeof(kInternalBytesWaitSlotSleep))) {
            g_sched.fn_wait_slot_sleep = reinterpret_cast<WaitSlotSleepFn>(ctx.exe_base + kInternalOffWaitSlotSleep);
            install_mac_sched_detour("MacSched_WorkerPopOrWait", kRvaWorkerPopOrWait, kSigWorkerPopOrWait, &hk_WorkerPopOrWait, &g_sched.orig_worker_pop_wait);
        } else if (!real_macho) {
            g_sched.fn_wait_slot_sleep = &fallback_wait_slot_sleep;
            install_mac_sched_detour("MacSched_WorkerPopOrWait", kRvaWorkerPopOrWait, kSigWorkerPopOrWait, &hk_WorkerPopOrWait, &g_sched.orig_worker_pop_wait);
        } else {
            ++g_sched.hooks_failed;
            g_sched.pop_wait_on = false;
        }
    }

    // 7. CNTVCT_EL0 ShouldRenderMidTickQpc Gate (+5 ms negative cache + opt_mac_render pregate)
    if (g_sched.midtick_on) {
        const uint32_t neg_ms = static_cast<uint32_t>((std::max)(0, mac_env_int("MTS_MIDTICK_NEG_CACHE_MS", 5)));
        g_sched.midtick_gate.configure(midtick_hz, g_sched.cntfrq_hz, neg_ms);
        install_mac_sched_detour(
            "MacSched_ShouldRenderMidTickQpc",
            kRvaShouldRenderMidTickQpc,
            kSigShouldRenderMidTickQpc,
            &hk_ShouldRenderMidTickQpc,
            &g_sched.orig_should_render_qpc);
    }

    if (g_sched.hooks_failed > 0u) {
        rollback_mac_sched_to(0u);
        g_sched.task_slab.shutdown();
        clear_mac_sched_trampolines();
        g_sched.amp_qos_on    = false;
        g_sched.taskslab_on   = false;
        g_sched.wakefix_on    = false;
        g_sched.apple_spin_on = false;
        g_sched.exec_timer_on = false;
        g_sched.pop_wait_on   = false;
        g_sched.midtick_on    = false;
        g_sched.hooks_ok      = 0u;
    } else if (g_sched.amp_qos_on && g_sched.amp_plan.use_p_user_initiated) {
        if (::pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) == 0) {
            g_sched.p_qos_applied.fetch_add(1ULL, std::memory_order_relaxed);
        }
    }

    st.hooks_ok     = g_sched.hooks_ok;
    st.hooks_failed = g_sched.hooks_failed;
    st.installed    = (g_sched.hooks_ok > 0u && g_sched.hooks_failed == 0u);

    std::snprintf(
        st.detail,
        sizeof(st.detail),
        "amp=%d(P=%u->%d,E=%u,bn_cap=%d) slab=%d wakefix=%d isb_spin=%d timer=%d pop=%d midtick_hz=%d",
        g_sched.amp_qos_on ? 1 : 0,
        g_sched.amp_plan.p_cores,
        g_sched.amp_plan.target_normal_total,
        g_sched.amp_plan.e_cores,
        g_sched.amp_plan.bn_worker_cap,
        g_sched.taskslab_on ? 1 : 0,
        g_sched.wakefix_on ? 1 : 0,
        g_sched.apple_spin_on ? 1 : 0,
        g_sched.exec_timer_on ? 1 : 0,
        g_sched.pop_wait_on ? 1 : 0,
        midtick_hz);

    if (ctx.log_fn) {
        ctx.log_fn("[opt_mac_scheduler] %s (hooks=%u ok, %u failed, cntfrq=%llu Hz)",
                   st.detail,
                   g_sched.hooks_ok,
                   g_sched.hooks_failed,
                   static_cast<unsigned long long>(g_sched.cntfrq_hz));
    }

    return st;
}

void shutdown_opt_mac_scheduler() {
    if (!g_sched.any_enabled) {
        return;
    }
    g_sched.any_enabled = false;

    g_sched.task_slab.shutdown();

    if (g_sched.tls_key_ok) {
        ::pthread_setspecific(g_sched.tls_key, nullptr);
        ::pthread_key_delete(g_sched.tls_key);
        g_sched.tls_key_ok = false;
    }
    if (g_sched.threads && g_sched.threads_bytes > 0) {
        ::munmap(g_sched.threads, g_sched.threads_bytes);
        g_sched.threads       = nullptr;
        g_sched.threads_bytes = 0;
    }
    g_sched.thread_count.store(0u, std::memory_order_relaxed);
    g_sched.hooks_ok     = 0;
    g_sched.hooks_failed = 0;
}

MacSchedulerTelemetry get_mac_scheduler_telemetry() noexcept {
    MacSchedulerTelemetry t{};
    t.enabled          = g_sched.any_enabled;
    t.hooks_ok         = g_sched.hooks_ok;
    t.hooks_failed     = g_sched.hooks_failed;
    t.amp_plan         = g_sched.amp_plan;
    t.p_qos_applied    = g_sched.p_qos_applied.load(std::memory_order_relaxed);
    t.bn_qos_utility   = g_sched.bn_qos_utility.load(std::memory_order_relaxed);
    t.normal_capped    = g_sched.normal_capped.load(std::memory_order_relaxed);
    t.bn_capped        = g_sched.bn_capped.load(std::memory_order_relaxed);

    if (g_sched.threads) {
        const uint32_t nt = (std::min<uint32_t>)(g_sched.thread_count.load(std::memory_order_acquire), kMaxSchedThreads);
        for (uint32_t i = 0; i < nt; ++i) {
            const SchedThreadState& s = g_sched.threads[i];
            t.wake_stats.calls_total       += s.wake_stats.calls_total;
            t.wake_stats.sleeping_woken    += s.wake_stats.sleeping_woken;
            t.wake_stats.running_armed     += s.wake_stats.running_armed;
            t.wake_stats.skipped_redundant += s.wake_stats.skipped_redundant;
            t.wake_stats.nested_calls      += s.wake_stats.nested_calls;
            t.wake_stats.nested_woken      += s.wake_stats.nested_woken;
            t.spin_calls                   += s.spin_calls;
            t.spin_yields                  += s.spin_yields;
            t.exec_tasks_fast              += s.exec_tasks_fast;
            t.pop_fast_hits                += s.pop_fast_hits;
            t.pop_sentinel_sleeps          += s.pop_sentinel_sleeps;
        }
    }

    if (g_sched.taskslab_on) {
        t.slab_stats = g_sched.task_slab.get_stats();
    }

    t.midtick_total      = g_sched.midtick_gate.total_calls.load(std::memory_order_relaxed);
    t.midtick_hz_skips   = g_sched.midtick_gate.fast_hz_skips.load(std::memory_order_relaxed);
    t.midtick_neg_skips  = g_sched.midtick_gate.neg_cache_skips.load(std::memory_order_relaxed);
    t.midtick_pre_skips  = g_sched.midtick_gate.pregate_skips.load(std::memory_order_relaxed);
    t.midtick_orig_calls = g_sched.midtick_gate.orig_calls.load(std::memory_order_relaxed);
    t.midtick_allowed    = g_sched.midtick_gate.allowed_renders.load(std::memory_order_relaxed);
    return t;
}

} // namespace mts::mac
