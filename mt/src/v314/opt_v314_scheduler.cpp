#include "opt_v314_scheduler.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace mts::v314 {

// ============================================================================
// Verified Byte Signatures & In-Place TTAS Patches
// Stellaris Circinus v3.14.1592653 (b9c5), TimeDateStamp 0x67e6baf7
// ============================================================================
namespace {

// 14 verified 12-byte function prologues (all in .pdata, >=5B stolen, 0 short br/ret)
constexpr uint8_t kSigSubmitBatchTask[12]      = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89 };
constexpr uint8_t kSigSubmitSingleTask[12]     = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x4c, 0x89, 0x4c, 0x24, 0x20, 0x55, 0x56 };
constexpr uint8_t kSigTryStealTask[12]         = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55 };
constexpr uint8_t kSigWorkerLoop[12]           = { 0x48, 0x89, 0x5c, 0x24, 0x20, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41 };
constexpr uint8_t kSigAllocCTask[12]           = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89 };
constexpr uint8_t kSigReleaseCTask[12]         = { 0x48, 0x89, 0x5c, 0x24, 0x18, 0x57, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8b };
constexpr uint8_t kSigGetCpuCount[12]          = { 0x48, 0x83, 0xec, 0x58, 0x48, 0x8d, 0x4c, 0x24, 0x20, 0xff, 0x15, 0x69 };
constexpr uint8_t kSigPdxTaskInit[12]          = { 0x48, 0x83, 0xec, 0x28, 0xe8, 0xf7, 0x07, 0x4e, 0x00, 0x85, 0xc0, 0x75 };
constexpr uint8_t kSigAddWorkers[12]           = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55 };
constexpr uint8_t kSigWorkerTrampoline[12]     = { 0x48, 0x83, 0xec, 0x28, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x33, 0xc0, 0x48 };
constexpr uint8_t kSigSetThreadPriorityPdx[12] = { 0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x85, 0xc9, 0x75, 0x05, 0x8d, 0x59 };
constexpr uint8_t kSigWaitGroupWait[12]        = { 0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x8b, 0x01, 0x48, 0x8b, 0xd9, 0x85 };
constexpr uint8_t kSigShouldRenderMidTick[12]  = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48 };
constexpr uint8_t kSigMidTickRender[12]        = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89 };

// 7 verified zero-overflow in-place TTAS CRWSpinLock writer patches:
// Replaces naive TAS `xor eax,eax; lock cmpxchg [lock+4], reg; je; pause; jmp` RFO storms
// with read-only Shared-MESI TTAS `cmp dword ptr [lock+4], 0` spin loops.

// 1) CCountry CRWSpinLock writer #1 @ 0x0016c338 (24B, lock+4 at [r8+4], preserves 0x0016c340 at +8):
constexpr uint8_t kExpTtasCountryRw1[24] = {
    0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0xc0, 0xf0, 0x45, 0x0f, 0xb1, 0x60, 0x04, 0x74, 0x06, 0xf3, 0x90, 0xeb, 0xf2,
    0x66, 0x90
};
constexpr uint8_t kPatTtasCountryRw1[24] = {
    0x41, 0x83, 0x78, 0x04, 0x00,       // +0:  cmp dword ptr [r8+4], 0
    0x75, 0x0b,                         // +5:  jne +11 (-> +18: pause)
    0x90,                               // +7:  nop
    0x33, 0xc0,                         // +8:  xor eax, eax (0x0016c340 loop target preserved!)
    0xf0, 0x45, 0x0f, 0xb1, 0x60, 0x04, // +10: lock cmpxchg dword ptr [r8+4], r12d
    0x74, 0x06,                         // +16: je +6 (-> +24: reader_wait)
    0xf3, 0x90,                         // +18: pause
    0xf3, 0x90,                         // +20: pause
    0xeb, 0xe8                          // +22: jmp -24 (-> +0: cmp [r8+4], 0)
};

// 2) CCountry CRWSpinLock writer #2 @ 0x00bab3a8 (24B, lock+4 at [r8+4], preserves 0x00bab3b0 at +8):
constexpr uint8_t kExpTtasCountryRw2[24] = {
    0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0xc0, 0xf0, 0x45, 0x0f, 0xb1, 0x50, 0x04, 0x74, 0x06, 0xf3, 0x90, 0xeb, 0xf2,
    0x66, 0x90
};
constexpr uint8_t kPatTtasCountryRw2[24] = {
    0x41, 0x83, 0x78, 0x04, 0x00,       // +0:  cmp dword ptr [r8+4], 0
    0x75, 0x0b,                         // +5:  jne +11 (-> +18: pause)
    0x90,                               // +7:  nop
    0x33, 0xc0,                         // +8:  xor eax, eax (0x00bab3b0 loop target preserved!)
    0xf0, 0x45, 0x0f, 0xb1, 0x50, 0x04, // +10: lock cmpxchg dword ptr [r8+4], r10d
    0x74, 0x06,                         // +16: je +6 (-> +24: reader_wait)
    0xf3, 0x90,                         // +18: pause
    0xf3, 0x90,                         // +20: pause
    0xeb, 0xe8                          // +22: jmp -24 (-> +0: cmp [r8+4], 0)
};

// 3..6) CEconomics CRWSpinLock writers #1..#4 @ 0x0057a72d, 0x0057ab3d, 0x0057af4d, 0x0057b35d (19B each, [rbx+4]):
constexpr uint8_t kExpTtasEconRw[19] = {
    0x0f, 0x1f, 0x00,
    0x33, 0xc0, 0xf0, 0x0f, 0xb1, 0x4b, 0x04, 0x74, 0x07, 0xf3, 0x90, 0xeb, 0xf3,
    0x0f, 0x1f, 0x00
};
constexpr uint8_t kPatTtasEconRw[19] = {
    0x33, 0xc0,                         // +0:  xor eax, eax
    0xf0, 0x0f, 0xb1, 0x4b, 0x04,       // +2:  lock cmpxchg dword ptr [rbx+4], ecx
    0x74, 0x0a,                         // +7:  je +10 (-> +19: reader_wait)
    0xf3, 0x90,                         // +9:  pause
    0x83, 0x7b, 0x04, 0x00,             // +11: cmp dword ptr [rbx+4], 0
    0x75, 0xf8,                         // +15: jne -8 (-> +9: pause)
    0xeb, 0xed                          // +17: jmp -19 (-> +0: xor eax, eax)
};

// 7) CTextureHandler global CRWSpinLock writer @ 0x018e2da4 (29B, RIP-relative -> 0x02be3674):
constexpr uint8_t kExpTtasTexRw[29] = {
    0x0f, 0x1f, 0x40, 0x00,
    0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0xc0, 0xf0, 0x44, 0x0f, 0xb1, 0x35, 0xb9, 0x08, 0x30, 0x01,
    0x74, 0x04, 0xf3, 0x90, 0xeb, 0xef
};
constexpr uint8_t kPatTtasTexRw[29] = {
    0x33, 0xc0,                                                 // +0:  xor eax, eax
    0xf0, 0x44, 0x0f, 0xb1, 0x35, 0xc5, 0x08, 0x30, 0x01,       // +2:  lock cmpxchg [0x02be3674], r14d
    0x74, 0x10,                                                 // +11: je +16 (-> +29: 0x018e2dc1)
    0xf3, 0x90,                                                 // +13: pause
    0xf3, 0x90,                                                 // +15: pause
    0x83, 0x3d, 0xb8, 0x08, 0x30, 0x01, 0x00,                   // +17: cmp dword ptr [0x02be3674], 0
    0x75, 0xf3,                                                 // +24: jne -13 (-> +13: pause)
    0xeb, 0xe4,                                                 // +26: jmp -28 (-> +0: xor eax, eax)
    0x90                                                        // +28: nop
};

constexpr SchedHookVerifyEntry kVerifyTable[] = {
    { "SubmitBatchTask",      sched_rva::kSubmitBatchTask,      kSigSubmitBatchTask,      sizeof(kSigSubmitBatchTask),      false },
    { "SubmitSingleTask",     sched_rva::kSubmitSingleTask,     kSigSubmitSingleTask,     sizeof(kSigSubmitSingleTask),     false },
    { "TryStealTask",         sched_rva::kTryStealTask,         kSigTryStealTask,         sizeof(kSigTryStealTask),         false },
    { "WorkerLoop",           sched_rva::kWorkerLoop,           kSigWorkerLoop,           sizeof(kSigWorkerLoop),           false },
    { "AllocCTask",           sched_rva::kAllocCTask,           kSigAllocCTask,           sizeof(kSigAllocCTask),           false },
    { "ReleaseCTask",         sched_rva::kReleaseCTask,         kSigReleaseCTask,         sizeof(kSigReleaseCTask),         false },
    { "GetCpuCount",          sched_rva::kGetCpuCount,          kSigGetCpuCount,          sizeof(kSigGetCpuCount),          false },
    { "PdxTaskInit",          sched_rva::kPdxTaskInit,          kSigPdxTaskInit,          sizeof(kSigPdxTaskInit),          false },
    { "AddWorkers",           sched_rva::kAddWorkers,           kSigAddWorkers,           sizeof(kSigAddWorkers),           false },
    { "WorkerTrampoline",     sched_rva::kWorkerTrampoline,     kSigWorkerTrampoline,     sizeof(kSigWorkerTrampoline),     false },
    { "SetThreadPriorityPdx", sched_rva::kSetThreadPriorityPdx, kSigSetThreadPriorityPdx, sizeof(kSigSetThreadPriorityPdx), false },
    { "WaitGroupWait",        sched_rva::kWaitGroupWait,        kSigWaitGroupWait,        sizeof(kSigWaitGroupWait),        false },
    { "ShouldRenderMidTick",  sched_rva::kShouldRenderMidTick,  kSigShouldRenderMidTick,  sizeof(kSigShouldRenderMidTick),  false },
    { "MidTickRender",        sched_rva::kMidTickRender,        kSigMidTickRender,        sizeof(kSigMidTickRender),        false },
    { "TTAS_CountryRwLock1",  sched_rva::kTtasCountryRwLock1,   kExpTtasCountryRw1,       sizeof(kExpTtasCountryRw1),       true  },
    { "TTAS_CountryRwLock2",  sched_rva::kTtasCountryRwLock2,   kExpTtasCountryRw2,       sizeof(kExpTtasCountryRw2),       true  },
    { "TTAS_EconRwLock1",     sched_rva::kTtasEconRwLock1,      kExpTtasEconRw,           sizeof(kExpTtasEconRw),           true  },
    { "TTAS_EconRwLock2",     sched_rva::kTtasEconRwLock2,      kExpTtasEconRw,           sizeof(kExpTtasEconRw),           true  },
    { "TTAS_EconRwLock3",     sched_rva::kTtasEconRwLock3,      kExpTtasEconRw,           sizeof(kExpTtasEconRw),           true  },
    { "TTAS_EconRwLock4",     sched_rva::kTtasEconRwLock4,      kExpTtasEconRw,           sizeof(kExpTtasEconRw),           true  },
    { "TTAS_TexRwLock",       sched_rva::kTtasTexRwLock,        kExpTtasTexRw,            sizeof(kExpTtasTexRw),            true  },
};

constexpr TtasPatchDescriptor kTtasPatchDescriptors[] = {
    { "TTAS_CountryRwLock1", sched_rva::kTtasCountryRwLock1, kExpTtasCountryRw1, kPatTtasCountryRw1, sizeof(kPatTtasCountryRw1) },
    { "TTAS_CountryRwLock2", sched_rva::kTtasCountryRwLock2, kExpTtasCountryRw2, kPatTtasCountryRw2, sizeof(kPatTtasCountryRw2) },
    { "TTAS_EconRwLock1",    sched_rva::kTtasEconRwLock1,    kExpTtasEconRw,     kPatTtasEconRw,     sizeof(kPatTtasEconRw)     },
    { "TTAS_EconRwLock2",    sched_rva::kTtasEconRwLock2,    kExpTtasEconRw,     kPatTtasEconRw,     sizeof(kPatTtasEconRw)     },
    { "TTAS_EconRwLock3",    sched_rva::kTtasEconRwLock3,    kExpTtasEconRw,     kPatTtasEconRw,     sizeof(kPatTtasEconRw)     },
    { "TTAS_EconRwLock4",    sched_rva::kTtasEconRwLock4,    kExpTtasEconRw,     kPatTtasEconRw,     sizeof(kPatTtasEconRw)     },
    { "TTAS_TexRwLock",      sched_rva::kTtasTexRwLock,      kExpTtasTexRw,      kPatTtasTexRw,      sizeof(kPatTtasTexRw)      },
};

// Fast TEB TLS verification helper (zero GetLastError clobber)
constexpr size_t kTebTlsSlotsOffset = 0x1480u;

static bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x5A5A98761234A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline int64_t read_qpc_i64() noexcept {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

static inline uint32_t popcnt64_u32(uint64_t v) noexcept {
    uint32_t n = 0;
    while (v != 0) {
        v &= (v - 1ULL);
        ++n;
    }
    return n;
}

} // namespace

// ============================================================================
// LockFreeCTaskRecycler Implementation
// ============================================================================

bool LockFreeCTaskRecycler::init(DestroyFn destroy_fn, void* destroy_ctx) {
    if (initialized_) {
        return true;
    }

    void* node_mem = VirtualAlloc(nullptr, sizeof(BatchNode) * kMaxGlobalBatches,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!node_mem) {
        return false;
    }

    void* thread_mem = VirtualAlloc(nullptr, sizeof(ThreadCache) * kMaxThreads,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!thread_mem) {
        VirtualFree(node_mem, 0, MEM_RELEASE);
        return false;
    }

    DWORD idx = TlsAlloc();
    if (idx == TLS_OUT_OF_INDEXES) {
        VirtualFree(thread_mem, 0, MEM_RELEASE);
        VirtualFree(node_mem, 0, MEM_RELEASE);
        return false;
    }

    InitializeSListHead(&free_batch_nodes_);
    InitializeSListHead(&full_batches_);

    nodes_mem_ = static_cast<BatchNode*>(node_mem);
    for (uint32_t i = 0; i < kMaxGlobalBatches; ++i) {
        nodes_mem_[i].count = 0;
        InterlockedPushEntrySList(&free_batch_nodes_, &nodes_mem_[i].slist_entry);
    }

    threads_      = static_cast<ThreadCache*>(thread_mem);
    tls_idx_      = idx;
    fast_teb_tls_ = probe_fast_teb_tls(idx);
    destroy_fn_   = destroy_fn;
    destroy_ctx_  = destroy_ctx;
    thread_count_ = 0;
    pop_misses_   = 0;
    initialized_  = true;
    return true;
}

void LockFreeCTaskRecycler::shutdown(bool process_terminating) {
    if (!initialized_) {
        return;
    }
    initialized_ = false;
    if (!process_terminating) {
        if (destroy_fn_) {
            const uint32_t nt = (std::min<uint32_t>)(
                static_cast<uint32_t>(InterlockedCompareExchange(&thread_count_, 0, 0)),
                kMaxThreads);
            for (uint32_t t = 0; t < nt; ++t) {
                ThreadCache& tc = threads_[t];
                for (uint32_t i = 0; i < tc.count; ++i) {
                    if (tc.slots[i]) {
                        destroy_fn_(tc.slots[i], destroy_ctx_);
                        tc.slots[i] = nullptr;
                    }
                }
                tc.count = 0;
            }
            for (;;) {
                PSLIST_ENTRY e = InterlockedPopEntrySList(&full_batches_);
                if (!e) {
                    break;
                }
                auto* bn = reinterpret_cast<BatchNode*>(e);
                for (uint32_t i = 0; i < bn->count; ++i) {
                    if (bn->items[i]) {
                        destroy_fn_(bn->items[i], destroy_ctx_);
                        bn->items[i] = nullptr;
                    }
                }
            }
        }
        if (tls_idx_ != TLS_OUT_OF_INDEXES) {
            TlsFree(tls_idx_);
            tls_idx_ = TLS_OUT_OF_INDEXES;
        }
        if (threads_) {
            VirtualFree(threads_, 0, MEM_RELEASE);
            threads_ = nullptr;
        }
        if (nodes_mem_) {
            VirtualFree(nodes_mem_, 0, MEM_RELEASE);
            nodes_mem_ = nullptr;
        }
    }
}

LockFreeCTaskRecycler::ThreadCache* LockFreeCTaskRecycler::get_thread_cache() noexcept {
    if (fast_teb_tls_) {
        auto* tc = reinterpret_cast<ThreadCache*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + tls_idx_ * 8u)));
        if (tc) {
            return tc;
        }
    } else if (tls_idx_ != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        auto* tc = static_cast<ThreadCache*>(TlsGetValue(tls_idx_));
        SetLastError(gle);
        if (tc) {
            return tc;
        }
    } else {
        return nullptr;
    }

    const DWORD gle = GetLastError();
    const LONG slot = InterlockedIncrement(&thread_count_) - 1;
    if (slot < 0 || static_cast<uint32_t>(slot) >= kMaxThreads) {
        SetLastError(gle);
        return nullptr;
    }
    ThreadCache* tc = &threads_[slot];
    TlsSetValue(tls_idx_, tc);
    SetLastError(gle);
    return tc;
}

void* LockFreeCTaskRecycler::try_pop() noexcept {
    if (!initialized_) {
        return nullptr;
    }
    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        return nullptr;
    }
    if (tc->count > 0u) {
        void* obj = tc->slots[--tc->count];
        ++tc->pop_hits;
        return obj;
    }

    PSLIST_ENTRY e = InterlockedPopEntrySList(&full_batches_);
    if (!e) {
        return nullptr;
    }
    auto* bn = reinterpret_cast<BatchNode*>(e);
    const uint32_t n = bn->count;
    void* result = nullptr;
    if (n > 0u) {
        const uint32_t copy_n = n - 1u;
        result = bn->items[copy_n];
        for (uint32_t i = 0; i < copy_n; ++i) {
            tc->slots[i] = bn->items[i];
        }
        tc->count = copy_n;
    }
    bn->count = 0;
    InterlockedPushEntrySList(&free_batch_nodes_, &bn->slist_entry);
    ++tc->batch_pops;
    if (result) {
        ++tc->pop_hits;
    }
    return result;
}

void LockFreeCTaskRecycler::recycle(void* obj) noexcept {
    if (!obj) {
        return;
    }
    if (!initialized_) {
        if (destroy_fn_) {
            destroy_fn_(obj, destroy_ctx_);
        }
        return;
    }

    ThreadCache* tc = get_thread_cache();
    if (!tc) {
        if (destroy_fn_) {
            destroy_fn_(obj, destroy_ctx_);
        }
        return;
    }

    if (tc->count < kLocalCap) {
        tc->slots[tc->count++] = obj;
        ++tc->push_recycled;
        return;
    }

    // Flush half (kBatchSize = 32) to global lock-free SLIST
    PSLIST_ENTRY node_entry = InterlockedPopEntrySList(&free_batch_nodes_);
    if (node_entry) {
        auto* bn = reinterpret_cast<BatchNode*>(node_entry);
        const uint32_t base = tc->count - kBatchSize;
        for (uint32_t i = 0; i < kBatchSize; ++i) {
            bn->items[i] = tc->slots[base + i];
        }
        bn->count = kBatchSize;
        tc->count = base;
        InterlockedPushEntrySList(&full_batches_, &bn->slist_entry);
        ++tc->batch_pushes;

        tc->slots[tc->count++] = obj;
        ++tc->push_recycled;
        return;
    }

    // Global 4,096-object cache is completely full: destroy excess object outside any lock
    ++tc->push_overflow;
    if (destroy_fn_) {
        destroy_fn_(obj, destroy_ctx_);
    }
}

void LockFreeCTaskRecycler::record_miss() noexcept {
    InterlockedIncrement64(&pop_misses_);
}

LockFreeCTaskRecycler::Stats LockFreeCTaskRecycler::get_stats() const noexcept {
    Stats st{};
    if (!threads_) {
        return st;
    }
    const uint32_t nt = (std::min<uint32_t>)(
        static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&thread_count_), 0, 0)),
        kMaxThreads);
    for (uint32_t i = 0; i < nt; ++i) {
        st.pop_hits      += threads_[i].pop_hits;
        st.push_recycled += threads_[i].push_recycled;
        st.push_overflow += threads_[i].push_overflow;
        st.batch_pops    += threads_[i].batch_pops;
        st.batch_pushes  += threads_[i].batch_pushes;
    }
    st.pop_misses = static_cast<uint64_t>(
        InterlockedCompareExchange64(const_cast<volatile LONG64*>(&pop_misses_), 0, 0));
    return st;
}

// ============================================================================
// LockFreeMpmcTaskRing Implementation (Vyukov Sequence-Cell Bounded MPMC)
// ============================================================================

bool LockFreeMpmcTaskRing::init(size_t capacity_pow2) {
    if (initialized_) {
        return true;
    }
    if (capacity_pow2 < 16u || (capacity_pow2 & (capacity_pow2 - 1u)) != 0u) {
        return false;
    }

    void* mem = VirtualAlloc(nullptr, sizeof(Cell) * capacity_pow2,
                             MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        return false;
    }

    cells_ = static_cast<Cell*>(mem);
    for (size_t i = 0; i < capacity_pow2; ++i) {
        cells_[i].seq  = static_cast<LONG64>(i);
        cells_[i].data = nullptr;
    }
    capacity_    = capacity_pow2;
    mask_        = capacity_pow2 - 1u;
    enqueue_pos_ = 0;
    dequeue_pos_ = 0;
    initialized_ = true;
    return true;
}

void LockFreeMpmcTaskRing::shutdown(bool process_terminating) {
    if (!initialized_) {
        return;
    }
    initialized_ = false;
    if (!process_terminating && cells_) {
        VirtualFree(cells_, 0, MEM_RELEASE);
        cells_ = nullptr;
    }
}

bool LockFreeMpmcTaskRing::try_push(void* item) noexcept {
    if (!initialized_ || !cells_) {
        return false;
    }
    Cell* cell = nullptr;
    LONG64 pos = enqueue_pos_;
    for (;;) {
        cell = &cells_[static_cast<size_t>(pos) & mask_];
        const LONG64 seq = cell->seq;
        const int64_t dif = static_cast<int64_t>(seq) - static_cast<int64_t>(pos);
        if (dif == 0) {
            const LONG64 prev = InterlockedCompareExchange64(&enqueue_pos_, pos + 1, pos);
            if (prev == pos) {
                break;
            }
            pos = prev;
        } else if (dif < 0) {
            return false; // ring full
        } else {
            pos = enqueue_pos_;
        }
        _mm_pause();
    }
    cell->data = item;
    _ReadWriteBarrier();
    cell->seq = pos + 1;
    return true;
}

bool LockFreeMpmcTaskRing::try_pop(void** out_item) noexcept {
    if (!initialized_ || !cells_ || !out_item) {
        return false;
    }
    Cell* cell = nullptr;
    LONG64 pos = dequeue_pos_;
    for (;;) {
        cell = &cells_[static_cast<size_t>(pos) & mask_];
        const LONG64 seq = cell->seq;
        const int64_t dif = static_cast<int64_t>(seq) - static_cast<int64_t>(pos + 1);
        if (dif == 0) {
            const LONG64 prev = InterlockedCompareExchange64(&dequeue_pos_, pos + 1, pos);
            if (prev == pos) {
                break;
            }
            pos = prev;
        } else if (dif < 0) {
            return false; // ring empty
        } else {
            pos = dequeue_pos_;
        }
        _mm_pause();
    }
    *out_item = cell->data;
    cell->data = nullptr;
    _ReadWriteBarrier();
    cell->seq = pos + static_cast<LONG64>(capacity_);
    return true;
}

int64_t LockFreeMpmcTaskRing::approx_pending() const noexcept {
    if (!initialized_) {
        return 0;
    }
    const int64_t enq = static_cast<int64_t>(enqueue_pos_);
    const int64_t deq = static_cast<int64_t>(dequeue_pos_);
    const int64_t d   = enq - deq;
    return (d > 0) ? d : 0;
}

// ============================================================================
// Zen-Calibrated WaitGroup SpinWait Core
// ============================================================================

uint64_t zen_spin_wait_zero(
    volatile int32_t* rem_ptr,
    uint32_t          max_outer_iters,
    uint32_t          pause_cap) noexcept
{
    if (!rem_ptr || *rem_ptr <= 0) {
        return 0;
    }

    uint32_t pause_count = 1u;
    for (uint32_t iter = 0; iter < max_outer_iters; ++iter) {
        if (*rem_ptr <= 0) {
            return 0;
        }
        if (pause_count < pause_cap) {
            const uint32_t shifted = (iter < 15u) ? (1u << (iter + 1u)) : pause_cap;
            pause_count = (shifted < pause_cap) ? shifted : pause_cap;
        }
        for (uint32_t p = 0; p < pause_count; ++p) {
            _mm_pause();
            if ((p & 7u) == 7u) {
                if (*rem_ptr <= 0) {
                    return 0;
                }
            }
        }
    }

    uint64_t yields = 0;
    for (;;) {
        if (*rem_ptr <= 0) {
            return yields;
        }
        SwitchToThread();
        ++yields;
        for (uint32_t p = 0; p < 32u; ++p) {
            _mm_pause();
            if ((p & 3u) == 3u) {
                if (*rem_ptr <= 0) {
                    return yields;
                }
            }
        }
    }
}

// ============================================================================
// MidTickRenderGate Core
// ============================================================================

void MidTickRenderGate::configure(int32_t hz, int64_t freq) noexcept {
    target_hz        = hz;
    qpc_freq         = (freq > 0) ? freq : 1;
    min_interval_qpc = (hz > 0) ? (qpc_freq / static_cast<int64_t>(hz)) : 0;
    last_allowed_qpc = 0;
    allowed_count    = 0;
    throttled_count  = 0;
    render_qpc_total = 0;
}

bool MidTickRenderGate::should_allow_peek(int64_t now_qpc) const noexcept {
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

bool MidTickRenderGate::try_acquire(int64_t now_qpc) noexcept {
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

// ============================================================================
// AMD 3D V-Cache Topology Planner for v3.14 Dual-Pool Layout
// ============================================================================

AffinityPlanV314 compute_v314_affinity_plan(
    bool     affinity_on,
    int32_t  smt_threads,
    int32_t  belownormal_env,
    bool     is_asymmetric_vcache,
    uint64_t vcache_ccd_mask,
    uint64_t other_ccd_mask) noexcept
{
    AffinityPlanV314 plan{};
    plan.vcache_lp_count = popcnt64_u32(vcache_ccd_mask);
    plan.other_lp_count  = popcnt64_u32(other_ccd_mask);

    if (smt_threads > 0) {
        int32_t clamped = smt_threads;
        if (clamped < 4)  clamped = 4;
        if (clamped > 60) clamped = 60;
        plan.effective_cpu_count = clamped;
        plan.short_pool_cap      = (std::max<int32_t>)(2, clamped - 1);
    }

    if (smt_threads > 0 || affinity_on) {
        if (belownormal_env > 0) {
            plan.long_pool_cap = (std::max<int32_t>)(2, belownormal_env);
        } else if (affinity_on && plan.other_lp_count > 0u) {
            plan.long_pool_cap = (std::max<int32_t>)(2, static_cast<int32_t>(plan.other_lp_count / 2u));
        } else {
            // Single-CCD X3D: cap background LongTaskPool to <= 4 instead of 15..31
            plan.long_pool_cap = 4;
        }
    }

    if (affinity_on) {
        if (is_asymmetric_vcache && plan.vcache_lp_count > 0u && plan.other_lp_count > 0u) {
            // Asymmetric 3D V-Cache Dual-CCD (7950X3D/9950X3D):
            // Reserve 1 logical processor on CCD0 for Main Thread; primary active workers fill CCD0,
            // while any excess ShortTask workers + all LongTask workers overflow to CCD1 @ BELOW_NORMAL.
            plan.short_vcache_workers = (plan.vcache_lp_count > 1u) ? (plan.vcache_lp_count - 1u) : 1u;
            plan.demote_excess_short  = true;
            plan.long_worker_win_prio = THREAD_PRIORITY_BELOW_NORMAL;
            plan.pin_primary_short    = true;
        } else if (!is_asymmetric_vcache && plan.other_lp_count > 0u) {
            // Symmetric Dual-CCD non-X3D (5900X/7900X/9900X/9950X):
            // Do NOT restrict ShortTask workers to CCD0's vcache_lp_count - 1; allow both CCDs
            // and keep LongTask at BELOW_NORMAL (not LOWEST) so async border/mesh tasks never starve CInGameIdler.
            plan.short_vcache_workers = 0xFFFFFFFFu;
            plan.demote_excess_short  = false;
            plan.long_worker_win_prio = THREAD_PRIORITY_BELOW_NORMAL;
            plan.pin_primary_short    = false;
        } else {
            plan.short_vcache_workers = 0xFFFFFFFFu;
            plan.demote_excess_short  = false;
            plan.long_worker_win_prio = THREAD_PRIORITY_LOWEST;
            plan.pin_primary_short    = (vcache_ccd_mask != 0);
        }
    }
    plan.primary_mask = vcache_ccd_mask;
    plan.offload_mask = other_ccd_mask;

    return plan;
}

AffinityPlanV314 compute_v314_topology_plan(
    const CpuTopologyInfo& topo,
    bool                   affinity_on,
    bool                   smt_requested,
    int32_t                raw_smt_threads,
    int32_t                belownormal_env,
    int32_t                zen_spin_mode,
    bool                   symmetric_ccd_pin,
    bool                   belownormal_lowest) noexcept
{
    const SchedulerTopologyPlan sp = compute_scheduler_topology_plan(
        topo,
        affinity_on,
        smt_requested,
        raw_smt_threads,
        belownormal_env,
        zen_spin_mode,
        symmetric_ccd_pin,
        belownormal_lowest);

    AffinityPlanV314 plan{};
    plan.is_hybrid_pe         = sp.is_hybrid_pe;
    plan.primary_mask         = sp.primary_core_mask;
    plan.offload_mask         = sp.offload_core_mask;
    plan.vcache_lp_count      = popcnt64_u32(sp.primary_core_mask);
    plan.other_lp_count       = popcnt64_u32(sp.offload_core_mask);
    plan.smt_is_auto          = sp.smt_is_auto;
    plan.effective_cpu_count  = sp.effective_smt_threads;
    plan.short_pool_cap       = (sp.effective_smt_threads > 0)
                                    ? (std::max<int32_t>)(2, sp.effective_smt_threads - 1)
                                    : 0;
    plan.long_pool_cap        = sp.bn_total_cap;
    plan.pin_primary_short    = sp.pin_normal_to_primary;
    plan.short_vcache_workers = sp.normal_primary_worker_cap;
    plan.demote_excess_short  = sp.demote_excess_short_v314;
    plan.long_worker_win_prio = affinity_on
                                    ? (sp.bn_use_lowest_prio ? THREAD_PRIORITY_LOWEST : THREAD_PRIORITY_BELOW_NORMAL)
                                    : THREAD_PRIORITY_NORMAL;
    plan.zen_spin_mode        = sp.zen_spin_mode;
    plan.zen_spin_on          = sp.zen_spin_on;
    plan.zen_spin_auto_off    = sp.zen_spin_auto_gated_off;
    return plan;
}

size_t get_v314_scheduler_verify_table(const SchedHookVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

size_t get_v314_ttas_patches(const TtasPatchDescriptor** out_patches) noexcept {
    if (out_patches) {
        *out_patches = kTtasPatchDescriptors;
    }
    return sizeof(kTtasPatchDescriptors) / sizeof(kTtasPatchDescriptors[0]);
}

// ============================================================================
// Module Runtime State & Detour Implementations
// ============================================================================
namespace {

constexpr uint32_t kMaxSchedThreads = 256u;

struct PdxStringView {
    const char* data;
    int32_t     len;
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) SchedThreadState {
    uint64_t mpmc_enqueued      = 0;
    uint64_t mpmc_worker_ran    = 0;
    uint64_t mpmc_stolen_ran    = 0;
    uint64_t wake_signals       = 0;
    uint64_t wake_broadcasts    = 0;
    uint64_t wake_skipped_awake = 0;
    uint64_t spin_calls         = 0;
    uint64_t spin_yields        = 0;
};
#pragma warning(pop)

// Stellaris v3.14 internal function pointer typedefs
using SubmitBatchTaskFn      = void(__fastcall*)(void*, const void*, int32_t, void*, const PdxStringView*);
using SubmitSingleTaskFn     = void(__fastcall*)(void*, const void*, void*, void*);
using TryStealTaskFn         = uint8_t(__fastcall*)(void*, void*);
using WorkerLoopFn           = void(__fastcall*)(void*);
using AllocCTaskFn           = void*(__fastcall*)(const void*);
using ReleaseCTaskFn         = void(__fastcall*)(void**);
using GetCpuCountFn          = uint32_t(__fastcall*)();
using PdxTaskInitFn          = uint8_t(__fastcall*)();
using AddWorkersFn           = int32_t(__fastcall*)(void*, int32_t);
using WorkerTrampolineFn     = uint32_t(__fastcall*)(void*);
using SetThreadPriorityPdxFn = int32_t(__fastcall*)(int32_t);
using WaitGroupWaitFn        = void(__fastcall*)(void*);
using ShouldRenderMidTickFn  = uint8_t(__fastcall*)(void*, uint8_t, double);
using MidTickRenderFn        = void(__fastcall*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t);

using CrtMtxFn               = int(__cdecl*)(void*);
using CrtCndFn               = int(__cdecl*)(void*);
using CrtCndWaitFn           = int(__cdecl*)(void*, void*);
using CrtOpNewFn             = void*(__cdecl*)(size_t);
using StdStringAssignFn      = void*(__fastcall*)(void*, const char*, size_t);
using StdStringDestroyFn     = void(__fastcall*)(void*);
using PdxFuncAssignFn        = void*(__fastcall*)(void*, const void*);
using WaitGroupPushTaskFn    = void*(__fastcall*)(void*, int32_t, void**);
using CTaskScalarDtorFn      = void*(__fastcall*)(void*, uint32_t);

using GetSystemCpuSetInformationFn = BOOL(WINAPI*)(PSYSTEM_CPU_SET_INFORMATION, ULONG, PULONG, HANDLE, ULONG);
using SetThreadSelectedCpuSetsFn   = BOOL(WINAPI*)(HANDLE, const ULONG*, ULONG);
using TestPinInterceptFn           = bool (*)(bool to_primary, uint64_t mask) noexcept;

#pragma warning(push)
#pragma warning(disable: 4324)
struct SchedulerStateV314 {
    bool      any_enabled          = false;
    bool      wakefix_on           = false;
    bool      taskslab_on          = false;
    bool      affinity_on          = false;
    bool      strict_affinity      = false;
    bool      symmetric_ccd_pin    = false;
    bool      belownormal_lowest   = false;
    bool      zen_spin_on          = false;
    bool      ttas_on              = false;
    int32_t   smt_threads          = 0;
    int32_t   midtick_hz           = -1;

    uintptr_t exe_base             = 0;
    MtLogFn   log_fn               = nullptr;
    bool      is_amd_cpu           = false;
    bool      is_asymmetric_vcache = false;
    uint32_t  l3_group_count       = 0;
    uint64_t  vcache_ccd_mask      = 0; // primary fast mask: p_core_mask (Hybrid) or vcache_ccd_mask
    uint64_t  other_ccd_mask       = 0; // offload mask: e_core_mask (Hybrid) or other_ccd_mask
    uint64_t  p_core_mask          = 0;
    uint64_t  e_core_mask          = 0;
    uint32_t  p_physical_cores     = 0;
    uint32_t  e_physical_cores     = 0;
    uint32_t  p_logical_count      = 0;
    uint32_t  e_logical_count      = 0;
    uint32_t  physical_cores       = 0;
    uint32_t  logical_processors   = 0;

    AffinityPlanV314 plan          = {};

    uint32_t  hooks_ok             = 0;
    uint32_t  hooks_failed         = 0;
    uint32_t  ttas_patches_ok      = 0;

    // CPU Set tables (SetThreadSelectedCpuSets)
    SetThreadSelectedCpuSetsFn set_cpu_sets_fn       = nullptr;
    TestPinInterceptFn         test_pin_intercept_fn = nullptr;
    ULONG     vcache_cpusets[64]   = {};
    ULONG     vcache_cpuset_cnt    = 0;
    ULONG     other_cpusets[64]    = {};
    ULONG     other_cpuset_cnt     = 0;

    // Affinity runtime counters
    volatile LONG pinned_main_calls         = 0;
    volatile LONG pinned_normal_workers     = 0;
    volatile LONG pinned_bn_workers         = 0;
    volatile LONG unpinned_overflow_workers = 0;
    volatile LONG short_workers_spawned     = 0;
    volatile LONG bn_workers_capped         = 0;
    volatile LONG bn_priority_lowered       = 0;

    // Sleep/wakeup synchronization for g_ShortTaskPool workers
    alignas(64) volatile LONG sleeping_workers = 0;

    // Per-thread telemetry table (zero C++ thread_local)
    DWORD             tls_idx      = TLS_OUT_OF_INDEXES;
    bool              fast_teb_tls = false;
    volatile LONG     thread_count = 0;
    SchedThreadState* threads      = nullptr;

    // Core lock-free subsystems
    LockFreeCTaskRecycler task_recycler = {};
    LockFreeMpmcTaskRing  mpmc_ring     = {};
    MidTickRenderGate     midtick_gate  = {};

    // Resolved engine helpers
    CrtMtxFn            crt_mtx_lock        = nullptr;
    CrtMtxFn            crt_mtx_unlock      = nullptr;
    CrtCndFn            crt_cnd_signal      = nullptr;
    CrtCndFn            crt_cnd_broadcast   = nullptr;
    CrtCndWaitFn        crt_cnd_wait        = nullptr;
    CrtOpNewFn          crt_op_new          = nullptr;
    StdStringAssignFn   std_str_assign      = nullptr;
    StdStringDestroyFn  std_str_destroy     = nullptr;
    PdxFuncAssignFn     pdx_func_assign     = nullptr;
    WaitGroupPushTaskFn wg_push_task        = nullptr;

    // Original detour trampolines
    SubmitBatchTaskFn      orig_submit_batch      = nullptr;
    SubmitSingleTaskFn     orig_submit_single     = nullptr;
    TryStealTaskFn         orig_try_steal         = nullptr;
    WorkerLoopFn           orig_worker_loop       = nullptr;
    AllocCTaskFn           orig_alloc_ctask       = nullptr;
    ReleaseCTaskFn         orig_release_ctask     = nullptr;
    GetCpuCountFn          orig_get_cpu_count     = nullptr;
    PdxTaskInitFn          orig_pdx_task_init     = nullptr;
    AddWorkersFn           orig_add_workers       = nullptr;
    WorkerTrampolineFn     orig_worker_trampoline = nullptr;
    SetThreadPriorityPdxFn orig_set_prio_pdx      = nullptr;
    WaitGroupWaitFn        orig_waitgroup_wait    = nullptr;
    ShouldRenderMidTickFn  orig_should_render_mid = nullptr;
    MidTickRenderFn        orig_midtick_render    = nullptr;
};
#pragma warning(pop)

SchedulerStateV314 g_sched{};

static inline SchedThreadState* get_sched_tls_fast() noexcept {
    if (g_sched.fast_teb_tls) {
        return reinterpret_cast<SchedThreadState*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_sched.tls_idx * 8u)));
    }
    if (g_sched.tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    auto* ts = static_cast<SchedThreadState*>(TlsGetValue(g_sched.tls_idx));
    SetLastError(gle);
    return ts;
}

static SchedThreadState* get_or_alloc_sched_tls() noexcept {
    SchedThreadState* ts = get_sched_tls_fast();
    if (ts) {
        return ts;
    }
    if (g_sched.tls_idx == TLS_OUT_OF_INDEXES || !g_sched.threads) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    const LONG idx = InterlockedIncrement(&g_sched.thread_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxSchedThreads) {
        SetLastError(gle);
        return nullptr;
    }
    ts = &g_sched.threads[idx];
    TlsSetValue(g_sched.tls_idx, ts);
    SetLastError(gle);
    return ts;
}

static void destroy_ctask_via_vtable(void* obj, void* /*ctx*/) noexcept {
    if (!obj) {
        return;
    }
    void** vtbl = *reinterpret_cast<void***>(obj);
    if (vtbl && vtbl[0]) {
        auto dtor = reinterpret_cast<CTaskScalarDtorFn>(vtbl[0]);
        dtor(obj, 1u);
    }
}

// ============================================================================
// 2. MTS_OPT_TASKSLAB — Lock-Free CTask Alloc & Release
// ============================================================================

static uint8_t* alloc_ctask_lockfree(const void* functor) noexcept {
    uint8_t* task = static_cast<uint8_t*>(g_sched.task_recycler.try_pop());
    if (task) {
        *reinterpret_cast<int32_t*>(task + sched_rva::kCTaskRefCountOff)  = 0;
        *reinterpret_cast<uint32_t*>(task + sched_rva::kCTaskMpmcTagOff)  = 0u;
        *reinterpret_cast<void**>(task + sched_rva::kCTaskWaitGroupOff)   = nullptr;
        g_sched.pdx_func_assign(task + sched_rva::kCTaskFuncOff, functor);
        InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 0L);
        return task;
    }

    g_sched.task_recycler.record_miss();
    task = static_cast<uint8_t*>(g_sched.crt_op_new(sched_rva::kCTaskSize));
    if (!task) {
        return nullptr;
    }
    // Exact layout of 0x01774cb8..0x01774d04 (AllocCTask fresh object init)
    *reinterpret_cast<uintptr_t*>(task + 0x00u)                       = g_sched.exe_base + sched_rva::kCTaskVtable;
    *reinterpret_cast<int32_t*>(task + sched_rva::kCTaskRefCountOff)  = 0;
    *reinterpret_cast<uint32_t*>(task + 0x0cu)                        = 0u;
    *reinterpret_cast<uintptr_t*>(task + sched_rva::kCTaskFuncOff)    = 0u;
    *reinterpret_cast<int32_t*>(task + sched_rva::kCTaskStateOff)     = 0;
    *reinterpret_cast<uint32_t*>(task + sched_rva::kCTaskMpmcTagOff)  = 0u;
    *reinterpret_cast<void**>(task + sched_rva::kCTaskWaitGroupOff)   = nullptr;
    // Empty MSVC x64 SSO std::string at +0x48: buf[0..15]=0, size=0 (+0x58), cap=15 (+0x60)
    *reinterpret_cast<uint64_t*>(task + sched_rva::kCTaskNameOff)     = 0ULL;
    *reinterpret_cast<uint64_t*>(task + sched_rva::kCTaskNameOff + 8) = 0ULL;
    *reinterpret_cast<uint64_t*>(task + 0x58u)                        = 0ULL;
    *reinterpret_cast<uint64_t*>(task + 0x60u)                        = 0x0FULL;

    g_sched.pdx_func_assign(task + sched_rva::kCTaskFuncOff, functor);
    InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 0L);
    return task;
}

static inline uint8_t* alloc_ctask_any(const void* functor) noexcept {
    if (g_sched.taskslab_on) {
        return alloc_ctask_lockfree(functor);
    }
    if (g_sched.orig_alloc_ctask) {
        return static_cast<uint8_t*>(g_sched.orig_alloc_ctask(functor));
    }
    auto fn = reinterpret_cast<AllocCTaskFn>(g_sched.exe_base + sched_rva::kAllocCTask);
    return static_cast<uint8_t*>(fn(functor));
}

static inline void release_ctask_ptr(uint8_t* task) noexcept {
    if (!task) {
        return;
    }
    if (g_sched.taskslab_on) {
        if (InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskRefCountOff), -1L) == 1L) {
            g_sched.task_recycler.recycle(task);
        }
        return;
    }
    void* slot = task;
    if (g_sched.orig_release_ctask) {
        g_sched.orig_release_ctask(&slot);
    } else {
        auto fn = reinterpret_cast<ReleaseCTaskFn>(g_sched.exe_base + sched_rva::kReleaseCTask);
        fn(&slot);
    }
}

static void* __fastcall hk_AllocCTask(const void* functor) {
    if (!g_sched.taskslab_on) {
        return g_sched.orig_alloc_ctask ? g_sched.orig_alloc_ctask(functor) : nullptr;
    }
    return alloc_ctask_lockfree(functor);
}

static void __fastcall hk_ReleaseCTask(void** slot) {
    if (!slot || !*slot) {
        return;
    }
    auto* task = static_cast<uint8_t*>(*slot);
    if (InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskRefCountOff), -1L) == 1L) {
        g_sched.task_recycler.recycle(task);
    }
}

// ============================================================================
// 1. MTS_OPT_WAKEFIX — Lock-Free ShortTaskPool MPMC Dispatch, CAS Steal & Wake
// ============================================================================

static void execute_claimed_ctask(uint8_t* task) {
    const uintptr_t fn_hdr = *reinterpret_cast<const uintptr_t*>(task + sched_rva::kCTaskFuncOff);
    if (fn_hdr != 0u) {
        const uintptr_t vtbl = fn_hdr & ~uintptr_t(1u);
        using InvokeFn = void(__fastcall*)(void*);
        auto invoke_fn = *reinterpret_cast<InvokeFn const*>(vtbl + 0x08u);
        if (invoke_fn) {
            invoke_fn(task + sched_rva::kCTaskPayloadOff);
        }
    }

    uint8_t* wg = *reinterpret_cast<uint8_t**>(task + sched_rva::kCTaskWaitGroupOff);
    if (wg) {
        *reinterpret_cast<uint8_t**>(task + sched_rva::kCTaskWaitGroupOff) = nullptr;
    }
    InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 3L);
    if (wg) {
        InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(wg + sched_rva::kWaitGroupRemOff), -1L);
    }
}

static inline void assign_ctask_name_fast(uint8_t* task, const char* str, int32_t len) noexcept {
    uint8_t* sso = task + sched_rva::kCTaskNameOff;
    if (!str || len <= 0) {
        const uint64_t cap = *reinterpret_cast<const uint64_t*>(sso + 0x18u);
        char* dst = (cap >= 16u) ? *reinterpret_cast<char**>(sso) : reinterpret_cast<char*>(sso);
        if (dst) {
            dst[0] = '\0';
        }
        *reinterpret_cast<uint64_t*>(sso + 0x10u) = 0ULL;
        return;
    }
    const uint64_t cap = *reinterpret_cast<const uint64_t*>(sso + 0x18u);
    if (static_cast<uint64_t>(len) <= cap) {
        char* dst = (cap >= 16u) ? *reinterpret_cast<char**>(sso) : reinterpret_cast<char*>(sso);
        std::memcpy(dst, str, static_cast<size_t>(len));
        dst[len] = '\0';
        *reinterpret_cast<uint64_t*>(sso + 0x10u) = static_cast<uint64_t>(len);
        return;
    }
    g_sched.std_str_assign(sso, str, static_cast<size_t>(len));
}

static inline void move_byval_std_string_into_ctask(uint8_t* task, uint8_t* src_str) noexcept {
    uint8_t* dst_str = task + sched_rva::kCTaskNameOff;
    if (dst_str != src_str && src_str != nullptr) {
        g_sched.std_str_destroy(dst_str);
        std::memcpy(dst_str, src_str, 32u);
        *reinterpret_cast<uint64_t*>(src_str + 0x10u) = 0ULL;
        *reinterpret_cast<uint64_t*>(src_str + 0x18u) = 0x0FULL;
        src_str[0] = 0u;
    }
}

static inline void wake_short_pool_workers(uint8_t* short_pool, int32_t num_enqueued, SchedThreadState* ts) noexcept {
    // Full seq_cst read of sleeping_workers AFTER MPMC release stores
    const LONG sleepers = InterlockedCompareExchange(&g_sched.sleeping_workers, 0L, 0L);
    if (sleepers <= 0) {
        if (ts) {
            ++ts->wake_skipped_awake;
        }
        return;
    }

    // Synchronize with any worker holding pool->mutex between ring check and _Cnd_wait
    g_sched.crt_mtx_lock(short_pool);
    g_sched.crt_mtx_unlock(short_pool);

    void* condvar = short_pool + sched_rva::kPoolCondvarOff;
    if (num_enqueued >= sleepers && sleepers > 1) {
        g_sched.crt_cnd_broadcast(condvar);
        if (ts) {
            ++ts->wake_broadcasts;
        }
    } else {
        const int32_t to_wake = (num_enqueued < sleepers) ? num_enqueued : static_cast<int32_t>(sleepers);
        for (int32_t i = 0; i < to_wake; ++i) {
            g_sched.crt_cnd_signal(condvar);
        }
        if (ts) {
            ts->wake_signals += static_cast<uint64_t>(to_wake);
        }
    }
}

static void __fastcall hk_SubmitSingleTask(
    void*       /*unused_this*/,
    const void* functor,
    void*       wait_group,
    void*       byval_std_string)
{
    uint8_t* task = alloc_ctask_any(functor);
    auto*    wg   = static_cast<uint8_t*>(wait_group);
    auto*    sstr = static_cast<uint8_t*>(byval_std_string);

    move_byval_std_string_into_ctask(task, sstr);

    *reinterpret_cast<uint8_t**>(task + sched_rva::kCTaskWaitGroupOff) = wg;
    InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(wg + sched_rva::kWaitGroupRemOff), 1L);

    void* task_local = task;
    const int32_t cur_len = *reinterpret_cast<const int32_t*>(wg + sched_rva::kWaitGroupCountOff);
    g_sched.wg_push_task(wg + sched_rva::kWaitGroupVecOff, cur_len, &task_local);

    const uint8_t threading_on = *reinterpret_cast<const volatile uint8_t*>(
        g_sched.exe_base + sched_rva::kThreadingEnabledByte);
    uint8_t* short_pool = reinterpret_cast<uint8_t*>(g_sched.exe_base + sched_rva::kShortTaskPool);
    const int32_t n_workers = *reinterpret_cast<const volatile int32_t*>(
        short_pool + sched_rva::kPoolWorkerCountOff);

    if (threading_on != 0u && n_workers > 0) {
        // Add +1 queue reference before publishing into MPMC ring
        InterlockedIncrement(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskRefCountOff));
        *reinterpret_cast<uint32_t*>(task + sched_rva::kCTaskMpmcTagOff) = sched_rva::kMpmcTaskMagic;
        InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 1L);

        if (g_sched.mpmc_ring.try_push(task)) {
            SchedThreadState* ts = get_or_alloc_sched_tls();
            if (ts) {
                ++ts->mpmc_enqueued;
            }
            wake_short_pool_workers(short_pool, 1, ts);
        } else {
            // Ring saturated fallback: claim & run inline immediately
            if (InterlockedCompareExchange(
                    reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L, 1L) == 1L) {
                execute_claimed_ctask(task);
            }
            release_ctask_ptr(task);
        }
    } else {
        InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L);
        execute_claimed_ctask(task);
    }

    if (sstr) {
        g_sched.std_str_destroy(sstr);
    }
}

static void __fastcall hk_SubmitBatchTask(
    void*                /*unused_this*/,
    const void*          functor,
    int32_t              num_tasks,
    void*                wait_group,
    const PdxStringView* name_view)
{
    if (num_tasks <= 0 || !wait_group || !functor) {
        return;
    }

    auto* wg = static_cast<uint8_t*>(wait_group);
    const uint8_t threading_on = *reinterpret_cast<const volatile uint8_t*>(
        g_sched.exe_base + sched_rva::kThreadingEnabledByte);
    uint8_t* short_pool = reinterpret_cast<uint8_t*>(g_sched.exe_base + sched_rva::kShortTaskPool);
    const int32_t n_workers = *reinterpret_cast<const volatile int32_t*>(
        short_pool + sched_rva::kPoolWorkerCountOff);
    const bool async_dispatch = (threading_on != 0u && n_workers > 0);

    const char* name_ptr = name_view ? name_view->data : nullptr;
    const int32_t name_len = name_view ? name_view->len : 0;

    SchedThreadState* ts = get_or_alloc_sched_tls();
    int32_t total_pushed = 0;

    constexpr int32_t kChunkMax = 64;
    uint8_t* batch[kChunkMax];

    for (int32_t base = 0; base < num_tasks; base += kChunkMax) {
        const int32_t chunk = (std::min<int32_t>)(kChunkMax, num_tasks - base);

        // 1. Single atomic increment of WaitGroup remaining count for the whole chunk
        InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(wg + sched_rva::kWaitGroupRemOff),
                               static_cast<LONG>(chunk));

        // 2. Allocate & initialize all CTasks outside ANY pool/recycler lock
        for (int32_t i = 0; i < chunk; ++i) {
            uint8_t* task = alloc_ctask_any(functor);
            assign_ctask_name_fast(task, name_ptr, name_len);
            *reinterpret_cast<uint8_t**>(task + sched_rva::kCTaskWaitGroupOff) = wg;

            void* task_local = task;
            const int32_t cur_len = *reinterpret_cast<const int32_t*>(wg + sched_rva::kWaitGroupCountOff);
            g_sched.wg_push_task(wg + sched_rva::kWaitGroupVecOff, cur_len, &task_local);

            if (async_dispatch) {
                InterlockedIncrement(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskRefCountOff));
                *reinterpret_cast<uint32_t*>(task + sched_rva::kCTaskMpmcTagOff) = sched_rva::kMpmcTaskMagic;
            }
            InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 1L);
            batch[i] = task;
        }

        // 3. Publish chunk to lock-free MPMC ring
        if (async_dispatch) {
            for (int32_t i = 0; i < chunk; ++i) {
                uint8_t* task = batch[i];
                if (g_sched.mpmc_ring.try_push(task)) {
                    ++total_pushed;
                } else {
                    if (InterlockedCompareExchange(
                            reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L, 1L) == 1L) {
                        execute_claimed_ctask(task);
                    }
                    release_ctask_ptr(task);
                }
            }
        }
    }

    if (async_dispatch) {
        if (ts) {
            ts->mpmc_enqueued += static_cast<uint64_t>(total_pushed);
        }
        if (total_pushed > 0) {
            wake_short_pool_workers(short_pool, total_pushed, ts);
        }
    } else {
        // Exact vanilla single-threaded fallback (0x017739d9: call WaitGroup::Wait)
        for (int32_t i = *reinterpret_cast<const int32_t*>(wg + sched_rva::kWaitGroupCountOff) - 1; i >= 0; --i) {
            uint8_t** data = *reinterpret_cast<uint8_t** const*>(wg + sched_rva::kWaitGroupDataOff);
            uint8_t* t = data ? data[i] : nullptr;
            if (t && InterlockedCompareExchange(
                         reinterpret_cast<volatile LONG*>(t + sched_rva::kCTaskStateOff), 2L, 1L) == 1L) {
                execute_claimed_ctask(t);
            }
        }
    }
}

static uint8_t __fastcall hk_TryStealTask(void* pool_ptr, void* task_ptr) {
    if (!task_ptr) {
        return 0u;
    }
    auto* task = static_cast<uint8_t*>(task_ptr);

    // Lock-free peek (matches vanilla 0x01773d4d fast reject)
    if (*reinterpret_cast<const volatile LONG*>(task + sched_rva::kCTaskStateOff) != 1L) {
        return 0u;
    }

    // O(1) lock-free CAS steal for tasks queued in our MPMC ring (zero pool mutex, zero O(N) deque shift!)
    if (*reinterpret_cast<const volatile uint32_t*>(task + sched_rva::kCTaskMpmcTagOff) ==
        sched_rva::kMpmcTaskMagic)
    {
        if (InterlockedCompareExchange(
                reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L, 1L) != 1L) {
            return 0u;
        }
        execute_claimed_ctask(task);
        SchedThreadState* ts = get_or_alloc_sched_tls();
        if (ts) {
            ++ts->mpmc_stolen_ran;
        }
        return 1u;
    }

    return g_sched.orig_try_steal(pool_ptr, task_ptr);
}

static uint8_t* pop_vanilla_pool_deque_locked(uint8_t* pool) noexcept {
    const size_t mysize = *reinterpret_cast<const size_t*>(pool + sched_rva::kPoolDequeMySizeOff);
    if (mysize == 0u) {
        return nullptr;
    }
    const size_t myoff   = *reinterpret_cast<const size_t*>(pool + sched_rva::kPoolDequeMyOff);
    const size_t mapsize = *reinterpret_cast<const size_t*>(pool + sched_rva::kPoolDequeMapSizeOff);
    auto***      map     = *reinterpret_cast<uint8_t****>(pool + sched_rva::kPoolDequeMapOff);
    const size_t block   = (myoff >> 1u) & (mapsize - 1u);
    const size_t slot    = myoff & 1u;
    uint8_t*     task    = map[block][slot];
    map[block][slot]     = nullptr;

    const size_t new_sz = mysize - 1u;
    *reinterpret_cast<size_t*>(pool + sched_rva::kPoolDequeMySizeOff) = new_sz;
    *reinterpret_cast<size_t*>(pool + sched_rva::kPoolDequeMyOff)     = (new_sz == 0u) ? 0u : (myoff + 1u);

    if (task) {
        InterlockedExchange(reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L);
    }
    return task;
}

static void __fastcall hk_WorkerLoop(void* worker_ptr) {
    if (!worker_ptr) {
        return;
    }
    auto*    worker     = static_cast<uint8_t*>(worker_ptr);
    uint8_t* pool       = *reinterpret_cast<uint8_t**>(worker + sched_rva::kWorkerPoolPtrOff);
    uint8_t* short_pool = reinterpret_cast<uint8_t*>(g_sched.exe_base + sched_rva::kShortTaskPool);

    // Background g_LongTaskPool workers run vanilla loop unchanged
    if (pool != short_pool) {
        g_sched.orig_worker_loop(worker_ptr);
        return;
    }

    *reinterpret_cast<volatile int32_t*>(worker + sched_rva::kWorkerStateOff) = 0;
    SchedThreadState* ts = get_or_alloc_sched_tls();

    for (;;) {
        // 1. Check stop request (StopWorkers 0x01774110 sets worker+0x10 = 1)
        if (*reinterpret_cast<const volatile int32_t*>(worker + sched_rva::kWorkerStateOff) == 1) {
            // Drain any residual MPMC items before parking stopped state
            void* stale = nullptr;
            while (g_sched.mpmc_ring.try_pop(&stale)) {
                auto* t = static_cast<uint8_t*>(stale);
                if (t) {
                    if (InterlockedCompareExchange(
                            reinterpret_cast<volatile LONG*>(t + sched_rva::kCTaskStateOff), 2L, 1L) == 1L) {
                        execute_claimed_ctask(t);
                    }
                    release_ctask_ptr(t);
                }
            }
            g_sched.crt_mtx_lock(pool);
            *reinterpret_cast<volatile int32_t*>(worker + sched_rva::kWorkerStateOff) = 2;
            g_sched.crt_mtx_unlock(pool);
            return;
        }

        // 2. Lock-free MPMC pop fast path (zero mutex acquisitions!)
        void* raw_task = nullptr;
        if (g_sched.mpmc_ring.try_pop(&raw_task)) {
            auto* task = static_cast<uint8_t*>(raw_task);
            if (task) {
                if (InterlockedCompareExchange(
                        reinterpret_cast<volatile LONG*>(task + sched_rva::kCTaskStateOff), 2L, 1L) == 1L) {
                    execute_claimed_ctask(task);
                    if (ts) {
                        ++ts->mpmc_worker_ran;
                    }
                }
                release_ctask_ptr(task);
            }
            continue;
        }

        // 3. Brief ~20 us user-mode Zen PAUSE spin-poll across back-to-back ParallelFor barriers
        bool woke_in_spin = false;
        for (uint32_t sp = 0; sp < 64u; ++sp) {
            if (g_sched.mpmc_ring.approx_pending() > 0 ||
                *reinterpret_cast<const volatile LONG*>(pool + sched_rva::kPoolPendingOff) > 0L ||
                *reinterpret_cast<const volatile int32_t*>(worker + sched_rva::kWorkerStateOff) == 1)
            {
                woke_in_spin = true;
                break;
            }
            _mm_pause();
            _mm_pause();
            _mm_pause();
            _mm_pause();
        }
        if (woke_in_spin &&
            *reinterpret_cast<const volatile LONG*>(pool + sched_rva::kPoolPendingOff) <= 0L)
        {
            continue;
        }

        // 4. Idle sleep & legacy SubmitFutureTask(g_ShortTaskPool) fallback on native pool condvar
        g_sched.crt_mtx_lock(pool);
        uint8_t* legacy_task = nullptr;
        for (;;) {
            if (*reinterpret_cast<const volatile int32_t*>(worker + sched_rva::kWorkerStateOff) == 1) {
                *reinterpret_cast<volatile int32_t*>(worker + sched_rva::kWorkerStateOff) = 2;
                g_sched.crt_mtx_unlock(pool);
                return;
            }

            if (*reinterpret_cast<const volatile LONG*>(pool + sched_rva::kPoolPendingOff) > 0L) {
                const LONG rem_pending = InterlockedDecrement(
                    reinterpret_cast<volatile LONG*>(pool + sched_rva::kPoolPendingOff));
                if (rem_pending > 0L) {
                    g_sched.crt_cnd_signal(pool + sched_rva::kPoolCondvarOff);
                }
                legacy_task = pop_vanilla_pool_deque_locked(pool);
                break;
            }

            if (g_sched.mpmc_ring.approx_pending() > 0) {
                break;
            }

            // Dekker / StoreLoad barrier before sleeping on native pool condvar
            InterlockedIncrement(&g_sched.sleeping_workers);
            if (g_sched.mpmc_ring.approx_pending() > 0 ||
                *reinterpret_cast<const volatile LONG*>(pool + sched_rva::kPoolPendingOff) > 0L ||
                *reinterpret_cast<const volatile int32_t*>(worker + sched_rva::kWorkerStateOff) == 1)
            {
                InterlockedDecrement(&g_sched.sleeping_workers);
                continue;
            }

            g_sched.crt_cnd_wait(pool + sched_rva::kPoolCondvarOff, pool);
            InterlockedDecrement(&g_sched.sleeping_workers);
        }
        g_sched.crt_mtx_unlock(pool);

        if (legacy_task) {
            execute_claimed_ctask(legacy_task);
            release_ctask_ptr(legacy_task);
        }
    }
}

// ============================================================================
// 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS Helpers & Detours
// ============================================================================

static void init_cpu_set_tables() noexcept {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) {
        return;
    }
    auto get_sets = reinterpret_cast<GetSystemCpuSetInformationFn>(
        GetProcAddress(k32, "GetSystemCpuSetInformation"));
    g_sched.set_cpu_sets_fn = reinterpret_cast<SetThreadSelectedCpuSetsFn>(
        GetProcAddress(k32, "SetThreadSelectedCpuSets"));

    if (!get_sets || !g_sched.set_cpu_sets_fn) {
        return;
    }

    ULONG needed = 0;
    get_sets(nullptr, 0, &needed, GetCurrentProcess(), 0);
    if (needed == 0 || needed > 256u * 1024u) {
        return;
    }

    uint8_t stack_buf[8192];
    uint8_t* buf = stack_buf;
    void* heap_buf = nullptr;
    if (needed > sizeof(stack_buf)) {
        heap_buf = VirtualAlloc(nullptr, needed, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!heap_buf) {
            return;
        }
        buf = static_cast<uint8_t*>(heap_buf);
    }

    ULONG returned = 0;
    if (get_sets(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf), needed, &returned, GetCurrentProcess(), 0)) {
        ULONG off = 0;
        while (off + sizeof(ULONG) <= returned) {
            auto* info = reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf + off);
            if (info->Size == 0 || off + info->Size > returned) {
                break;
            }
            if (info->Type == CpuSetInformation && info->CpuSet.Group == 0) {
                const uint32_t lp = static_cast<uint32_t>(info->CpuSet.LogicalProcessorIndex);
                if (lp < 64u) {
                    const uint64_t bit = 1ULL << lp;
                    if ((g_sched.vcache_ccd_mask & bit) != 0 && g_sched.vcache_cpuset_cnt < 64u) {
                        g_sched.vcache_cpusets[g_sched.vcache_cpuset_cnt++] = info->CpuSet.Id;
                    }
                    if ((g_sched.other_ccd_mask & bit) != 0 && g_sched.other_cpuset_cnt < 64u) {
                        g_sched.other_cpusets[g_sched.other_cpuset_cnt++] = info->CpuSet.Id;
                    }
                }
            }
            off += info->Size;
        }
    }

    if (heap_buf) {
        VirtualFree(heap_buf, 0, MEM_RELEASE);
    }
}

static bool apply_thread_pin(HANDLE thread_handle, bool to_vcache_ccd) noexcept {
    const uint64_t mask = to_vcache_ccd ? g_sched.vcache_ccd_mask : g_sched.other_ccd_mask;
    if (mask == 0) {
        return false;
    }
    if (g_sched.test_pin_intercept_fn) {
        return g_sched.test_pin_intercept_fn(to_vcache_ccd, mask);
    }
    const ULONG* ids = to_vcache_ccd ? g_sched.vcache_cpusets : g_sched.other_cpusets;
    const ULONG  cnt = to_vcache_ccd ? g_sched.vcache_cpuset_cnt : g_sched.other_cpuset_cnt;

    if (!g_sched.strict_affinity && g_sched.set_cpu_sets_fn && cnt > 0) {
        if (g_sched.set_cpu_sets_fn(thread_handle, ids, cnt)) {
            return true;
        }
    }
    return SetThreadAffinityMask(thread_handle, static_cast<DWORD_PTR>(mask)) != 0;
}

static uint32_t __fastcall hk_GetCpuCount() {
    if (g_sched.plan.effective_cpu_count > 0) {
        return static_cast<uint32_t>(g_sched.plan.effective_cpu_count);
    }
    return g_sched.orig_get_cpu_count();
}

static inline bool should_pin_short_to_vcache() noexcept {
    return g_sched.plan.pin_primary_short;
}

static uint8_t __fastcall hk_PdxTaskInit() {
    if (g_sched.affinity_on && should_pin_short_to_vcache() && g_sched.vcache_ccd_mask != 0) {
        if (apply_thread_pin(GetCurrentThread(), true)) {
            InterlockedIncrement(&g_sched.pinned_main_calls);
        }
    }
    return g_sched.orig_pdx_task_init();
}

static int32_t __fastcall hk_AddWorkers(void* pool_ptr, int32_t count) {
    if (!pool_ptr || count <= 0) {
        return g_sched.orig_add_workers(pool_ptr, count);
    }

    auto* pool = static_cast<uint8_t*>(pool_ptr);
    const uintptr_t short_pool_addr = g_sched.exe_base + sched_rva::kShortTaskPool;
    const uintptr_t long_pool_addr  = g_sched.exe_base + sched_rva::kLongTaskPool;
    const uintptr_t cur_addr        = reinterpret_cast<uintptr_t>(pool);
    const int32_t   cur_workers     = *reinterpret_cast<const volatile int32_t*>(
        pool + sched_rva::kPoolWorkerCountOff);

    if (cur_workers == 0 && cur_addr == short_pool_addr) {
        InterlockedExchange(&g_sched.short_workers_spawned, 0L);
    }

    if (cur_addr == long_pool_addr && g_sched.plan.long_pool_cap > 0) {
        int32_t allow = g_sched.plan.long_pool_cap - cur_workers;
        if (allow < 0) allow = 0;
        if (count > allow) {
            InterlockedAdd(&g_sched.bn_workers_capped, count - allow);
            count = allow;
        }
        if (count <= 0) {
            return 0;
        }
    } else if (cur_addr == short_pool_addr && g_sched.plan.short_pool_cap > 0) {
        int32_t allow = g_sched.plan.short_pool_cap - cur_workers;
        if (allow < 0) allow = 0;
        if (count > allow) {
            count = allow;
        }
        if (count <= 0) {
            return 0;
        }
    }

    return g_sched.orig_add_workers(pool_ptr, count);
}

static uint32_t __fastcall hk_WorkerTrampoline(void* worker_ptr) {
    if (g_sched.affinity_on && worker_ptr) {
        auto* worker = static_cast<const uint8_t*>(worker_ptr);
        const uintptr_t pool_addr = reinterpret_cast<uintptr_t>(
            *reinterpret_cast<void* const*>(worker + sched_rva::kWorkerPoolPtrOff));
        const uintptr_t long_pool_addr = g_sched.exe_base + sched_rva::kLongTaskPool;

        if (pool_addr == long_pool_addr) {
            if (g_sched.other_ccd_mask != 0) {
                if (apply_thread_pin(GetCurrentThread(), false)) {
                    InterlockedIncrement(&g_sched.pinned_bn_workers);
                }
            } else if (should_pin_short_to_vcache() && g_sched.vcache_ccd_mask != 0) {
                if (apply_thread_pin(GetCurrentThread(), true)) {
                    InterlockedIncrement(&g_sched.pinned_bn_workers);
                }
            }
            int32_t win_prio = g_sched.plan.long_worker_win_prio;
            if ((!g_sched.plan.is_hybrid_pe && g_sched.other_ccd_mask == 0 && !g_sched.belownormal_lowest) ||
                g_sched.plan.is_hybrid_pe)
            {
                win_prio = THREAD_PRIORITY_BELOW_NORMAL;
            }
            if (win_prio != THREAD_PRIORITY_NORMAL) {
                if (SetThreadPriority(GetCurrentThread(), win_prio)) {
                    InterlockedIncrement(&g_sched.bn_priority_lowered);
                }
            }
        } else {
            const uint32_t idx = static_cast<uint32_t>(
                InterlockedIncrement(&g_sched.short_workers_spawned) - 1L);
            if (idx < g_sched.plan.short_vcache_workers) {
                if (should_pin_short_to_vcache() && g_sched.vcache_ccd_mask != 0) {
                    if (apply_thread_pin(GetCurrentThread(), true)) {
                        InterlockedIncrement(&g_sched.pinned_normal_workers);
                    }
                }
            } else if (g_sched.plan.demote_excess_short && g_sched.other_ccd_mask != 0) {
                if (apply_thread_pin(GetCurrentThread(), false)) {
                    InterlockedIncrement(&g_sched.pinned_bn_workers);
                }
                if (SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL)) {
                    InterlockedIncrement(&g_sched.bn_priority_lowered);
                }
            } else {
                InterlockedIncrement(&g_sched.unpinned_overflow_workers);
            }
        }
    }
    return g_sched.orig_worker_trampoline(worker_ptr);
}

static int32_t __fastcall hk_SetThreadPriorityPdx(int32_t prio) {
    if (prio == 0 && g_sched.affinity_on) {
        const int32_t win_prio = (!g_sched.plan.is_hybrid_pe &&
                                  g_sched.other_ccd_mask == 0 &&
                                  g_sched.belownormal_lowest)
            ? THREAD_PRIORITY_LOWEST
            : THREAD_PRIORITY_BELOW_NORMAL;
        SetThreadPriority(GetCurrentThread(), win_prio);
        InterlockedIncrement(&g_sched.bn_priority_lowered);
        return 0;
    }
    return g_sched.orig_set_prio_pdx(prio);
}

// ============================================================================
// 4. MTS_OPT_ZEN_SPIN Detour (CTaskWaitGroup::Wait @ 0x017743f0, 241 sites)
// ============================================================================

static void __fastcall hk_WaitGroupWait(void* wg_ptr) {
    if (!wg_ptr) {
        return;
    }
    auto* wg = static_cast<uint8_t*>(wg_ptr);
    auto* rem_ptr = reinterpret_cast<volatile int32_t*>(wg + sched_rva::kWaitGroupRemOff);
    if (*rem_ptr <= 0) {
        return;
    }

    // Steal unstarted tasks backwards (exiting immediately once remaining hits 0!)
    const int32_t n = *reinterpret_cast<const int32_t*>(wg + sched_rva::kWaitGroupCountOff);
    uint8_t** tasks = *reinterpret_cast<uint8_t** const*>(wg + sched_rva::kWaitGroupDataOff);
    void* short_pool = reinterpret_cast<void*>(g_sched.exe_base + sched_rva::kShortTaskPool);
    auto steal_fn = g_sched.wakefix_on
                        ? &hk_TryStealTask
                        : reinterpret_cast<TryStealTaskFn>(g_sched.exe_base + sched_rva::kTryStealTask);

    if (tasks) {
        for (int32_t i = n - 1; i >= 0; --i) {
            if (*rem_ptr <= 0) {
                return;
            }
            uint8_t* t = tasks[i];
            if (t && *reinterpret_cast<const volatile LONG*>(t + sched_rva::kCTaskStateOff) == 1L) {
                steal_fn(short_pool, t);
            }
        }
    }

    const uint64_t yields = zen_spin_wait_zero(rem_ptr, 32u, 256u);
    SchedThreadState* ts = get_or_alloc_sched_tls();
    if (ts) {
        ++ts->spin_calls;
        ts->spin_yields += yields;
    }
}

// ============================================================================
// 6. MTS_MIDTICK_RENDER_HZ Detours (+ S6 pre-gate on ShouldRenderMidTick)
// ============================================================================

static uint8_t __fastcall hk_ShouldRenderMidTick(
    void*   game_state,
    uint8_t force_flag,
    double  offset_sec)
{
    if (g_sched.midtick_gate.target_hz == 0) {
        return 0u;
    }
    if (!mts_check_midtick_pregate()) {
        return 0u;
    }
    const int64_t now = read_qpc_i64();
    if (!g_sched.midtick_gate.should_allow_peek(now)) {
        return 0u;
    }
    return g_sched.orig_should_render_mid(game_state, force_flag, offset_sec);
}

static void __fastcall hk_MidTickRender(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) {
    const int64_t now = read_qpc_i64();
    if (!g_sched.midtick_gate.try_acquire(now)) {
        return;
    }
    g_sched.orig_midtick_render(a1, a2, a3, a4);
    const int64_t end = read_qpc_i64();
    if (end > now) {
        g_sched.midtick_gate.render_qpc_total += static_cast<uint64_t>(end - now);
    }
}

// ============================================================================
// Hook / Patch Installation Helpers
// ============================================================================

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
    if (ok) {
        *out_orig = reinterpret_cast<FnPtr>(orig_tramp);
        ++g_sched.hooks_ok;
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

static bool install_sched_patch(
    const char*    name,
    uint32_t       rva,
    const uint8_t* expected,
    const uint8_t* patch,
    size_t         len)
{
    const bool ok = mts_apply_code_patch(name, g_sched.exe_base + rva, expected, patch, len);
    if (ok) {
        ++g_sched.hooks_ok;
        ++g_sched.ttas_patches_ok;
    } else {
        ++g_sched.hooks_failed;
    }
    return ok;
}

} // namespace

// ============================================================================
// Public Module Interface (namespace mts::v314)
// ============================================================================

OptModuleResult init_opt_scheduler(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "scheduler";

    CpuTopologyInfo topo = query_cpu_topology();
    if (ctx.physical_cores > 0 &&
        (ctx.physical_cores != topo.physical_cores ||
         ctx.logical_processors != topo.logical_processors ||
         ctx.is_amd_cpu != topo.is_amd_cpu ||
         ctx.is_asymmetric_vcache != topo.is_asymmetric_vcache))
    {
        topo.physical_cores       = ctx.physical_cores;
        topo.logical_processors   = ctx.logical_processors;
        topo.l3_group_count       = ctx.l3_group_count;
        topo.is_asymmetric_vcache = ctx.is_asymmetric_vcache;
        topo.vcache_ccd_mask      = ctx.vcache_ccd_mask;
        topo.other_ccd_mask       = ctx.other_ccd_mask;
        topo.is_amd_cpu           = ctx.is_amd_cpu;
        topo.is_hybrid_pe         = false;
        topo.p_core_mask          = 0;
        topo.e_core_mask          = 0;
        topo.p_physical_cores     = 0;
        topo.e_physical_cores     = 0;
        topo.p_logical_count      = 0;
        topo.e_logical_count      = 0;
    }

    g_sched = SchedulerStateV314{};
    g_sched.exe_base             = ctx.exe_base;
    g_sched.log_fn               = ctx.log_fn;
    g_sched.is_amd_cpu           = topo.is_amd_cpu;
    g_sched.is_asymmetric_vcache = topo.is_asymmetric_vcache;
    g_sched.l3_group_count       = topo.l3_group_count;
    g_sched.p_core_mask          = topo.p_core_mask;
    g_sched.e_core_mask          = topo.e_core_mask;
    g_sched.p_physical_cores     = topo.p_physical_cores;
    g_sched.e_physical_cores     = topo.e_physical_cores;
    g_sched.p_logical_count      = topo.p_logical_count;
    g_sched.e_logical_count      = topo.e_logical_count;
    g_sched.physical_cores       = topo.physical_cores;
    g_sched.logical_processors   = topo.logical_processors;

    g_sched.wakefix_on         = mts_env_bool(L"MTS_OPT_WAKEFIX", false);
    g_sched.taskslab_on        = mts_env_bool(L"MTS_OPT_TASKSLAB", false);
    g_sched.affinity_on        = mts_env_bool(L"MTS_OPT_AFFINITY", false);
    g_sched.strict_affinity    = mts_env_bool(L"MTS_STRICT_AFFINITY", false);
    g_sched.symmetric_ccd_pin  = mts_env_bool(L"MTS_SYMMETRIC_CCD_PIN", false);
    g_sched.belownormal_lowest = mts_env_bool(L"MTS_BELOWNORMAL_LOWEST", false);
    const int32_t zen_mode     = parse_zen_spin_mode_env();
    g_sched.ttas_on            = mts_env_bool(L"MTS_OPT_TTAS", false);
    const int32_t raw_smt      = mts_env_int(L"MTS_SMT_THREADS", 0);
    const bool smt_requested   = is_smt_threads_env_present() || g_sched.affinity_on;
    const int32_t bn_env       = mts_env_int(L"MTS_BELOWNORMAL_MAX", 0);
    g_sched.midtick_hz         = mts_env_int(L"MTS_MIDTICK_RENDER_HZ", -1);

    g_sched.plan = compute_v314_topology_plan(
        topo,
        g_sched.affinity_on,
        smt_requested,
        raw_smt,
        bn_env,
        zen_mode,
        g_sched.symmetric_ccd_pin,
        g_sched.belownormal_lowest);

    g_sched.vcache_ccd_mask = g_sched.plan.primary_mask;
    g_sched.other_ccd_mask  = g_sched.plan.offload_mask;
    g_sched.smt_threads     = g_sched.plan.effective_cpu_count;
    g_sched.zen_spin_on     = g_sched.plan.zen_spin_on;

    const bool s6_pregate_need =
        mts_env_bool(L"MTS_OPT_S6_RENDER", false) ||
        (mts_env_int(L"MTS_RENDER_FAST_HZ", -1) >= 0);

    const bool any = g_sched.wakefix_on ||
                     g_sched.taskslab_on ||
                     g_sched.affinity_on ||
                     g_sched.zen_spin_on ||
                     g_sched.ttas_on ||
                     (g_sched.smt_threads > 0) ||
                     (g_sched.midtick_hz >= 0) ||
                     s6_pregate_need;

    g_sched.any_enabled = any;
    res.enabled = any;
    if (!any) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled");
        return res;
    }

    if (!ctx.exe_base) {
        std::snprintf(res.summary, sizeof(res.summary), "missing exe_base");
        return res;
    }

    // Resolve Stellaris v3.14 CRT & string/task helpers
    g_sched.crt_mtx_lock      = reinterpret_cast<CrtMtxFn>(ctx.exe_base + sched_rva::kCrtMtxLock);
    g_sched.crt_mtx_unlock    = reinterpret_cast<CrtMtxFn>(ctx.exe_base + sched_rva::kCrtMtxUnlock);
    g_sched.crt_cnd_signal    = reinterpret_cast<CrtCndFn>(ctx.exe_base + sched_rva::kCrtCndSignal);
    g_sched.crt_cnd_broadcast = reinterpret_cast<CrtCndFn>(ctx.exe_base + sched_rva::kCrtCndBroadcast);
    g_sched.crt_cnd_wait      = reinterpret_cast<CrtCndWaitFn>(ctx.exe_base + sched_rva::kCrtCndWait);
    g_sched.crt_op_new        = reinterpret_cast<CrtOpNewFn>(ctx.exe_base + sched_rva::kCrtOpNew);
    g_sched.std_str_assign    = reinterpret_cast<StdStringAssignFn>(ctx.exe_base + sched_rva::kStdStringAssign);
    g_sched.std_str_destroy   = reinterpret_cast<StdStringDestroyFn>(ctx.exe_base + sched_rva::kStdStringDestroy);
    g_sched.pdx_func_assign   = reinterpret_cast<PdxFuncAssignFn>(ctx.exe_base + sched_rva::kPdxFuncAssign);
    g_sched.wg_push_task      = reinterpret_cast<WaitGroupPushTaskFn>(ctx.exe_base + sched_rva::kWaitGroupPushTask);

    if (g_sched.wakefix_on || g_sched.zen_spin_on) {
        g_sched.threads = static_cast<SchedThreadState*>(
            VirtualAlloc(nullptr, sizeof(SchedThreadState) * kMaxSchedThreads,
                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        g_sched.tls_idx = TlsAlloc();
        if (g_sched.tls_idx != TLS_OUT_OF_INDEXES) {
            g_sched.fast_teb_tls = probe_fast_teb_tls(g_sched.tls_idx);
        }
    }

    const HookTxMark mod_tx = mts_hook_tx_begin();

    // ------------------------------------------------------------------------
    // 2. MTS_OPT_TASKSLAB (installs consumer ReleaseCTask before AllocCTask)
    // ------------------------------------------------------------------------
    if (g_sched.taskslab_on) {
        g_sched.taskslab_on = false;
        if (g_sched.task_recycler.init(&destroy_ctask_via_vtable, nullptr)) {
            const HookTxMark slab_tx = mts_hook_tx_begin();
            const uint32_t ok_before = g_sched.hooks_ok;
            const bool ok_r = install_sched_detour(
                "Sched314_ReleaseCTask", sched_rva::kReleaseCTask,
                &hk_ReleaseCTask, &g_sched.orig_release_ctask,
                kSigReleaseCTask, sizeof(kSigReleaseCTask));
            const bool ok_a = ok_r && install_sched_detour(
                "Sched314_AllocCTask", sched_rva::kAllocCTask,
                &hk_AllocCTask, &g_sched.orig_alloc_ctask,
                kSigAllocCTask, sizeof(kSigAllocCTask));
            if (ok_r && ok_a) {
                g_sched.taskslab_on = true;
            } else {
                mts_hook_tx_rollback(slab_tx);
                g_sched.hooks_ok           = ok_before;
                g_sched.orig_release_ctask = nullptr;
                g_sched.orig_alloc_ctask   = nullptr;
                g_sched.task_recycler.shutdown(false);
            }
        } else {
            ++g_sched.hooks_failed;
        }
    }

    // ------------------------------------------------------------------------
    // 1. MTS_OPT_WAKEFIX (installs WorkerLoop & TryStealTask before producers)
    // ------------------------------------------------------------------------
    if (g_sched.wakefix_on) {
        g_sched.wakefix_on = false;
        if (g_sched.mpmc_ring.init(LockFreeMpmcTaskRing::kDefaultCapacity)) {
            const HookTxMark wake_tx = mts_hook_tx_begin();
            const uint32_t ok_before = g_sched.hooks_ok;
            const bool ok_w = install_sched_detour(
                "Sched314_WorkerLoop", sched_rva::kWorkerLoop,
                &hk_WorkerLoop, &g_sched.orig_worker_loop,
                kSigWorkerLoop, sizeof(kSigWorkerLoop));
            const bool ok_s = ok_w && install_sched_detour(
                "Sched314_TryStealTask", sched_rva::kTryStealTask,
                &hk_TryStealTask, &g_sched.orig_try_steal,
                kSigTryStealTask, sizeof(kSigTryStealTask));
            const bool ok_b = ok_s && install_sched_detour(
                "Sched314_SubmitBatchTask", sched_rva::kSubmitBatchTask,
                &hk_SubmitBatchTask, &g_sched.orig_submit_batch,
                kSigSubmitBatchTask, sizeof(kSigSubmitBatchTask));
            const bool ok_1 = ok_b && install_sched_detour(
                "Sched314_SubmitSingleTask", sched_rva::kSubmitSingleTask,
                &hk_SubmitSingleTask, &g_sched.orig_submit_single,
                kSigSubmitSingleTask, sizeof(kSigSubmitSingleTask));
            if (ok_w && ok_s && ok_b && ok_1) {
                g_sched.wakefix_on = true;
            } else {
                mts_hook_tx_rollback(wake_tx);
                g_sched.hooks_ok           = ok_before;
                g_sched.orig_worker_loop   = nullptr;
                g_sched.orig_try_steal     = nullptr;
                g_sched.orig_submit_batch  = nullptr;
                g_sched.orig_submit_single = nullptr;
                g_sched.mpmc_ring.shutdown(false);
            }
        } else {
            ++g_sched.hooks_failed;
        }
    }

    // ------------------------------------------------------------------------
    // 3. MTS_OPT_AFFINITY & MTS_SMT_THREADS
    // ------------------------------------------------------------------------
    if (g_sched.smt_threads > 0 || g_sched.affinity_on) {
        if (g_sched.smt_threads > 0) {
            install_sched_detour(
                "Sched314_GetCpuCount", sched_rva::kGetCpuCount,
                &hk_GetCpuCount, &g_sched.orig_get_cpu_count,
                kSigGetCpuCount, sizeof(kSigGetCpuCount));
        }
        install_sched_detour(
            "Sched314_AddWorkers", sched_rva::kAddWorkers,
            &hk_AddWorkers, &g_sched.orig_add_workers,
            kSigAddWorkers, sizeof(kSigAddWorkers));
    }

    if (g_sched.affinity_on) {
        init_cpu_set_tables();

        install_sched_detour(
            "Sched314_PdxTaskInit", sched_rva::kPdxTaskInit,
            &hk_PdxTaskInit, &g_sched.orig_pdx_task_init,
            kSigPdxTaskInit, sizeof(kSigPdxTaskInit));
        install_sched_detour(
            "Sched314_WorkerTrampoline", sched_rva::kWorkerTrampoline,
            &hk_WorkerTrampoline, &g_sched.orig_worker_trampoline,
            kSigWorkerTrampoline, sizeof(kSigWorkerTrampoline));
        install_sched_detour(
            "Sched314_SetThreadPrio", sched_rva::kSetThreadPriorityPdx,
            &hk_SetThreadPriorityPdx, &g_sched.orig_set_prio_pdx,
            kSigSetThreadPriorityPdx, sizeof(kSigSetThreadPriorityPdx));
    }

    // ------------------------------------------------------------------------
    // 4. MTS_OPT_ZEN_SPIN
    // ------------------------------------------------------------------------
    if (g_sched.zen_spin_on) {
        install_sched_detour(
            "Sched314_WaitGroupWait", sched_rva::kWaitGroupWait,
            &hk_WaitGroupWait, &g_sched.orig_waitgroup_wait,
            kSigWaitGroupWait, sizeof(kSigWaitGroupWait));
    }

    // ------------------------------------------------------------------------
    // 5. MTS_OPT_TTAS (7 zero-overflow in-place CRWSpinLock writer patches)
    // ------------------------------------------------------------------------
    if (g_sched.ttas_on) {
        for (const auto& pd : kTtasPatchDescriptors) {
            install_sched_patch(pd.name, pd.rva, pd.expected_bytes, pd.patch_bytes, pd.len);
        }
    }

    // ------------------------------------------------------------------------
    // 6. MTS_MIDTICK_RENDER_HZ (+ S6 pre-gate on ShouldRenderMidTick 0x00161940)
    // ------------------------------------------------------------------------
    if (g_sched.midtick_hz >= 0) {
        LARGE_INTEGER freq{};
        QueryPerformanceFrequency(&freq);
        g_sched.midtick_gate.configure(g_sched.midtick_hz, freq.QuadPart);

        install_sched_detour(
            "Sched314_ShouldRenderMidTick", sched_rva::kShouldRenderMidTick,
            &hk_ShouldRenderMidTick, &g_sched.orig_should_render_mid,
            kSigShouldRenderMidTick, sizeof(kSigShouldRenderMidTick));
        install_sched_detour(
            "Sched314_MidTickRender", sched_rva::kMidTickRender,
            &hk_MidTickRender, &g_sched.orig_midtick_render,
            kSigMidTickRender, sizeof(kSigMidTickRender));
    } else if (s6_pregate_need) {
        g_sched.midtick_gate.target_hz = -1;
        install_sched_detour(
            "Sched314_ShouldRenderMidTick", sched_rva::kShouldRenderMidTick,
            &hk_ShouldRenderMidTick, &g_sched.orig_should_render_mid,
            kSigShouldRenderMidTick, sizeof(kSigShouldRenderMidTick));
    }

    if (g_sched.hooks_failed > 0u) {
        mts_hook_tx_rollback(mod_tx);
        g_sched.mpmc_ring.shutdown(false);
        g_sched.task_recycler.shutdown(false);
        g_sched.orig_submit_batch      = nullptr;
        g_sched.orig_submit_single     = nullptr;
        g_sched.orig_try_steal         = nullptr;
        g_sched.orig_worker_loop       = nullptr;
        g_sched.orig_alloc_ctask       = nullptr;
        g_sched.orig_release_ctask     = nullptr;
        g_sched.orig_get_cpu_count     = nullptr;
        g_sched.orig_pdx_task_init     = nullptr;
        g_sched.orig_add_workers       = nullptr;
        g_sched.orig_worker_trampoline = nullptr;
        g_sched.orig_set_prio_pdx      = nullptr;
        g_sched.orig_waitgroup_wait    = nullptr;
        g_sched.orig_should_render_mid = nullptr;
        g_sched.orig_midtick_render    = nullptr;
        g_sched.wakefix_on             = false;
        g_sched.taskslab_on            = false;
        g_sched.affinity_on            = false;
        g_sched.zen_spin_on            = false;
        g_sched.ttas_on                = false;
        g_sched.ttas_patches_ok        = 0u;
        g_sched.hooks_ok               = 0u;
    } else if (g_sched.affinity_on && should_pin_short_to_vcache() &&
               g_sched.vcache_ccd_mask != 0 && apply_thread_pin(GetCurrentThread(), true))
    {
        InterlockedIncrement(&g_sched.pinned_main_calls);
    }

    res.hooks_ok     = g_sched.hooks_ok;
    res.hooks_failed = g_sched.hooks_failed;
    res.installed    = (g_sched.hooks_ok > 0u && g_sched.hooks_failed == 0u);

    const int32_t p_cap_report = (g_sched.plan.short_vcache_workers == 0xFFFFFFFFu)
                                     ? -1
                                     : static_cast<int32_t>(g_sched.plan.short_vcache_workers);

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "v314 wakefix=%d taskslab=%d affinity=%d(strict=%d,asym=%d,hybrid=%d) smt=%d(auto=%d,long_cap=%d,p_cap=%d) zenspin=%d(mode=%d) ttas=%d(%u/7) midtick_hz=%d",
        g_sched.wakefix_on ? 1 : 0,
        g_sched.taskslab_on ? 1 : 0,
        g_sched.affinity_on ? 1 : 0,
        g_sched.strict_affinity ? 1 : 0,
        g_sched.is_asymmetric_vcache ? 1 : 0,
        g_sched.plan.is_hybrid_pe ? 1 : 0,
        g_sched.smt_threads,
        g_sched.plan.smt_is_auto ? 1 : 0,
        g_sched.plan.long_pool_cap,
        p_cap_report,
        g_sched.zen_spin_on ? 1 : 0,
        g_sched.plan.zen_spin_mode,
        g_sched.ttas_on ? 1 : 0,
        g_sched.ttas_patches_ok,
        g_sched.midtick_hz);

    if (ctx.log_fn) {
        ctx.log_fn("opt_v314_scheduler: %s | amd=%d hybrid_pe=%d p=%uC/%uT(0x%llx) e=%uC/%uT(0x%llx) cpusets(pri=%lu,off=%lu)",
                   res.summary,
                   g_sched.is_amd_cpu ? 1 : 0,
                   g_sched.plan.is_hybrid_pe ? 1 : 0,
                   g_sched.p_physical_cores,
                   g_sched.p_logical_count,
                   static_cast<unsigned long long>(g_sched.p_core_mask),
                   g_sched.e_physical_cores,
                   g_sched.e_logical_count,
                   static_cast<unsigned long long>(g_sched.e_core_mask),
                   static_cast<unsigned long>(g_sched.vcache_cpuset_cnt),
                   static_cast<unsigned long>(g_sched.other_cpuset_cnt));
    }

    return res;
}

void shutdown_opt_scheduler(bool process_terminating) {
    if (!g_sched.any_enabled) {
        return;
    }
    g_sched.mpmc_ring.shutdown(process_terminating);
    g_sched.task_recycler.shutdown(process_terminating);
    if (!process_terminating) {
        if (g_sched.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_sched.tls_idx);
            g_sched.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_sched.threads) {
            VirtualFree(g_sched.threads, 0, MEM_RELEASE);
            g_sched.threads = nullptr;
        }
    }
}

void append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_sched.any_enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    uint64_t mpmc_enqueued      = 0;
    uint64_t mpmc_worker_ran    = 0;
    uint64_t mpmc_stolen_ran    = 0;
    uint64_t wake_signals       = 0;
    uint64_t wake_broadcasts    = 0;
    uint64_t wake_skipped_awake = 0;
    uint64_t spin_calls         = 0;
    uint64_t spin_yields        = 0;

    if (g_sched.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            static_cast<uint32_t>(InterlockedCompareExchange(&g_sched.thread_count, 0, 0)),
            kMaxSchedThreads);
        for (uint32_t i = 0; i < nt; ++i) {
            const auto& t = g_sched.threads[i];
            mpmc_enqueued      += t.mpmc_enqueued;
            mpmc_worker_ran    += t.mpmc_worker_ran;
            mpmc_stolen_ran    += t.mpmc_stolen_ran;
            wake_signals       += t.wake_signals;
            wake_broadcasts    += t.wake_broadcasts;
            wake_skipped_awake += t.wake_skipped_awake;
            spin_calls         += t.spin_calls;
            spin_yields        += t.spin_yields;
        }
    }

    const LockFreeCTaskRecycler::Stats rec_st =
        g_sched.taskslab_on ? g_sched.task_recycler.get_stats() : LockFreeCTaskRecycler::Stats{};
    const double midtick_ms =
        (g_sched.midtick_gate.qpc_freq > 0)
            ? (static_cast<double>(g_sched.midtick_gate.render_qpc_total) * 1000.0 /
               static_cast<double>(g_sched.midtick_gate.qpc_freq))
            : 0.0;

    const int32_t p_cap_report = (g_sched.plan.short_vcache_workers == 0xFFFFFFFFu)
                                     ? -1
                                     : static_cast<int32_t>(g_sched.plan.short_vcache_workers);

    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"target\": \"v3.14\", \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"wakefix\": {\"on\": %s, \"enqueued\": %llu, \"worker_ran\": %llu, \"stolen_ran\": %llu, "
        "\"signals\": %llu, \"broadcasts\": %llu, \"skipped_redundant\": %llu}, "
        "\"taskslab\": {\"on\": %s, \"allocs\": %llu, \"frees\": %llu, \"batch_pops\": %llu, "
        "\"batch_pushes\": %llu, \"fb_allocs\": %llu, \"fb_frees\": %llu}, "
        "\"affinity\": {\"on\": %s, \"smt\": %d, \"smt_auto\": %s, \"bn_cap\": %d, \"p_worker_cap\": %d, \"pin_main\": %ld, "
        "\"pin_n\": %ld, \"pin_bn\": %ld, \"unpinned_overflow\": %ld, \"bn_capped\": %ld, \"bn_low\": %ld}, "
        "\"hybrid_topology\": {\"is_hybrid_pe\": %s, \"is_amd_cpu\": %s, \"p_physical_cores\": %u, \"e_physical_cores\": %u, "
        "\"p_logical_count\": %u, \"e_logical_count\": %u, \"p_core_mask\": \"0x%llx\", \"e_core_mask\": \"0x%llx\"}, "
        "\"zenspin\": {\"on\": %s, \"mode\": %d, \"auto_gated_off\": %s, \"calls\": %llu, \"yields\": %llu}, "
        "\"ttas\": {\"on\": %s, \"patches\": %u}, "
        "\"midtick\": {\"hz\": %d, \"allowed\": %llu, \"throttled\": %llu, \"render_ms\": %.2f}}",
        g_sched.hooks_ok,
        g_sched.hooks_failed,
        g_sched.wakefix_on ? "true" : "false",
        static_cast<unsigned long long>(mpmc_enqueued),
        static_cast<unsigned long long>(mpmc_worker_ran),
        static_cast<unsigned long long>(mpmc_stolen_ran),
        static_cast<unsigned long long>(wake_signals),
        static_cast<unsigned long long>(wake_broadcasts),
        static_cast<unsigned long long>(wake_skipped_awake),
        g_sched.taskslab_on ? "true" : "false",
        static_cast<unsigned long long>(rec_st.pop_hits),
        static_cast<unsigned long long>(rec_st.push_recycled),
        static_cast<unsigned long long>(rec_st.batch_pops),
        static_cast<unsigned long long>(rec_st.batch_pushes),
        static_cast<unsigned long long>(rec_st.pop_misses),
        static_cast<unsigned long long>(rec_st.push_overflow),
        g_sched.affinity_on ? "true" : "false",
        g_sched.smt_threads,
        g_sched.plan.smt_is_auto ? "true" : "false",
        g_sched.plan.long_pool_cap,
        p_cap_report,
        static_cast<long>(g_sched.pinned_main_calls),
        static_cast<long>(g_sched.pinned_normal_workers),
        static_cast<long>(g_sched.pinned_bn_workers),
        static_cast<long>(g_sched.unpinned_overflow_workers),
        static_cast<long>(g_sched.bn_workers_capped),
        static_cast<long>(g_sched.bn_priority_lowered),
        g_sched.plan.is_hybrid_pe ? "true" : "false",
        g_sched.is_amd_cpu ? "true" : "false",
        g_sched.p_physical_cores,
        g_sched.e_physical_cores,
        g_sched.p_logical_count,
        g_sched.e_logical_count,
        static_cast<unsigned long long>(g_sched.p_core_mask),
        static_cast<unsigned long long>(g_sched.e_core_mask),
        g_sched.zen_spin_on ? "true" : "false",
        g_sched.plan.zen_spin_mode,
        g_sched.plan.zen_spin_auto_off ? "true" : "false",
        static_cast<unsigned long long>(spin_calls),
        static_cast<unsigned long long>(spin_yields),
        g_sched.ttas_on ? "true" : "false",
        g_sched.ttas_patches_ok,
        g_sched.midtick_hz,
        static_cast<unsigned long long>(g_sched.midtick_gate.allowed_count),
        static_cast<unsigned long long>(g_sched.midtick_gate.throttled_count),
        midtick_ms);
}

bool run_v314_scheduler_topology_policy_selftest() noexcept {
    static uint32_t s_pri_pins      = 0;
    static uint32_t s_off_pins      = 0;
    static uint64_t s_last_pri_mask = 0;
    static uint64_t s_last_off_mask = 0;

    auto mock_pin = [](bool to_primary, uint64_t mask) noexcept -> bool {
        if (to_primary) {
            ++s_pri_pins;
            s_last_pri_mask = mask;
        } else {
            ++s_off_pins;
            s_last_off_mask = mask;
        }
        return true;
    };
    auto mock_init  = []() -> uint8_t { return 1u; };
    auto mock_tramp = [](void*) -> uint32_t { return 0u; };
    auto mock_add   = [](void*, int32_t cnt) -> int32_t { return cnt; };
    auto mock_prio  = [](int32_t) -> int32_t { return 0; };
    auto mock_cpus  = []() -> uint32_t { return 99u; };

    static_assert(sched_rva::kLongTaskPool > sched_rva::kShortTaskPool &&
                  (sched_rva::kLongTaskPool - sched_rva::kShortTaskPool) == 0x300u,
                  "Short/Long pools are contiguous 0x300B globals");
    alignas(64) uint8_t fake_pools[0x700] = {};
    const uintptr_t base = reinterpret_cast<uintptr_t>(fake_pools) - sched_rva::kShortTaskPool;
    uint8_t* short_pool  = fake_pools;
    uint8_t* long_pool   = fake_pools + (sched_rva::kLongTaskPool - sched_rva::kShortTaskPool);

    auto setup = [&](const CpuTopologyInfo& topo, int32_t raw_smt, int32_t zen_mode, bool sym_pin, bool bn_low) {
        g_sched = SchedulerStateV314{};
        g_sched.exe_base              = base;
        g_sched.affinity_on           = true;
        g_sched.is_amd_cpu            = topo.is_amd_cpu;
        g_sched.is_asymmetric_vcache  = topo.is_asymmetric_vcache;
        g_sched.l3_group_count        = topo.l3_group_count;
        g_sched.symmetric_ccd_pin     = sym_pin;
        g_sched.belownormal_lowest    = bn_low;
        g_sched.plan                  = compute_v314_topology_plan(topo, true, true, raw_smt, 0, zen_mode, sym_pin, bn_low);
        g_sched.vcache_ccd_mask       = g_sched.plan.primary_mask;
        g_sched.other_ccd_mask        = g_sched.plan.offload_mask;
        g_sched.smt_threads           = g_sched.plan.effective_cpu_count;
        g_sched.zen_spin_on           = g_sched.plan.zen_spin_on;
        g_sched.test_pin_intercept_fn = +mock_pin;
        g_sched.orig_pdx_task_init    = +mock_init;
        g_sched.orig_worker_trampoline= +mock_tramp;
        g_sched.orig_add_workers      = +mock_add;
        g_sched.orig_set_prio_pdx     = +mock_prio;
        g_sched.orig_get_cpu_count    = +mock_cpus;
        *reinterpret_cast<int32_t*>(short_pool + sched_rva::kPoolWorkerCountOff) = 0;
        *reinterpret_cast<int32_t*>(long_pool + sched_rva::kPoolWorkerCountOff)  = 0;
        s_pri_pins = 0;
        s_off_pins = 0;
        s_last_pri_mask = 0;
        s_last_off_mask = 0;
    };

    const int saved_prio = GetThreadPriority(GetCurrentThread());
    bool ok = true;

    // 1. i7-14700HX (8P/16T + 12E/12T = 20C/28T): auto SMT=16, 15 ShortTask -> p_core_mask, 8 LongTask -> e_core_mask @ BELOW_NORMAL
    {
        CpuTopologyInfo t{};
        t.is_amd_cpu         = false;
        t.physical_cores     = 20u;
        t.logical_processors = 28u;
        t.l3_group_count     = 1u;
        t.vcache_ccd_mask    = 0x0FFFFFFFull;
        t.is_hybrid_pe       = true;
        t.p_core_mask        = 0x0000FFFFull;
        t.e_core_mask        = 0x0FFF0000ull;
        t.p_physical_cores   = 8u;
        t.e_physical_cores   = 12u;
        t.p_logical_count    = 16u;
        t.e_logical_count    = 12u;
        setup(t, 0, 1, false, true);

        if (hk_GetCpuCount() != 16u || g_sched.zen_spin_on || !g_sched.plan.zen_spin_auto_off ||
            hk_AddWorkers(short_pool, 27) != 15 || hk_AddWorkers(long_pool, 27) != 8)
        {
            ok = false;
        }
        hk_PdxTaskInit();
        void* w_short = short_pool;
        void* w_long  = long_pool;
        for (int i = 0; i < 15; ++i) hk_WorkerTrampoline(&w_short);
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
        for (int i = 0; i < 8; ++i) hk_WorkerTrampoline(&w_long);

        if (g_sched.pinned_main_calls != 1 ||
            g_sched.pinned_normal_workers != 15 ||
            g_sched.unpinned_overflow_workers != 0 ||
            g_sched.pinned_bn_workers != 8 ||
            s_last_pri_mask != 0x0000FFFFull ||
            s_last_off_mask != 0x0FFF0000ull ||
            GetThreadPriority(GetCurrentThread()) != THREAD_PRIORITY_BELOW_NORMAL)
        {
            ok = false;
        }
    }

    // 2. Core Ultra 7 270K Plus (8P/8T + 16E/16T = 24C/24T): auto SMT=16 -> first 7 ShortTask on p_core_mask, 8 overflow unpinned @ NORMAL!
    {
        CpuTopologyInfo t{};
        t.is_amd_cpu         = false;
        t.physical_cores     = 24u;
        t.logical_processors = 24u;
        t.l3_group_count     = 1u;
        t.vcache_ccd_mask    = 0x00FFFFFFull;
        t.is_hybrid_pe       = true;
        t.p_core_mask        = 0x000000FFull;
        t.e_core_mask        = 0x00FFFF00ull;
        t.p_physical_cores   = 8u;
        t.e_physical_cores   = 16u;
        t.p_logical_count    = 8u;
        t.e_logical_count    = 16u;
        setup(t, 0, 1, false, false);

        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
        hk_PdxTaskInit();
        hk_AddWorkers(short_pool, 15);
        void* w_short = short_pool;
        for (int i = 0; i < 15; ++i) hk_WorkerTrampoline(&w_short);

        if (hk_GetCpuCount() != 16u ||
            g_sched.pinned_main_calls != 1 ||
            g_sched.pinned_normal_workers != 7 ||
            g_sched.unpinned_overflow_workers != 8 ||
            GetThreadPriority(GetCurrentThread()) != THREAD_PRIORITY_NORMAL ||
            s_last_pri_mask != 0x000000FFull)
        {
            ok = false;
        }
    }

    // 3. i5-13600K (6P/12T + 8E/8T = 14C/20T): auto SMT=14 -> first 11 ShortTask on p_core_mask, 2 overflow unpinned, 8 LongTask on e_core_mask!
    {
        CpuTopologyInfo t{};
        t.is_amd_cpu         = false;
        t.physical_cores     = 14u;
        t.logical_processors = 20u;
        t.l3_group_count     = 1u;
        t.vcache_ccd_mask    = 0x000FFFFFull;
        t.is_hybrid_pe       = true;
        t.p_core_mask        = 0x00000FFFull;
        t.e_core_mask        = 0x000FF000ull;
        t.p_physical_cores   = 6u;
        t.e_physical_cores   = 8u;
        t.p_logical_count    = 12u;
        t.e_logical_count    = 8u;
        setup(t, 0, 1, false, false);

        hk_PdxTaskInit();
        hk_AddWorkers(short_pool, 19);
        void* w_short = short_pool;
        for (int i = 0; i < 13; ++i) hk_WorkerTrampoline(&w_short);

        if (hk_GetCpuCount() != 14u ||
            g_sched.plan.short_pool_cap != 13 ||
            g_sched.plan.long_pool_cap != 8 ||
            g_sched.pinned_normal_workers != 11 ||
            g_sched.unpinned_overflow_workers != 2)
        {
            ok = false;
        }
    }

    SetThreadPriority(GetCurrentThread(), saved_prio);
    g_sched = SchedulerStateV314{};
    return ok;
}

} // namespace mts::v314
