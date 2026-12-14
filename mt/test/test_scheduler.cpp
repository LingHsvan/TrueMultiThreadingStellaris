#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/opt_scheduler.h"

namespace mts {
bool run_scheduler_topology_policy_selftest();
}

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            ++g_pass;                                                              \
        } else {                                                                   \
            ++g_fail;                                                              \
            std::printf("  [FAIL] %s (line %d)\n", msg, __LINE__);                 \
        }                                                                          \
    } while (0)

static int64_t qpc_now() {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

static int64_t qpc_freq() {
    LARGE_INTEGER li;
    QueryPerformanceFrequency(&li);
    return li.QuadPart;
}

// ============================================================================
// Test 1: LockFreeTaskSlab 12-Thread Stress + Cross-Thread Producer/Consumer
// ============================================================================
static void test_taskslab_stress() {
    std::printf("\n[TEST 1] LockFreeTaskSlab 12-thread stress + cross-thread frees + alignment\n");

    mts::LockFreeTaskSlab slab;
    CHECK(slab.init(), "LockFreeTaskSlab::init()");

    // 1A. Fallback & foreign-pointer safety
    CHECK(slab.try_alloc(0, 64) == nullptr, "size==0 returns nullptr (fallback)");
    CHECK(slab.try_alloc(257, 64) == nullptr, "size>256 returns nullptr (fallback)");
    CHECK(slab.try_alloc(64, 128) == nullptr, "align>64 returns nullptr (fallback)");
    void* foreign = std::malloc(128);
    CHECK(!slab.owns_ptr(foreign), "foreign ptr not owned");
    CHECK(!slab.try_free(foreign), "try_free(foreign) returns false (delegates to orig)");
    std::free(foreign);

    // 1B. 12 threads x 100,000 ops = 1,200,000 concurrent alloc/verify/free ops
    constexpr int kThreads = 12;
    constexpr int kOpsPerThread = 100000;
    std::atomic<uint64_t> bad_align{0};
    std::atomic<uint64_t> bad_magic{0};
    std::atomic<uint64_t> null_alloc{0};

    const int64_t t0 = qpc_now();
    {
        std::vector<std::thread> workers;
        workers.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t]() {
                constexpr int kBatch = 32;
                void* ptrs[kBatch];
                uint64_t tags[kBatch];
                for (int round = 0; round < kOpsPerThread / kBatch; ++round) {
                    for (int i = 0; i < kBatch; ++i) {
                        const size_t sz = (i % 3 == 0) ? 64u : ((i % 3 == 1) ? 128u : 256u);
                        void* p = slab.try_alloc(sz, 64u);
                        if (!p) {
                            null_alloc.fetch_add(1, std::memory_order_relaxed);
                            ptrs[i] = nullptr;
                            continue;
                        }
                        if ((reinterpret_cast<uintptr_t>(p) & 63ULL) != 0) {
                            bad_align.fetch_add(1, std::memory_order_relaxed);
                        }
                        const uint64_t tag = (static_cast<uint64_t>(t + 1) << 48) ^
                                             (static_cast<uint64_t>(round) << 16) ^
                                             static_cast<uint64_t>(i);
                        auto* u = static_cast<uint64_t*>(p);
                        u[0] = tag;
                        u[(sz / 8u) - 1u] = ~tag;
                        ptrs[i] = p;
                        tags[i] = tag;
                    }
                    for (int i = kBatch - 1; i >= 0; --i) {
                        if (!ptrs[i]) continue;
                        const size_t sz = (i % 3 == 0) ? 64u : ((i % 3 == 1) ? 128u : 256u);
                        auto* u = static_cast<uint64_t*>(ptrs[i]);
                        if (u[0] != tags[i] || u[(sz / 8u) - 1u] != ~tags[i]) {
                            bad_magic.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (!slab.try_free(ptrs[i])) {
                            bad_magic.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }
            });
        }
        for (auto& w : workers) w.join();
    }
    const double ms_local = static_cast<double>(qpc_now() - t0) * 1000.0 / static_cast<double>(qpc_freq());
    const double ns_per_pair = (ms_local * 1e6) / static_cast<double>(kThreads * kOpsPerThread);
    std::printf("  12T x 100k = 1.2M alloc+free pairs: %.2f ms (%.2f ns/pair aggregate)\n", ms_local, ns_per_pair);

    CHECK(null_alloc.load() == 0, "12T stress: zero null allocs");
    CHECK(bad_align.load() == 0,  "12T stress: 100% 64B alignment");
    CHECK(bad_magic.load() == 0,  "12T stress: zero memory corruption");

    // 1C. Cross-thread Producer -> Consumer (Main allocates, Workers free!)
    // 2 producers x 200,000 items = 400,000 cross-thread alloc->free transfers across 10 consumers
    constexpr int kProducers = 2;
    constexpr int kConsumers = 10;
    constexpr int kItemsPerProd = 200000;
    constexpr uint32_t kRingCap = 16384u; // power of 2
    struct Item {
        void*    ptr;
        uint64_t tag;
        uint32_t sz;
    };
    struct SpscRing {
        std::atomic<uint32_t> write{0};
        uint8_t pad0[60];
        std::atomic<uint32_t> read{0};
        uint8_t pad1[60];
        Item buf[kRingCap];
    };
    auto* rings = new SpscRing[kConsumers];
    std::atomic<int> prod_done{0};
    std::atomic<uint64_t> x_consumed{0};
    std::atomic<uint64_t> x_corrupt{0};
    std::atomic<uint64_t> x_bad_align{0};

    const int64_t t1 = qpc_now();
    std::vector<std::thread> prod_threads;
    std::vector<std::thread> cons_threads;

    for (int c = 0; c < kConsumers; ++c) {
        cons_threads.emplace_back([&, c]() {
            SpscRing& r = rings[c];
            for (;;) {
                uint32_t rd = r.read.load(std::memory_order_relaxed);
                uint32_t wr = r.write.load(std::memory_order_acquire);
                if (rd == wr) {
                    if (prod_done.load(std::memory_order_acquire) == kProducers) {
                        wr = r.write.load(std::memory_order_acquire);
                        if (rd == wr) break;
                    }
                    _mm_pause();
                    continue;
                }
                Item it = r.buf[rd & (kRingCap - 1u)];
                r.read.store(rd + 1u, std::memory_order_release);

                auto* u = static_cast<uint64_t*>(it.ptr);
                if (u[0] != it.tag || u[(it.sz / 8u) - 1u] != ~it.tag) {
                    x_corrupt.fetch_add(1, std::memory_order_relaxed);
                }
                if (!slab.try_free(it.ptr)) {
                    x_corrupt.fetch_add(1, std::memory_order_relaxed);
                }
                x_consumed.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    // Producer p feeds consumers [p*5 .. p*5+4] (each ring is strict SPSC!)
    for (int p = 0; p < kProducers; ++p) {
        prod_threads.emplace_back([&, p]() {
            const int c_base = p * (kConsumers / kProducers);
            const int c_cnt  = kConsumers / kProducers;
            for (int i = 0; i < kItemsPerProd; ++i) {
                const uint32_t sz = (i & 1) ? 128u : 64u;
                void* ptr = slab.try_alloc(sz, 64u);
                if (!ptr || (reinterpret_cast<uintptr_t>(ptr) & 63ULL) != 0) {
                    x_bad_align.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const uint64_t tag = (static_cast<uint64_t>(p + 1) << 40) | static_cast<uint64_t>(i);
                auto* u = static_cast<uint64_t*>(ptr);
                u[0] = tag;
                u[(sz / 8u) - 1u] = ~tag;

                SpscRing& r = rings[c_base + (i % c_cnt)];
                uint32_t full_spins = 0;
                for (;;) {
                    uint32_t wr = r.write.load(std::memory_order_relaxed);
                    uint32_t rd = r.read.load(std::memory_order_acquire);
                    if (wr - rd < kRingCap) {
                        r.buf[wr & (kRingCap - 1u)] = Item{ptr, tag, sz};
                        r.write.store(wr + 1u, std::memory_order_release);
                        break;
                    }
                    if (++full_spins <= 64u) {
                        _mm_pause();
                    } else {
                        SwitchToThread();
                    }
                }
            }
            prod_done.fetch_add(1, std::memory_order_release);
        });
    }

    for (auto& pt : prod_threads) pt.join();
    for (auto& ct : cons_threads) ct.join();
    delete[] rings;

    const double ms_x = static_cast<double>(qpc_now() - t1) * 1000.0 / static_cast<double>(qpc_freq());
    const mts::LockFreeTaskSlab::Stats st = slab.get_stats();
    std::printf("  Cross-thread 400k transfers (2P->10C): %.2f ms | total allocs=%llu frees=%llu batch_pops=%llu batch_pushes=%llu committed=%llu KiB\n",
                ms_x,
                static_cast<unsigned long long>(st.fast_allocs),
                static_cast<unsigned long long>(st.fast_frees),
                static_cast<unsigned long long>(st.batch_pops),
                static_cast<unsigned long long>(st.batch_pushes),
                static_cast<unsigned long long>(st.committed_bytes / 1024ULL));

    CHECK(x_consumed.load() == static_cast<uint64_t>(kProducers * kItemsPerProd), "cross-thread: all 400k consumed");
    CHECK(x_corrupt.load() == 0, "cross-thread: zero corruption");
    CHECK(x_bad_align.load() == 0, "cross-thread: 100% 64B alignment");
    CHECK(st.batch_pushes > 0 && st.batch_pops > 0, "cross-thread: global SLIST batch recycling exercised");
    CHECK(st.committed_bytes <= 32ULL * 1024ULL * 1024ULL, "cross-thread: committed memory bounded (reuse working!)");

    slab.shutdown(false);
}

// ============================================================================
// Test 2: Zen-Calibrated SpinWaitTask Logic
// ============================================================================
static void test_zen_spin_wait() {
    std::printf("\n[TEST 2] Zen-calibrated SpinWaitTask\n");

    volatile uint8_t state = 2;
    CHECK(mts::zen_spin_wait_state(&state) == 0, "immediate exit on state==2");
    state = 3;
    CHECK(mts::zen_spin_wait_state(&state) == 0, "immediate exit on state==3");
    CHECK(mts::zen_spin_wait_state(nullptr) == 0, "safe on nullptr");

    // Fast peer completion (~80 us -> should complete strictly inside PAUSE backoff with 0 yields!)
    volatile uint8_t fast_state = 1;
    std::atomic<bool> ready{false};
    std::thread peer_fast([&]() {
        ready.store(true, std::memory_order_release);
        const int64_t target = qpc_now() + (qpc_freq() / 12500); // ~80 us
        while (qpc_now() < target) _mm_pause();
        fast_state = 2;
    });
    while (!ready.load(std::memory_order_acquire)) _mm_pause();
    const uint64_t fast_yields = mts::zen_spin_wait_state(&fast_state, 45u, 1024u);
    peer_fast.join();
    std::printf("  Fast completion (~80 us): yields=%llu\n", static_cast<unsigned long long>(fast_yields));
    CHECK(fast_yields == 0, "80 us wait stays in user-mode PAUSE (0 SwitchToThread yields)");

    // Slow peer completion (~5 ms -> enters throttled SwitchToThread + 32x PAUSE fallback)
    volatile uint8_t slow_state = 1;
    ready.store(false);
    std::thread peer_slow([&]() {
        ready.store(true, std::memory_order_release);
        Sleep(5);
        slow_state = 2;
    });
    while (!ready.load(std::memory_order_acquire)) _mm_pause();
    const int64_t s0 = qpc_now();
    const uint64_t slow_yields = mts::zen_spin_wait_state(&slow_state, 45u, 1024u);
    const double slow_ms = static_cast<double>(qpc_now() - s0) * 1000.0 / static_cast<double>(qpc_freq());
    peer_slow.join();
    std::printf("  Slow completion (~5 ms): elapsed=%.2f ms, yields=%llu\n", slow_ms, static_cast<unsigned long long>(slow_yields));
    CHECK(slow_yields > 0 && slow_state == 2, "5 ms wait uses throttled SwitchToThread fallback and exits cleanly");
}

// ============================================================================
// Test 3: MidTickRenderGate Hz Limiter
// ============================================================================
static void test_midtick_render_gate() {
    std::printf("\n[TEST 3] MidTickRenderGate Hz limiter\n");

    const int64_t freq = qpc_freq();
    mts::MidTickRenderGate gate;

    // Disabled (-1)
    gate.configure(-1, freq);
    CHECK(gate.should_allow_peek(qpc_now()) && gate.try_acquire(qpc_now()), "hz=-1 allows unconditionally");

    // Suppressed (0)
    gate.configure(0, freq);
    for (int i = 0; i < 1000; ++i) {
        CHECK(!gate.should_allow_peek(qpc_now()), "hz=0 peek false");
        gate.try_acquire(qpc_now());
    }
    CHECK(gate.allowed_count == 0 && gate.throttled_count == 1000, "hz=0 blocks 100%");

    // 20 Hz (50 ms minimum interval) over 310 ms window -> expect 6..7 allowed renders
    gate.configure(20, freq);
    const int64_t start = qpc_now();
    const int64_t end   = start + (freq * 310) / 1000;
    int64_t prev_allowed = 0;
    bool spacing_ok = true;

    while (qpc_now() < end) {
        const int64_t now = qpc_now();
        if (gate.try_acquire(now)) {
            if (prev_allowed != 0 && (now - prev_allowed) < gate.min_interval_qpc) {
                spacing_ok = false;
            }
            prev_allowed = now;
        }
        SwitchToThread();
    }
    std::printf("  20 Hz over 310 ms: allowed=%llu throttled=%llu spacing_ok=%d\n",
                static_cast<unsigned long long>(gate.allowed_count),
                static_cast<unsigned long long>(gate.throttled_count),
                spacing_ok ? 1 : 0);
    CHECK(spacing_ok, "20 Hz enforces exact minimum QPC interval between renders");
    CHECK(gate.allowed_count >= 5 && gate.allowed_count <= 8, "20 Hz allows ~6-7 renders in 310 ms");
    CHECK(gate.throttled_count > 100, "20 Hz throttles excess mid-tick calls");
}

// ============================================================================
// Test 4: Smart Wakeup Engine (Half-Wakeup + Nested + Redundant Storm Fix)
// ============================================================================
struct MockWakeEnv {
    static std::atomic<uint64_t> locks;
    static std::atomic<uint64_t> unlocks;
    static std::atomic<uint64_t> signals;

    static void reset() {
        locks.store(0);
        unlocks.store(0);
        signals.store(0);
    }
    static int __cdecl mtx_lock(void*)   { locks.fetch_add(1); return 0; }
    static int __cdecl mtx_unlock(void*) { unlocks.fetch_add(1); return 0; }
    static int __cdecl cnd_signal(void*) { signals.fetch_add(1); return 0; }
};
std::atomic<uint64_t> MockWakeEnv::locks{0};
std::atomic<uint64_t> MockWakeEnv::unlocks{0};
std::atomic<uint64_t> MockWakeEnv::signals{0};

static void test_smart_wakeup_engine() {
    std::printf("\n[TEST 4] Smart CPdxTaskSubQueue wakeup engine\n");

    alignas(64) uint8_t subqueue[0x300] = {};
    alignas(64) uint8_t wait_slots[16 * 0xa0] = {};
    alignas(64) uint8_t shared_container[0x200] = {};
    alignas(64) uint8_t workers[16][0x80] = {};

    const int32_t kN = 7;
    *reinterpret_cast<uint8_t**>(subqueue + 0x00)  = wait_slots;
    *reinterpret_cast<int32_t*>(subqueue + 0x18)   = kN;
    *reinterpret_cast<uint8_t**>(subqueue + 0x2d8) = shared_container;
    for (int i = 0; i < kN; ++i) {
        *reinterpret_cast<uint8_t**>(subqueue + 0xc8 + i * 8) = workers[i];
    }

    mts::WakeSyncCallbacks cb{&MockWakeEnv::mtx_lock, &MockWakeEnv::mtx_unlock, &MockWakeEnv::cnd_signal};

    // 4A. Main-thread half-wakeup fix + redundant SubmitBatchTask loop elimination
    for (int i = 0; i < kN; ++i) wait_slots[i * 0xa0 + 0x98] = 1; // all 7 sleeping
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 7;    // write_idx = 7
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 0;    // read_idx = 0 (pending = 7)
    MockWakeEnv::reset();
    mts::WakeSmartStats st{};

    // Simulate SubmitBatchTask calling WakeWorkers(sq, 0) 4 times (vanilla N/2 loop!)
    for (int c = 0; c < 4; ++c) {
        mts::wake_subqueue_smart_impl(subqueue, 0, false, -1, cb, &st);
    }
    std::printf("  Main 7-task batch (4 calls): woken=%llu locks=%llu signals=%llu skipped_redundant=%llu\n",
                static_cast<unsigned long long>(st.sleeping_woken),
                static_cast<unsigned long long>(MockWakeEnv::locks.load()),
                static_cast<unsigned long long>(MockWakeEnv::signals.load()),
                static_cast<unsigned long long>(st.skipped_redundant));
    CHECK(st.sleeping_woken == 7, "Main 7-task wakes ALL 7 sleeping workers (fixes N/2 half-wakeup!)");
    CHECK(MockWakeEnv::locks.load() == 7 && MockWakeEnv::unlocks.load() == 7, "Calls 2..4 acquire 0 mutexes (fixes N*(N/2) lock storm!)");
    CHECK(st.skipped_redundant == 3, "3 redundant calls short-circuited in L1");

    // 4B. Nested worker submit: Worker 0 submits 5 tasks while Workers 1..6 sleep
    for (int i = 0; i < kN; ++i) wait_slots[i * 0xa0 + 0x98] = (i == 0) ? 0 : 1;
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 12; // pending = 5
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 7;
    MockWakeEnv::reset();
    st = mts::WakeSmartStats{};

    mts::wake_subqueue_smart_impl(subqueue, 0, true, 0, cb, &st);
    std::printf("  Nested 5-task from W0: nested_woken=%llu signals=%llu slot0_state=%u\n",
                static_cast<unsigned long long>(st.nested_woken),
                static_cast<unsigned long long>(MockWakeEnv::signals.load()),
                static_cast<unsigned>(wait_slots[0 * 0xa0 + 0x98]));
    CHECK(st.nested_woken == 5 && MockWakeEnv::signals.load() == 5, "Nested submit wakes exact 5 sleeping peers");
    CHECK(wait_slots[0 * 0xa0 + 0x98] == 0, "Nested submit never wakes self (W0)");

    // 4C. Busy vs transitioning preference: W0 busy (worker[0x14]==1), W1 transitioning (worker[0x14]==0), pending=1
    for (int i = 0; i < kN; ++i) {
        wait_slots[i * 0xa0 + 0x98] = 0;
        workers[i][0x14] = (i == 1) ? 0 : 1; // only W1 is idle/transitioning!
    }
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 13;
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 12; // pending = 1
    MockWakeEnv::reset();
    st = mts::WakeSmartStats{};
    mts::wake_subqueue_smart_impl(subqueue, 0, false, -1, cb, &st);
    CHECK(wait_slots[1 * 0xa0 + 0x98] == 2 && wait_slots[0 * 0xa0 + 0x98] == 0,
          "Pass 3 prefers idle/transitioning W1 over busy W0");

    // 4D. Broadcast mode==1 skips slots already at state==2
    wait_slots[0 * 0xa0 + 0x98] = 2;
    wait_slots[1 * 0xa0 + 0x98] = 2;
    wait_slots[2 * 0xa0 + 0x98] = 2;
    wait_slots[3 * 0xa0 + 0x98] = 1;
    wait_slots[4 * 0xa0 + 0x98] = 1;
    wait_slots[5 * 0xa0 + 0x98] = 0;
    wait_slots[6 * 0xa0 + 0x98] = 0;
    MockWakeEnv::reset();
    st = mts::WakeSmartStats{};
    mts::wake_subqueue_smart_impl(subqueue, 1, false, -1, cb, &st);
    CHECK(MockWakeEnv::locks.load() == 4 && MockWakeEnv::signals.load() == 2 && st.skipped_redundant == 3,
          "mode==1 skips 3 already-waking slots, locks 4, signals 2 sleeping");
}

// ============================================================================
// Test 5: Live Execution Stress Test of CModifierNode::MarkDirty TTAS Patch
// ============================================================================
static void test_ttas_live_patch() {
    std::printf("\n[TEST 5] Live machine-code stress test of CModifierNode::MarkDirty TTAS patch\n");

    // Synthetic x64 TTAS spin-loop test sequence (lock bts [rcx], 0 + reader drain + ret)
    static const uint8_t kOrigMarkDirtySpin[39] = {
        0xf0,0x0f,0xba,0x29,0x00,                   // +0:  lock bts dword ptr [rcx], 0
        0x73,0x14,                                  // +5:  jae +0x14 (-> +27)
        0x0f,0x1f,0x40,0x00,                        // +7:  nop dword ptr [rax]
        0xf3,0x90,                                  // +11: pause
        0xf0,0x0f,0xba,0x29,0x00,                   // +13: lock bts dword ptr [rcx], 0
        0x72,0xf7,                                  // +18: jb -9 (-> +11)
        0x0f,0x1f,0x80,0x00,0x00,0x00,0x00,         // +20: nop dword ptr [rax]
        0x8b,0x01,                                  // +27: mov eax, dword ptr [rcx]
        0x83,0xf8,0x01,                             // +29: cmp eax, 1
        0x76,0x04,                                  // +32: jbe +4 (-> +38)
        0xf3,0x90,                                  // +34: pause
        0xeb,0xf5,                                  // +36: jmp -11 (-> +27)
        0xc3                                        // +38: ret
    };

    auto* code = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(code != nullptr, "VirtualAlloc RWX test stub");
    std::memcpy(code, kOrigMarkDirtySpin, sizeof(kOrigMarkDirtySpin));

    const uint8_t* exp = nullptr;
    const uint8_t* pat = nullptr;
    size_t len = 0;
    mts::get_ttas_markdirty_patch(&exp, &pat, &len);

    // Apply production mts_apply_code_patch at +7 (inner spin-loop offset within test sequence)
    bool patched = mts::mts_apply_code_patch(
        "Test_TTAS_MarkDirty",
        reinterpret_cast<uintptr_t>(code + 7),
        exp, pat, len);
    CHECK(patched, "mts_apply_code_patch(TTAS_MarkDirty) succeeded");

    using LockFn = void(__fastcall*)(volatile uint32_t*);
    LockFn lock_fn = reinterpret_cast<LockFn>(code);

    alignas(64) volatile uint32_t spinlock = 0;
    uint64_t shared_counter = 0;
    constexpr int kThreads = 8;
    constexpr int kIters   = 50000;

    const int64_t t0 = qpc_now();
    std::vector<std::thread> ths;
    for (int t = 0; t < kThreads; ++t) {
        ths.emplace_back([&]() {
            for (int i = 0; i < kIters; ++i) {
                lock_fn(&spinlock);
                ++shared_counter;
                _InterlockedAnd(reinterpret_cast<volatile long*>(&spinlock), ~1L);
            }
        });
    }
    for (auto& th : ths) th.join();
    const double ms = static_cast<double>(qpc_now() - t0) * 1000.0 / static_cast<double>(qpc_freq());
    std::printf("  8T x 50k = 400k TTAS acquisitions: counter=%llu (expected %d) in %.2f ms\n",
                static_cast<unsigned long long>(shared_counter), kThreads * kIters, ms);

    CHECK(shared_counter == static_cast<uint64_t>(kThreads * kIters), "TTAS patched spinlock 100% mutually exclusive");
    CHECK(spinlock == 0, "TTAS spinlock cleanly released");

    mts::mts_uninstall_all_detours();
    CHECK(std::memcmp(code, kOrigMarkDirtySpin, sizeof(kOrigMarkDirtySpin)) == 0, "TTAS patch cleanly restores original bytes");
    VirtualFree(code, 0, MEM_RELEASE);
}

// ============================================================================
// Test 6: Static PE Byte-for-Byte Verification Against stellaris.exe
// ============================================================================
static void test_stellaris_pe_signatures() {
    std::printf("\n[TEST 6] Static PE64 verification of ALL 21 scheduler RVAs against stellaris.exe\n");

    const wchar_t* exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [WARN] stellaris.exe not found at default Steam path; skipping live PE check\n");
        return;
    }

    // Read PE headers
    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    BOOL ok_read = ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr);
    CHECK(ok_read && rd >= 1024, "Read PE headers from stellaris.exe");

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "Valid PE64 header");
    auto* secs = IMAGE_FIRST_SECTION(nt);
    const WORD nsec = nt->FileHeader.NumberOfSections;

    auto rva_to_file_off = [&](uint32_t rva, uint32_t* out_off) -> bool {
        for (WORD i = 0; i < nsec; ++i) {
            const uint32_t va  = secs[i].VirtualAddress;
            const uint32_t sz  = secs[i].SizeOfRawData;
            if (rva >= va && rva < va + sz) {
                *out_off = secs[i].PointerToRawData + (rva - va);
                return true;
            }
        }
        return false;
    };

    const mts::SchedHookVerifyEntry* table = nullptr;
    const size_t count = mts::get_scheduler_verify_table(&table);
    CHECK(count == 21, "Verify table contains all 21 RVAs (16 detours + 5 TTAS patches)");

    // Check pairwise non-overlap across all 21 entries
    bool no_overlap = true;
    for (size_t i = 0; i < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            const uint32_t a0 = table[i].rva;
            const uint32_t a1 = a0 + static_cast<uint32_t>(table[i].len);
            const uint32_t b0 = table[j].rva;
            const uint32_t b1 = b0 + static_cast<uint32_t>(table[j].len);
            if (a0 < b1 && b0 < a1) {
                std::printf("  [FAIL] RVA overlap: %s [0x%08x..0x%08x) vs %s [0x%08x..0x%08x)\n",
                            table[i].name, a0, a1, table[j].name, b0, b1);
                no_overlap = false;
            }
        }
    }
    CHECK(no_overlap, "ZERO RVA overlap across all 21 scheduler targets");

    size_t matched = 0;
    for (size_t i = 0; i < count; ++i) {
        uint32_t foff = 0;
        bool mapped = rva_to_file_off(table[i].rva, &foff);
        uint8_t actual[64] = {};
        bool byte_match = false;
        if (mapped && table[i].len <= sizeof(actual)) {
            LARGE_INTEGER pos{};
            pos.QuadPart = foff;
            if (SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN)) {
                DWORD n = 0;
                if (ReadFile(hf, actual, static_cast<DWORD>(table[i].len), &n, nullptr) && n == table[i].len) {
                    byte_match = (std::memcmp(actual, table[i].expected_bytes, table[i].len) == 0);
                }
            }
        }
        if (byte_match) {
            ++matched;
            // Also verify our x64 instruction decoder can steal >=5 bytes without short branch on every detour!
            if (!table[i].is_code_patch) {
                uint32_t stolen = 0;
                bool dec_ok = true;
                while (stolen < 5u) {
                    mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, table[i].len - stolen);
                    if (!d.valid || d.is_short_br || d.is_ret) {
                        dec_ok = false;
                        break;
                    }
                    stolen += d.len;
                }
                CHECK(dec_ok, table[i].name);
            }
        } else {
            std::printf("  [FAIL] Signature mismatch for %s @ 0x%08x\n", table[i].name, table[i].rva);
        }
        CHECK(byte_match, table[i].name);
    }

    std::printf("  Verified %zu / %zu RVAs byte-for-byte against stellaris.exe\n", matched, count);
    CloseHandle(hf);
}

// ============================================================================
// Test 7: Disabled JSON Contract
// ============================================================================
static void test_disabled_json() {
    std::printf("\n[TEST 7] Module disabled JSON contract\n");
    mts::MtContext ctx{};
    mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
    CHECK(!r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 0, "Disabled init returns clean OptModuleResult");

    char buf[256] = {};
    size_t pos = 0;
    mts::append_opt_scheduler_json(buf, sizeof(buf), &pos);
    std::printf("  Disabled JSON: %s\n", buf);
    CHECK(std::strcmp(buf, "{\"enabled\": false}") == 0, "Disabled JSON matches exact contract");
}

// ============================================================================
// Test 8: Live mts_install_detour Relocation Test for TaskSlab_Free (0F 84 rel32)
// ============================================================================
static std::atomic<int> g_rel32_detour_hits{0};
using Rel32OrigFn = int(__fastcall*)(void*, void*);
static Rel32OrigFn g_rel32_orig = nullptr;

static int __fastcall hk_rel32_test(void* a, void* b) {
    g_rel32_detour_hits.fetch_add(1);
    return g_rel32_orig(a, b);
}

static void test_taskslab_free_rel32_detour() {
    std::printf("\n[TEST 8] Live mts_install_detour relocation of TaskSlab_Free 0F 84 rel32 prologue\n");

    // Mirrors TaskSlab_Free (0x01d2e7a0): test rdx, rdx; je +9 (return 0); mov eax, 42; ret; xor eax, eax; ret
    static const uint8_t kStub[] = {
        0x48, 0x85, 0xd2,                   // +0:  test rdx, rdx
        0x0f, 0x84, 0x06, 0x00, 0x00, 0x00, // +3:  je +6 (-> +15)
        0xb8, 0x2a, 0x00, 0x00, 0x00,       // +9:  mov eax, 42
        0xc3,                               // +14: ret
        0x33, 0xc0,                         // +15: xor eax, eax
        0xc3                                // +17: ret
    };

    auto* buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(buf != nullptr, "VirtualAlloc RWX rel32 test fn");
    std::memcpy(buf, kStub, sizeof(kStub));

    mts::hook_engine_init(reinterpret_cast<uintptr_t>(buf));
    void* orig_tramp = nullptr;
    g_rel32_detour_hits.store(0);
    bool ok = mts::mts_install_detour(
        "Test_Rel32_Prologue",
        reinterpret_cast<uintptr_t>(buf),
        reinterpret_cast<void*>(&hk_rel32_test),
        &orig_tramp,
        kStub,
        9);
    CHECK(ok && orig_tramp != nullptr, "mts_install_detour succeeded on 0F 84 rel32 prologue");
    g_rel32_orig = reinterpret_cast<Rel32OrigFn>(orig_tramp);

    auto fn = reinterpret_cast<Rel32OrigFn>(buf);
    int r_null = fn(nullptr, nullptr);
    int r_non  = fn(nullptr, reinterpret_cast<void*>(0x1234));
    std::printf("  rel32 detour calls: hits=%d r_null=%d (exp 0) r_non=%d (exp 42)\n",
                g_rel32_detour_hits.load(), r_null, r_non);
    CHECK(g_rel32_detour_hits.load() == 2, "rel32 detour invoked twice");
    CHECK(r_null == 0 && r_non == 42, "rel32 branch target relocated accurately for both taken & fallthrough paths");

    mts::mts_uninstall_all_detours();
    VirtualFree(buf, 0, MEM_RELEASE);
}

// ============================================================================
// Test 9: Symmetric Dual-CCD, Hybrid P+E & Cross-Architecture Auto-Tuning
// ============================================================================
static mts::CpuTopologyInfo make_test_topo_hybrid(
    uint32_t p_phys,
    bool     p_smt,
    uint32_t e_phys,
    uint64_t l3_mb = 33ULL)
{
    std::vector<mts::CoreEfficiencyEntry> entries;
    uint32_t bit = 0;
    for (uint32_t i = 0; i < p_phys; ++i) {
        const uint64_t m = p_smt ? (3ULL << bit) : (1ULL << bit);
        bit += p_smt ? 2u : 1u;
        entries.push_back(mts::CoreEfficiencyEntry{ 0, 1, 0, m });
    }
    for (uint32_t i = 0; i < e_phys; ++i) {
        const uint64_t m = (1ULL << bit);
        bit += 1u;
        entries.push_back(mts::CoreEfficiencyEntry{ 0, 0, 0, m });
    }

    mts::CpuTopologyInfo t{};
    std::memcpy(t.cpu_vendor, "GenuineIntel", 13);
    t.is_amd_cpu                  = false;
    t.physical_cores              = p_phys + e_phys;
    t.logical_processors          = bit;
    t.l3_group_count              = 1u;
    t.l3_groups[0].logical_mask   = (bit < 64u) ? ((1ULL << bit) - 1ULL) : ~0ULL;
    t.l3_groups[0].logical_count  = bit;
    t.l3_groups[0].physical_cores = p_phys + e_phys;
    t.l3_groups[0].l3_size_bytes  = l3_mb * 1024ULL * 1024ULL;
    t.vcache_ccd_mask             = t.l3_groups[0].logical_mask;
    t.other_ccd_mask              = 0ULL;
    mts::classify_hybrid_efficiency_tiers(entries.data(), entries.size(), &t);
    return t;
}

static void test_symmetric_dual_ccd_and_bn_prio() {
    std::printf("\n[TEST 9] Cross-architecture Hybrid P+E, Dual-CCD & Out-of-the-Box Auto-Tuning\n");
    CHECK(mts::run_scheduler_topology_policy_selftest(),
          "Runtime detour selftest: 9900X, 7950X3D, 5800X3D, i7-14700HX & Core Ultra 270K Plus policies exact");

    // 9A. EfficiencyClass tier classifier: 1-tier homogeneous vs 2-tier P+E vs 3-tier LP-E + E + P
    {
        mts::CoreEfficiencyEntry hom[8] = {};
        for (int i = 0; i < 8; ++i) {
            hom[i] = mts::CoreEfficiencyEntry{ 0, 0, 0, (3ULL << (i * 2)) };
        }
        mts::CpuTopologyInfo t_hom{};
        mts::classify_hybrid_efficiency_tiers(hom, 8, &t_hom);
        CHECK(!t_hom.is_hybrid_pe && t_hom.p_core_mask == 0 && t_hom.e_core_mask == 0,
              "1-tier EfficiencyClass=0 classified as homogeneous (!is_hybrid_pe)");

        // 3-tier Meteor/Arrow Lake-H: 2 LP-E (eff=0) + 8 E (eff=1) + 6 P (eff=2, non-SMT) = 16C/16T
        mts::CoreEfficiencyEntry tri[16] = {};
        for (uint32_t i = 0; i < 6; ++i)  tri[i]      = mts::CoreEfficiencyEntry{ 0, 2, 0, (1ULL << i) };
        for (uint32_t i = 0; i < 8; ++i)  tri[6 + i]  = mts::CoreEfficiencyEntry{ 0, 1, 0, (1ULL << (6 + i)) };
        for (uint32_t i = 0; i < 2; ++i)  tri[14 + i] = mts::CoreEfficiencyEntry{ 0, 0, 0, (1ULL << (14 + i)) };
        mts::CpuTopologyInfo t_tri{};
        mts::classify_hybrid_efficiency_tiers(tri, 16, &t_tri);
        CHECK(t_tri.is_hybrid_pe &&
              t_tri.p_physical_cores == 6u && t_tri.p_logical_count == 6u && t_tri.p_core_mask == 0x003Full &&
              t_tri.e_physical_cores == 10u && t_tri.e_logical_count == 10u && t_tri.e_core_mask == 0xFFC0ull,
              "3-tier EfficiencyClass {0,1,2} groups max tier into P-cores and lower E + LP-E into E-cores");
    }

    // 9B. 8C Single-CCD AMD X3D (5800X3D / 7800X3D / 9800X3D: 8C/16T, 96 MB L3)
    {
        mts::CpuTopologyInfo t{};
        t.is_amd_cpu                 = true;
        t.physical_cores             = 8u;
        t.logical_processors         = 16u;
        t.l3_group_count             = 1u;
        t.l3_groups[0].l3_size_bytes = 96ULL * 1024ULL * 1024ULL;
        t.vcache_ccd_mask            = 0xFFFFull;
        const auto p = mts::compute_scheduler_topology_plan(t, true, true, 0, 0, 1, false, false);
        CHECK(p.effective_smt_threads == 12 && p.smt_is_auto && p.bn_total_cap == 4 &&
              p.zen_spin_on && !p.bn_use_lowest_prio && p.primary_core_mask == 0xFFFFull,
              "5800X3D/7800X3D/9800X3D: auto SMT=12, bn_cap=4, zen_spin=ON, BELOW_NORMAL floor");
    }

    // 9C. Asymmetric Dual-CCD AMD X3D (7950X3D/9950X3D 16C/32T -> 16; 7900X3D 12C/24T -> 12)
    {
        mts::CpuTopologyInfo t16{};
        t16.is_amd_cpu           = true;
        t16.physical_cores       = 16u;
        t16.logical_processors   = 32u;
        t16.l3_group_count       = 2u;
        t16.is_asymmetric_vcache = true;
        t16.vcache_ccd_mask      = 0x0000FFFFull;
        t16.other_ccd_mask       = 0xFFFF0000ull;
        const auto p16 = mts::compute_scheduler_topology_plan(t16, true, true, 0, 0, 1, false, false);
        CHECK(p16.effective_smt_threads == 16 && p16.bn_total_cap == 8 && p16.zen_spin_on &&
              p16.primary_core_mask == 0x0000FFFFull && p16.offload_core_mask == 0xFFFF0000ull,
              "7950X3D/9950X3D: auto SMT=16 (V-Cache CCD0 LPs), bn_cap=8 on CCD1, zen_spin=ON");

        mts::CpuTopologyInfo t12 = t16;
        t12.physical_cores     = 12u;
        t12.logical_processors = 24u;
        t12.vcache_ccd_mask    = 0x000FFFull;
        t12.other_ccd_mask     = 0xFFF000ull;
        const auto p12 = mts::compute_scheduler_topology_plan(t12, true, true, 0, 0, 1, false, false);
        CHECK(p12.effective_smt_threads == 12 && p12.bn_total_cap == 6,
              "7900X3D: auto SMT=12 (6C V-Cache CCD0 LPs), bn_cap=6 on CCD1");
    }

    // 9D. Symmetric Dual-CCD Non-X3D (9900X 12C/24T -> 16; 9950X / 8945HX 16C/32T -> 20)
    {
        mts::CpuTopologyInfo t_9900x{};
        t_9900x.is_amd_cpu           = true;
        t_9900x.physical_cores       = 12u;
        t_9900x.logical_processors   = 24u;
        t_9900x.l3_group_count       = 2u;
        t_9900x.is_asymmetric_vcache = false;
        t_9900x.vcache_ccd_mask      = 0x000FFFull;
        t_9900x.other_ccd_mask       = 0xFFF000ull;
        const auto p12 = mts::compute_scheduler_topology_plan(t_9900x, true, true, 0, 0, 1, false, false);
        CHECK(p12.effective_smt_threads == 16 && p12.bn_total_cap == 6 &&
              !p12.pin_main_and_abovenormal && !p12.pin_normal_to_primary && p12.zen_spin_on,
              "9900X (12C/24T): auto SMT=16 (>= physical_cores), Main+Normal unpinned, CCD1 bn_cap=6");

        mts::CpuTopologyInfo t_9950x = t_9900x;
        t_9950x.physical_cores     = 16u;
        t_9950x.logical_processors = 32u;
        t_9950x.vcache_ccd_mask    = 0x0000FFFFull;
        t_9950x.other_ccd_mask     = 0xFFFF0000ull;
        const auto p16 = mts::compute_scheduler_topology_plan(t_9950x, true, true, 0, 0, 1, false, false);
        CHECK(p16.effective_smt_threads == 20 && p16.bn_total_cap == 8 && !p16.pin_normal_to_primary,
              "9950X/8945HX (16C/32T): auto SMT=20, Main+Normal unpinned, CCD1 bn_cap=8");
    }

    // 9E. Intel Hybrid P+E with SMT P-cores: i7-14700HX (8P/16T + 12E), i9-14900K (8P/16T + 16E), i5-13600K (6P/12T + 8E)
    {
        const auto t_14700hx = make_test_topo_hybrid(8u, true, 12u, 33ULL);
        const auto p_14700hx = mts::compute_scheduler_topology_plan(t_14700hx, true, true, 0, 0, 1, false, false);
        CHECK(t_14700hx.is_hybrid_pe && t_14700hx.p_logical_count == 16u && t_14700hx.e_logical_count == 12u &&
              p_14700hx.effective_smt_threads == 16 && p_14700hx.bn_total_cap == 8 &&
              p_14700hx.primary_core_mask == 0x0000FFFFull && p_14700hx.offload_core_mask == 0x0FFF0000ull &&
              p_14700hx.normal_primary_worker_cap == 0xFFFFFFFFu &&
              !p_14700hx.zen_spin_on && p_14700hx.zen_spin_auto_gated_off,
              "i7-14700HX (8P/16T+12E): auto SMT=16 on p_core_mask, bn_cap=8 on e_core_mask, ZEN_SPIN auto-OFF");

        // Explicit user override MTS_SMT_THREADS=20 on 14700HX -> honors 20, caps P-core Normal to 15 (4 overflow unpinned)
        const auto p_14700hx_ovr = mts::compute_scheduler_topology_plan(t_14700hx, true, true, 20, 0, 2, false, false);
        CHECK(p_14700hx_ovr.effective_smt_threads == 20 && !p_14700hx_ovr.smt_is_auto &&
              p_14700hx_ovr.normal_primary_worker_cap == 15u && p_14700hx_ovr.zen_spin_on,
              "i7-14700HX explicit SMT=20 & ZEN_SPIN=2: honors 20, P-core cap=15, forced ZEN_SPIN=ON");

        const auto t_14900k = make_test_topo_hybrid(8u, true, 16u, 36ULL);
        const auto p_14900k = mts::compute_scheduler_topology_plan(t_14900k, true, true, 0, 0, 1, false, false);
        CHECK(p_14900k.effective_smt_threads == 16 && p_14900k.bn_total_cap == 8 &&
              p_14900k.primary_core_mask == 0x0000FFFFull && p_14900k.offload_core_mask == 0xFFFF0000ull,
              "i9-14900K (8P/16T+16E): auto SMT=16 on p_core_mask, bn_cap=8 on e_core_mask");

        const auto t_13600k = make_test_topo_hybrid(6u, true, 8u, 24ULL);
        const auto p_13600k = mts::compute_scheduler_topology_plan(t_13600k, true, true, 0, 0, 1, false, false);
        CHECK(p_13600k.effective_smt_threads == 14 && p_13600k.bn_total_cap == 8 &&
              p_13600k.primary_core_mask == 0x00000FFFull && p_13600k.offload_core_mask == 0x000FF000ull &&
              p_13600k.normal_primary_worker_cap == 11u && !p_13600k.zen_spin_on,
              "i5-13600K (6P/12T+8E): auto SMT=14, first 11 Normal on P-cores + 2 overflow unpinned, bn_cap=8 on E-cores");
    }

    // 9F. Intel Arrow Lake Non-SMT Hybrid: Core Ultra 7 265K (8P/8T+12E) & Core Ultra 7 270K Plus (8P/8T+16E)
    {
        const auto t_265k = make_test_topo_hybrid(8u, false, 12u, 30ULL);
        const auto p_265k = mts::compute_scheduler_topology_plan(t_265k, true, true, 0, 0, 1, false, false);
        CHECK(t_265k.p_logical_count == 8u && t_265k.p_physical_cores == 8u &&
              p_265k.effective_smt_threads == 14 && p_265k.normal_primary_worker_cap == 7u &&
              p_265k.bn_total_cap == 8 && p_265k.primary_core_mask == 0x000000FFull &&
              p_265k.offload_core_mask == 0x000FFF00ull && !p_265k.zen_spin_on,
              "Core Ultra 7 265K (8P/8T+12E): auto SMT=14 (not starved to 8!), 7 Normal on P + 6 unpinned, bn_cap=8 on E");

        const auto t_270k = make_test_topo_hybrid(8u, false, 16u, 36ULL);
        const auto p_270k = mts::compute_scheduler_topology_plan(t_270k, true, true, 0, 0, 1, false, false);
        CHECK(p_270k.effective_smt_threads == 16 && p_270k.normal_primary_worker_cap == 7u &&
              p_270k.bn_total_cap == 8 && p_270k.primary_core_mask == 0x000000FFull &&
              p_270k.offload_core_mask == 0x00FFFF00ull && !p_270k.zen_spin_on,
              "Core Ultra 7 270K Plus (8P/8T+16E): auto SMT=16, 7 Normal on P + 8 unpinned, bn_cap=8 on E");
    }

    // 9G. Homogeneous Single-L3 Non-X3D: Intel i5-10400F (6C/12T -> 9, ZEN_SPIN=OFF) & AMD 7700X (8C/16T -> 12, ZEN_SPIN=ON)
    {
        mts::CpuTopologyInfo t_10400f{};
        t_10400f.is_amd_cpu                 = false;
        t_10400f.physical_cores             = 6u;
        t_10400f.logical_processors         = 12u;
        t_10400f.l3_group_count             = 1u;
        t_10400f.l3_groups[0].l3_size_bytes = 12ULL * 1024ULL * 1024ULL;
        t_10400f.vcache_ccd_mask            = 0x0FFFull;
        const auto p_10400f = mts::compute_scheduler_topology_plan(t_10400f, true, true, 0, 0, 1, false, false);
        CHECK(p_10400f.effective_smt_threads == 9 && p_10400f.bn_total_cap == 4 &&
              !p_10400f.zen_spin_on && p_10400f.zen_spin_auto_gated_off,
              "i5-10400F (6C/12T): auto SMT=9, bn_cap=4, ZEN_SPIN=1 auto-disabled on Intel");

        mts::CpuTopologyInfo t_7700x = t_10400f;
        t_7700x.is_amd_cpu                 = true;
        t_7700x.physical_cores             = 8u;
        t_7700x.logical_processors         = 16u;
        t_7700x.l3_groups[0].l3_size_bytes = 32ULL * 1024ULL * 1024ULL;
        t_7700x.vcache_ccd_mask            = 0xFFFFull;
        const auto p_7700x = mts::compute_scheduler_topology_plan(t_7700x, true, true, 0, 0, 1, false, false);
        CHECK(p_7700x.effective_smt_threads == 12 && p_7700x.zen_spin_on,
              "Ryzen 7 7700X (8C/16T): auto SMT=12, ZEN_SPIN=1 active on AMD");
    }

    // 9H. Live host query_cpu_topology() hybrid invariants & env parsers
    {
        const mts::CpuTopologyInfo host = mts::query_cpu_topology();
        std::printf("  Live Host: %s (amd=%d hybrid=%d P=%uC/%uT[0x%llx] E=%uC/%uT[0x%llx]) -> auto_smt=%d\n",
                    host.cpu_brand,
                    host.is_amd_cpu ? 1 : 0,
                    host.is_hybrid_pe ? 1 : 0,
                    host.p_physical_cores, host.p_logical_count,
                    static_cast<unsigned long long>(host.p_core_mask),
                    host.e_physical_cores, host.e_logical_count,
                    static_cast<unsigned long long>(host.e_core_mask),
                    mts::compute_auto_smt_threads(host));
        if (host.is_hybrid_pe) {
            CHECK(host.p_physical_cores > 0 && host.e_physical_cores > 0 &&
                  (host.p_core_mask & host.e_core_mask) == 0ULL &&
                  (host.p_physical_cores + host.e_physical_cores) == host.physical_cores &&
                  (host.p_logical_count + host.e_logical_count) == host.logical_processors,
                  "Live hybrid host topology masks disjoint and core/LP sums exact");
        } else {
            CHECK(host.p_core_mask == 0ULL && host.e_core_mask == 0ULL &&
                  host.p_physical_cores == 0u && host.e_physical_cores == 0u,
                  "Live homogeneous host topology keeps hybrid masks zeroed");
        }

        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", L"1");
        const int32_t m1 = mts::parse_zen_spin_mode_env();
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", L"2");
        const int32_t m2 = mts::parse_zen_spin_mode_env();
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", L"0");
        const int32_t m0 = mts::parse_zen_spin_mode_env();
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", nullptr);
        const int32_t mu = mts::parse_zen_spin_mode_env();
        CHECK(m1 == 1 && m2 == 2 && m0 == 0 && mu == 0 &&
              mts::resolve_zen_spin_enabled(1, true) &&
              !mts::resolve_zen_spin_enabled(1, false) &&
              mts::resolve_zen_spin_enabled(2, false),
              "MTS_OPT_ZEN_SPIN mode parser handles 0/1/2/unset and vendor gating accurately");

        // End-to-end init_opt_scheduler + append_opt_scheduler_json telemetry check with auto SMT=0
        SetEnvironmentVariableW(L"MTS_OPT_AFFINITY", L"1");
        SetEnvironmentVariableW(L"MTS_SMT_THREADS", L"0");
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", L"1");
        mts::MtContext sim_ctx{};
        sim_ctx.physical_cores     = 20u;
        sim_ctx.logical_processors = 28u;
        sim_ctx.l3_group_count     = 1u;
        sim_ctx.vcache_ccd_mask    = 0x0FFFFFFFull;
        sim_ctx.is_amd_cpu         = false;
        const mts::OptModuleResult en_res = mts::init_opt_scheduler(sim_ctx);
        char jbuf[1536] = {};
        size_t jpos = 0;
        mts::append_opt_scheduler_json(jbuf, sizeof(jbuf), &jpos);
        CHECK(en_res.enabled && !en_res.installed &&
              std::strstr(jbuf, "\"smt_auto\": true") != nullptr &&
              std::strstr(jbuf, "\"hybrid_topology\":") != nullptr &&
              std::strstr(jbuf, "\"auto_gated_off\": true") != nullptr,
              "Enabled JSON emits smt_auto, hybrid_topology, and vendor auto_gated_off telemetry");
        mts::shutdown_opt_scheduler(false);
        SetEnvironmentVariableW(L"MTS_OPT_AFFINITY", nullptr);
        SetEnvironmentVariableW(L"MTS_SMT_THREADS", nullptr);
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", nullptr);
        (void)mts::init_opt_scheduler(mts::MtContext{});
    }
}

// ============================================================================
// Test 10: TaskSlab Consumer-First Order & WakeFix Coupled Group Atomic Rollback
// ============================================================================
static HANDLE              g_mock_slab_heap = nullptr;
static std::atomic<int>    g_mock_native_slab_allocs{0};
static std::atomic<int>    g_mock_native_slab_frees{0};
static std::atomic<int>    g_mock_foreign_free_bugs{0};

static void* __fastcall mock_native_taskslab_alloc(void* /*this_slab*/, size_t size, uint32_t /*align*/) {
    g_mock_native_slab_allocs.fetch_add(1, std::memory_order_relaxed);
    return HeapAlloc(g_mock_slab_heap, 0, size ? size : 1);
}

static void __fastcall mock_native_taskslab_free(void* /*this_slab*/, void* ptr) {
    if (!ptr) return;
    g_mock_native_slab_frees.fetch_add(1, std::memory_order_relaxed);
    if (!HeapValidate(g_mock_slab_heap, 0, ptr)) {
        // A custom LockFreeTaskSlab pointer leaked into native TaskSlab::Free!
        g_mock_foreign_free_bugs.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    HeapFree(g_mock_slab_heap, 0, ptr);
}

static void write_abs_jmp14_sched(uint8_t* dst, void* fn) {
    dst[0] = 0xFFu;
    dst[1] = 0x25u;
    std::memset(dst + 2, 0, 4);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
    std::memcpy(dst + 6, &addr, sizeof(addr));
}

static void test_taskslab_and_wakefix_atomic_rollback() {
    std::printf("\n[TEST 10] TaskSlab consumer-first order & WakeFix coupled atomic rollback\n");

    g_mock_slab_heap = HeapCreate(0, 64 * 1024, 0);
    CHECK(g_mock_slab_heap != nullptr, "HeapCreate private test heap for native TaskSlab");
    if (!g_mock_slab_heap) return;

    const mts::SchedHookVerifyEntry* table = nullptr;
    const size_t count = mts::get_scheduler_verify_table(&table);
    auto find_entry = [&](uint32_t rva) -> const mts::SchedHookVerifyEntry* {
        for (size_t i = 0; i < count; ++i) {
            if (table[i].rva == rva) return &table[i];
        }
        return nullptr;
    };

    uint8_t* mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x02400000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "VirtualAlloc MEM_RESERVE mock_pe for scheduler rollback test");
    if (!mock_pe) {
        HeapDestroy(g_mock_slab_heap);
        g_mock_slab_heap = nullptr;
        return;
    }

    const uint32_t target_rvas[] = {
        mts::sched_rva::kTaskSlabAlloc,
        mts::sched_rva::kTaskSlabFree,
        mts::sched_rva::kWakeWorkers,
        mts::sched_rva::kWorkerRingDrain,
        mts::sched_rva::kWaitGroupMove,
        mts::sched_rva::kWaitGroupAppend,
        mts::sched_rva::kSubmitBatchTask,
        mts::sched_rva::kSubmitSingleTask,
    };
    bool pages_ok = true;
    for (uint32_t rva : target_rvas) {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        pages_ok = pages_ok && (VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u,
                                             MEM_COMMIT, PAGE_EXECUTE_READWRITE) != nullptr);
    }
    CHECK(pages_ok, "Committed sparse pages for TaskSlab & WakeFix RVAs");

    const auto* e_alloc = find_entry(mts::sched_rva::kTaskSlabAlloc);
    const auto* e_free  = find_entry(mts::sched_rva::kTaskSlabFree);
    CHECK(e_alloc != nullptr && e_free != nullptr, "Located TaskSlabAlloc & TaskSlabFree verify entries");

    auto populate_stubs = [&]() {
        for (uint32_t rva : target_rvas) {
            const auto* e = find_entry(rva);
            if (!e) continue;
            std::memset(mock_pe + rva, 0x90, 0xE0);
            std::memcpy(mock_pe + rva, e->expected_bytes, e->len);
        }
        // Build live executable TaskSlabAlloc @ 0x01d2e680:
        //   +0..+4:   48 89 5c 24 08 (mov [rsp+8], rbx)
        //   +5..+9:   48 89 6c 24 10 (mov [rsp+10h], rbp)
        //   +10..+14: 48 89 74 24 18 (mov [rsp+18h], rsi)
        //   +15..+28: jmp mock_native_taskslab_alloc
        uint8_t* p_alloc = mock_pe + mts::sched_rva::kTaskSlabAlloc;
        p_alloc[12] = 0x74u; p_alloc[13] = 0x24u; p_alloc[14] = 0x18u;
        write_abs_jmp14_sched(p_alloc + 15, reinterpret_cast<void*>(&mock_native_taskslab_alloc));

        // Build live executable TaskSlabFree @ 0x01d2e7a0:
        //   +0..+2:   48 85 d2             (test rdx, rdx)
        //   +3..+8:   0f 84 c4 00 00 00    (je +0xc4 -> +0xcd: ret)
        //   +9..+13:  48 89 5c 24 08       (mov [rsp+8], rbx)
        //   +14..+27: jmp mock_native_taskslab_free
        //   +0xcd:    c3                   (ret)
        uint8_t* p_free = mock_pe + mts::sched_rva::kTaskSlabFree;
        p_free[12] = 0x24u; p_free[13] = 0x08u;
        write_abs_jmp14_sched(p_free + 14, reinterpret_cast<void*>(&mock_native_taskslab_free));
        p_free[0xCD] = 0xC3u;

        FlushInstructionCache(GetCurrentProcess(), mock_pe, 0x02400000u);
    };

    CHECK(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_pe)), "hook_engine_init near scheduler mock_pe");
    mts::mts_uninstall_all_detours();

    using SlabAllocFn = void* (__fastcall*)(void*, size_t, uint32_t);
    using SlabFreeFn  = void  (__fastcall*)(void*, void*);
    auto live_alloc = reinterpret_cast<SlabAllocFn>(mock_pe + mts::sched_rva::kTaskSlabAlloc);
    auto live_free  = reinterpret_cast<SlabFreeFn>(mock_pe + mts::sched_rva::kTaskSlabFree);

    mts::MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(mock_pe);
    ctx.physical_cores     = 8u;
    ctx.logical_processors = 16u;
    ctx.is_amd_cpu         = true;

    // 10A. TaskSlabFree installation FAILS (tampered signature):
    //      TaskSlabAlloc MUST remain 100% unhooked (consumer-first order + rollback), and
    //      subsequent Alloc+Free calls MUST execute cleanly on native heap with 0 cross-allocator frees!
    {
        populate_stubs();
        uint8_t alloc_snap[32] = {};
        std::memcpy(alloc_snap, mock_pe + mts::sched_rva::kTaskSlabAlloc, sizeof(alloc_snap));
        mock_pe[mts::sched_rva::kTaskSlabFree + 1] ^= 0xFFu; // Tamper consumer TaskSlabFree

        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", L"1");
        g_mock_native_slab_allocs.store(0);
        g_mock_native_slab_frees.store(0);
        g_mock_foreign_free_bugs.store(0);

        const mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
        CHECK(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 1,
              "10A: TaskSlabFree failure -> installed=false, hooks_ok=0, hooks_failed=1");
        CHECK(!mts::mts_is_target_detoured(ctx.exe_base + mts::sched_rva::kTaskSlabAlloc) &&
              std::memcmp(mock_pe + mts::sched_rva::kTaskSlabAlloc, alloc_snap, sizeof(alloc_snap)) == 0,
              "10A: TaskSlabAlloc .text bytes 100% untouched when TaskSlabFree fails");

        // Restore valid TaskSlabFree stub bytes so we can execute live Alloc -> Free roundtrip
        populate_stubs();
        void* p = live_alloc(nullptr, 128, 64);
        CHECK(p != nullptr, "10A: live native TaskSlabAlloc returned valid block");
        live_free(nullptr, p);
        CHECK(g_mock_native_slab_allocs.load() == 1 &&
              g_mock_native_slab_frees.load() == 1 &&
              g_mock_foreign_free_bugs.load() == 0,
              "10A: 0 cross-allocator frees (both Alloc & Free stayed on native heap)");

        mts::shutdown_opt_scheduler(false);
        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", nullptr);
    }

    // 10B. TaskSlabFree SUCCEEDS first, then TaskSlabAlloc FAILS:
    //      TaskSlabFree MUST be rolled back via HookTxMark!
    {
        populate_stubs();
        uint8_t free_snap[32] = {};
        std::memcpy(free_snap, mock_pe + mts::sched_rva::kTaskSlabFree, sizeof(free_snap));
        mock_pe[mts::sched_rva::kTaskSlabAlloc + 2] ^= 0xFFu; // Tamper producer TaskSlabAlloc

        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", L"1");
        const mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
        CHECK(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 1,
              "10B: TaskSlabAlloc failure rolls back TaskSlabFree -> installed=false, hooks_ok=0");
        CHECK(!mts::mts_is_target_detoured(ctx.exe_base + mts::sched_rva::kTaskSlabFree) &&
              std::memcmp(mock_pe + mts::sched_rva::kTaskSlabFree, free_snap, sizeof(free_snap)) == 0,
              "10B: TaskSlabFree .text bytes 100% restored after TaskSlabAlloc failure");

        mts::shutdown_opt_scheduler(false);
        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", nullptr);
    }

    // 10C. Intact TaskSlab (2/2) installs cleanly, uses LockFreeTaskSlab, and uninstalls cleanly
    {
        populate_stubs();
        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", L"1");
        g_mock_native_slab_allocs.store(0);
        g_mock_native_slab_frees.store(0);
        g_mock_foreign_free_bugs.store(0);

        const mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
        CHECK(r.enabled && r.installed && r.hooks_ok == 2 && r.hooks_failed == 0,
              "10C: Intact TaskSlab installs 2/2 detours cleanly");

        void* fast_p = live_alloc(nullptr, 128, 64);
        CHECK(fast_p != nullptr && g_mock_native_slab_allocs.load() == 0,
              "10C: Detoured TaskSlabAlloc served 128B slot from LockFreeTaskSlab");
        live_free(nullptr, fast_p);
        CHECK(g_mock_native_slab_frees.load() == 0 && g_mock_foreign_free_bugs.load() == 0,
              "10C: Detoured TaskSlabFree recycled LockFreeTaskSlab slot with 0 native calls");

        mts::shutdown_opt_scheduler(false);
        mts::mts_uninstall_all_detours();
        SetEnvironmentVariableW(L"MTS_OPT_TASKSLAB", nullptr);
    }

    // 10D. WakeFix 6-hook coupled group: failure on 6th hook (SubmitSingleTask) rolls back all 5 prior detours!
    {
        populate_stubs();
        const uint32_t wake_rvas[6] = {
            mts::sched_rva::kWakeWorkers,
            mts::sched_rva::kWorkerRingDrain,
            mts::sched_rva::kWaitGroupMove,
            mts::sched_rva::kWaitGroupAppend,
            mts::sched_rva::kSubmitBatchTask,
            mts::sched_rva::kSubmitSingleTask,
        };
        uint8_t wake_snaps[6][24] = {};
        for (int i = 0; i < 6; ++i) {
            std::memcpy(wake_snaps[i], mock_pe + wake_rvas[i], 24);
        }
        mock_pe[mts::sched_rva::kSubmitSingleTask + 2] ^= 0xFFu; // Tamper 6th WakeFix hook

        SetEnvironmentVariableW(L"MTS_OPT_WAKEFIX", L"1");
        const mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
        CHECK(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 1,
              "10D: WakeFix 6th-hook failure rolls back entire group -> installed=false, hooks_ok=0");

        bool wake_restored = true;
        for (int i = 0; i < 5; ++i) {
            if (mts::mts_is_target_detoured(ctx.exe_base + wake_rvas[i]) ||
                std::memcmp(mock_pe + wake_rvas[i], wake_snaps[i], 24) != 0) {
                wake_restored = false;
            }
        }
        CHECK(wake_restored, "10D: All 5 previously installed WakeFix detours restored 100% in .text");

        mts::shutdown_opt_scheduler(false);
        SetEnvironmentVariableW(L"MTS_OPT_WAKEFIX", nullptr);
    }

    (void)mts::init_opt_scheduler(mts::MtContext{});
    VirtualFree(mock_pe, 0, MEM_RELEASE);
    HeapDestroy(g_mock_slab_heap);
    g_mock_slab_heap = nullptr;
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris opt_scheduler Standalone Verification Suite ===\n");
    test_taskslab_stress();
    test_zen_spin_wait();
    test_midtick_render_gate();
    test_smart_wakeup_engine();
    test_ttas_live_patch();
    test_stellaris_pe_signatures();
    test_disabled_json();
    test_taskslab_free_rel32_detour();
    test_symmetric_dual_ccd_and_bn_prio();
    test_taskslab_and_wakefix_atomic_rollback();

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
