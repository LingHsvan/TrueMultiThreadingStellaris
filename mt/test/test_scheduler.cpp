#ifdef _WIN32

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
                for (;;) {
                    uint32_t wr = r.write.load(std::memory_order_relaxed);
                    uint32_t rd = r.read.load(std::memory_order_acquire);
                    if (wr - rd < kRingCap) {
                        r.buf[wr & (kRingCap - 1u)] = Item{ptr, tag, sz};
                        r.write.store(wr + 1u, std::memory_order_release);
                        break;
                    }
                    _mm_pause();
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
    CHECK(st.committed_bytes <= 16ULL * 1024ULL * 1024ULL, "cross-thread: committed memory bounded (reuse working!)");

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

    // Exact 38 bytes from stellaris.exe 0x002d2de5..0x002d2e0b + `ret` (0xC3)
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

    // Apply production mts_apply_code_patch at +7 (exact offset of 0x002d2dec relative to 0x002d2de5)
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
// Test 9: Symmetric Dual-CCD (9900X) Pinning Bypass & BelowNormal Mesh Priority
// ============================================================================
static void test_symmetric_dual_ccd_and_bn_prio() {
    std::printf("\n[TEST 9] Symmetric Dual-CCD (9900X) pinning bypass & BelowNormal mesh priority\n");
    CHECK(mts::run_scheduler_topology_policy_selftest(),
          "Symmetric Dual-CCD leaves Main+Normal unpinned (bn_cap active) & BelowNormal keeps native -1 prio by default");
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

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}

#elif defined(__APPLE__)

#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/opt_scheduler.h"
#include "test_pal.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <libkern/OSCacheControl.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <vector>

namespace mts {
bool run_scheduler_macos_policy_selftest();
}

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

static inline uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

static bool extract_arm64_slice(const uint8_t* file_bytes,
                                size_t         file_sz,
                                size_t*        out_slice_off,
                                size_t*        out_slice_sz) {
    if (!file_bytes || file_sz < sizeof(uint32_t)) return false;
    uint32_t magic = 0;
    std::memcpy(&magic, file_bytes, sizeof(magic));
    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        if (file_sz < sizeof(fat_header)) return false;
        fat_header fh{};
        std::memcpy(&fh, file_bytes, sizeof(fh));
        const bool swap = (magic == FAT_CIGAM);
        const uint32_t nfat = swap ? bswap32(fh.nfat_arch) : fh.nfat_arch;
        if (nfat > 16u || file_sz < sizeof(fat_header) + nfat * sizeof(fat_arch)) return false;
        for (uint32_t i = 0; i < nfat; ++i) {
            fat_arch fa{};
            std::memcpy(&fa, file_bytes + sizeof(fat_header) + i * sizeof(fat_arch), sizeof(fa));
            const cpu_type_t cputype = static_cast<cpu_type_t>(swap ? bswap32(static_cast<uint32_t>(fa.cputype)) : static_cast<uint32_t>(fa.cputype));
            const uint32_t offset = swap ? bswap32(fa.offset) : fa.offset;
            const uint32_t size   = swap ? bswap32(fa.size)   : fa.size;
            if (cputype == CPU_TYPE_ARM64 && static_cast<uint64_t>(offset) + size <= file_sz) {
                *out_slice_off = offset;
                *out_slice_sz  = size;
                return true;
            }
        }
        return false;
    }
    if (magic == MH_MAGIC_64) {
        *out_slice_off = 0u;
        *out_slice_sz  = file_sz;
        return true;
    }
    return false;
}

static bool map_macho_text_rva(const uint8_t* slice,
                               size_t         slice_sz,
                               uint32_t       rva,
                               uint32_t       len,
                               uint32_t*      out_file_off) {
    if (!slice || slice_sz < sizeof(mach_header_64)) return false;
    mach_header_64 mh{};
    std::memcpy(&mh, slice, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.cputype != CPU_TYPE_ARM64) return false;

    size_t cmd_off = sizeof(mach_header_64);
    if (cmd_off + mh.sizeofcmds > slice_sz) return false;
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (cmd_off + sizeof(load_command) > slice_sz) break;
        load_command lc{};
        std::memcpy(&lc, slice + cmd_off, sizeof(lc));
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(segment_command_64)) {
            segment_command_64 seg{};
            std::memcpy(&seg, slice + cmd_off, sizeof(seg));
            if (std::strncmp(seg.segname, "__TEXT", 16) == 0) {
                if (static_cast<uint64_t>(rva) + len <= seg.filesize) {
                    *out_file_off = static_cast<uint32_t>(seg.fileoff + rva);
                    return true;
                }
                return false;
            }
        }
        if (lc.cmdsize < sizeof(load_command)) break;
        cmd_off += lc.cmdsize;
    }
    return false;
}

// ============================================================================
// Test 1: ARM64 Yield/Backoff SpinWaitTask Logic
// ============================================================================
static void test_zen_spin_wait_macos() {
    std::printf("\n[TEST 1] ARM64 spin-wait backoff (zen_spin_wait_state)\n");

    volatile uint8_t state = 2;
    CHECK(mts::zen_spin_wait_state(&state) == 0, "immediate exit on state==2");
    state = 3;
    CHECK(mts::zen_spin_wait_state(&state) == 0, "immediate exit on state==3");
    CHECK(mts::zen_spin_wait_state(nullptr) == 0, "safe on nullptr");

    volatile uint8_t fast_state = 1;
    std::atomic<bool> ready{false};
    std::thread peer_fast([&]() {
        ready.store(true, std::memory_order_release);
        const int64_t target = test_qpc_now() + (test_qpc_freq() / 20000); // ~50 us
        while (test_qpc_now() < target) mts::mts_cpu_relax();
        fast_state = 2;
    });
    while (!ready.load(std::memory_order_acquire)) mts::mts_cpu_relax();
    const uint64_t fast_yields = mts::zen_spin_wait_state(&fast_state, 45u, 1024u);
    peer_fast.join();
    std::printf("  Fast completion (~50 us): yields=%llu\n", static_cast<unsigned long long>(fast_yields));
    CHECK(fast_yields == 0, "50 us wait completes in user-mode relax loop (0 yields)");

    volatile uint8_t slow_state = 1;
    ready.store(false);
    std::thread peer_slow([&]() {
        ready.store(true, std::memory_order_release);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        slow_state = 2;
    });
    while (!ready.load(std::memory_order_acquire)) mts::mts_cpu_relax();
    const uint64_t slow_yields = mts::zen_spin_wait_state(&slow_state, 45u, 1024u);
    peer_slow.join();
    std::printf("  Slow completion (~5 ms): yields=%llu\n", static_cast<unsigned long long>(slow_yields));
    CHECK(slow_yields > 0 && slow_state == 2, "5 ms wait uses throttled yield fallback and exits cleanly");
}

// ============================================================================
// Test 2: MidTickRenderGate Hz Limiter
// ============================================================================
static void test_midtick_render_gate_macos() {
    std::printf("\n[TEST 2] MidTickRenderGate Hz limiter\n");

    const int64_t freq = test_qpc_freq();
    mts::MidTickRenderGate gate;

    gate.configure(-1, freq);
    CHECK(gate.should_allow_peek(test_qpc_now()) && gate.try_acquire(test_qpc_now()), "hz=-1 allows unconditionally");

    gate.configure(0, freq);
    for (int i = 0; i < 1000; ++i) {
        CHECK(!gate.should_allow_peek(test_qpc_now()), "hz=0 peek false");
        gate.try_acquire(test_qpc_now());
    }
    CHECK(gate.allowed_count == 0 && gate.throttled_count == 1000, "hz=0 blocks 100%");

    gate.configure(20, freq);
    const int64_t start = test_qpc_now();
    const int64_t end   = start + (freq * 310) / 1000;
    int64_t prev_allowed = 0;
    bool spacing_ok = true;

    while (test_qpc_now() < end) {
        const int64_t now = test_qpc_now();
        if (gate.try_acquire(now)) {
            if (prev_allowed != 0 && (now - prev_allowed) < gate.min_interval_qpc) {
                spacing_ok = false;
            }
            prev_allowed = now;
        }
        sched_yield();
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
// Test 3: Smart Wakeup Engine (macOS libc++ 0x78 CPdxSignal layout)
// ============================================================================
struct MockWakeEnvMacos {
    static std::atomic<uint64_t> locks;
    static std::atomic<uint64_t> unlocks;
    static std::atomic<uint64_t> signals;

    static void reset() {
        locks.store(0);
        unlocks.store(0);
        signals.store(0);
    }
    static int mtx_lock(void*)   { locks.fetch_add(1); return 0; }
    static int mtx_unlock(void*) { unlocks.fetch_add(1); return 0; }
    static int cnd_signal(void*) { signals.fetch_add(1); return 0; }
};
std::atomic<uint64_t> MockWakeEnvMacos::locks{0};
std::atomic<uint64_t> MockWakeEnvMacos::unlocks{0};
std::atomic<uint64_t> MockWakeEnvMacos::signals{0};

static void test_smart_wakeup_engine_macos() {
    std::printf("\n[TEST 3] Smart CPdxTaskSubQueue wakeup engine (macOS libc++ 0x78 stride)\n");

    constexpr size_t kSlotStride = 0x78u;
    constexpr size_t kSlotState  = 0x70u;

    alignas(128) uint8_t subqueue[0x300] = {};
    alignas(128) uint8_t wait_slots[16 * kSlotStride] = {};
    alignas(128) uint8_t shared_container[0x200] = {};
    alignas(128) uint8_t workers[16][0x80] = {};

    const int32_t kN = 7;
    *reinterpret_cast<uint8_t**>(subqueue + 0x00)  = wait_slots;
    *reinterpret_cast<int32_t*>(subqueue + 0x18)   = kN;
    *reinterpret_cast<uint8_t**>(subqueue + 0x2d8) = shared_container;
    for (int i = 0; i < kN; ++i) {
        *reinterpret_cast<uint8_t**>(subqueue + 0xc8 + i * 8) = workers[i];
    }

    mts::WakeSyncCallbacks cb{&MockWakeEnvMacos::mtx_lock, &MockWakeEnvMacos::mtx_unlock, &MockWakeEnvMacos::cnd_signal};

    // 3A. Main-thread half-wakeup fix + redundant SubmitBatchTask loop elimination
    for (int i = 0; i < kN; ++i) wait_slots[i * kSlotStride + kSlotState] = 1;
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 7;
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 0;
    MockWakeEnvMacos::reset();
    mts::WakeSmartStats st{};
    for (int c = 0; c < 4; ++c) {
        mts::wake_subqueue_smart_impl(subqueue, 0, false, -1, cb, &st);
    }
    CHECK(st.sleeping_woken == 7, "Main 7-task wakes ALL 7 sleeping workers (fixes N/2 half-wakeup)");
    CHECK(MockWakeEnvMacos::locks.load() == 7 && MockWakeEnvMacos::unlocks.load() == 7,
          "Calls 2..4 acquire 0 mutexes");
    CHECK(st.skipped_redundant == 3, "3 redundant calls short-circuited");

    // 3B. Nested worker submit: Worker 0 submits 5 tasks while Workers 1..6 sleep
    for (int i = 0; i < kN; ++i) wait_slots[i * kSlotStride + kSlotState] = (i == 0) ? 0 : 1;
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 12;
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 7;
    MockWakeEnvMacos::reset();
    st = mts::WakeSmartStats{};
    mts::wake_subqueue_smart_impl(subqueue, 0, true, 0, cb, &st);
    CHECK(st.nested_woken == 5 && MockWakeEnvMacos::signals.load() == 5,
          "Nested submit wakes exact 5 sleeping peers");
    CHECK(wait_slots[0 * kSlotStride + kSlotState] == 0, "Nested submit never wakes self (W0)");

    // 3C. Busy vs transitioning preference
    for (int i = 0; i < kN; ++i) {
        wait_slots[i * kSlotStride + kSlotState] = 0;
        workers[i][0x14] = (i == 1) ? 0 : 1;
    }
    *reinterpret_cast<uint32_t*>(shared_container + 0x80) = 13;
    *reinterpret_cast<uint32_t*>(shared_container + 0xc0) = 12;
    MockWakeEnvMacos::reset();
    st = mts::WakeSmartStats{};
    mts::wake_subqueue_smart_impl(subqueue, 0, false, -1, cb, &st);
    CHECK(wait_slots[1 * kSlotStride + kSlotState] == 2 && wait_slots[0 * kSlotStride + kSlotState] == 0,
          "Pass 3 prefers idle/transitioning W1 over busy W0");

    // 3D. Broadcast mode==1 skips already-waking slots
    wait_slots[0 * kSlotStride + kSlotState] = 2;
    wait_slots[1 * kSlotStride + kSlotState] = 2;
    wait_slots[2 * kSlotStride + kSlotState] = 2;
    wait_slots[3 * kSlotStride + kSlotState] = 1;
    wait_slots[4 * kSlotStride + kSlotState] = 1;
    wait_slots[5 * kSlotStride + kSlotState] = 0;
    wait_slots[6 * kSlotStride + kSlotState] = 0;
    MockWakeEnvMacos::reset();
    st = mts::WakeSmartStats{};
    mts::wake_subqueue_smart_impl(subqueue, 1, false, -1, cb, &st);
    CHECK(MockWakeEnvMacos::locks.load() == 4 && MockWakeEnvMacos::signals.load() == 2 && st.skipped_redundant == 3,
          "mode==1 skips 3 already-waking slots, locks 4, signals 2 sleeping");
}

// ============================================================================
// Test 4: QoS Cluster Topology Policy & Disabled x64 TTAS Contract
// ============================================================================
static void test_macos_qos_and_bn_policy() {
    std::printf("\n[TEST 4] macOS ARM64 QoS worker-cap policy & x64-only TTAS bypass\n");
    CHECK(mts::run_scheduler_macos_policy_selftest(),
          "Merged perf_cores + QoS hooks + BelowNormal cap + thread count clamp behave as specified");
    const uint8_t* exp = nullptr;
    const uint8_t* pat = nullptr;
    size_t len = 0;
    CHECK(!mts::get_ttas_markdirty_patch(&exp, &pat, &len),
          "TTAS x64 SpinWait patch intentionally disabled (returns false) on ARM64");
}

// ============================================================================
// Test 5: Static Mach-O ARM64 Verification of ALL 14 Scheduler RVAs
// ============================================================================
static void test_stellaris_macho_signatures() {
    std::printf("\n[TEST 5] Static Mach-O ARM64 verification of ALL 14 scheduler RVAs\n");

    const mts::SchedHookVerifyEntry* table = nullptr;
    const size_t count = mts::get_scheduler_verify_table(&table);
    CHECK(count == 14, "Verify table contains all 14 Cygnus ARM64 scheduler RVAs");

    bool aligned_ok = true;
    bool no_overlap = true;
    for (size_t i = 0; i < count; ++i) {
        if ((table[i].rva & 3u) != 0u || table[i].is_code_patch || table[i].len != 16u) {
            aligned_ok = false;
        }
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
    CHECK(aligned_ok, "All 14 scheduler RVAs 4B-aligned with 16B ARM64 prologues");
    CHECK(no_overlap, "ZERO RVA overlap across all 14 scheduler targets");

    std::string bin_path;
    if (const char* env_bin = std::getenv("MTS_TEST_STELLARIS_BIN"); env_bin && env_bin[0]) {
        bin_path = env_bin;
    } else if (const char* home = std::getenv("HOME"); home && home[0]) {
        bin_path = std::string(home) +
                   "/Library/Application Support/Steam/steamapps/common/Stellaris/"
                   "stellaris.app/Contents/MacOS/stellaris.orig";
    }

    FILE* fp = (!bin_path.empty()) ? std::fopen(bin_path.c_str(), "rb") : nullptr;
    if (!fp && bin_path.size() > 5u && bin_path.compare(bin_path.size() - 5u, 5u, ".orig") == 0) {
        bin_path.resize(bin_path.size() - 5u);
        fp = std::fopen(bin_path.c_str(), "rb");
    }
    if (!fp) {
        std::printf("  [NOTE] stellaris binary not found (%s); skipping offline Mach-O byte comparison\n",
                    bin_path.empty() ? "unset" : bin_path.c_str());
        return;
    }

    std::fseek(fp, 0, SEEK_END);
    const long fsz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::vector<uint8_t> raw(static_cast<size_t>(fsz > 0 ? fsz : 0));
    if (raw.empty() || std::fread(raw.data(), 1, raw.size(), fp) != raw.size()) {
        std::fclose(fp);
        CHECK(false, "Read Mach-O binary");
        return;
    }
    std::fclose(fp);

    size_t slice_off = 0;
    size_t slice_sz  = 0;
    CHECK(extract_arm64_slice(raw.data(), raw.size(), &slice_off, &slice_sz),
          "Locate ARM64 Mach-O slice");
    if (slice_sz == 0u) return;

    const uint8_t* arm64_slice = raw.data() + slice_off;
    size_t matched = 0;
    for (size_t i = 0; i < count; ++i) {
        uint32_t foff = 0;
        const bool mapped = map_macho_text_rva(arm64_slice, slice_sz, table[i].rva,
                                               static_cast<uint32_t>(table[i].len), &foff);
        const bool ok = mapped && (static_cast<size_t>(foff) + table[i].len <= slice_sz) &&
                        (std::memcmp(arm64_slice + foff, table[i].expected_bytes, table[i].len) == 0);
        if (ok) ++matched;
        else std::printf("  [FAIL] Mach-O byte mismatch for %s @ 0x%08x\n", table[i].name, table[i].rva);
        CHECK(ok, table[i].name);
    }
    std::printf("  Verified %zu / %zu ARM64 RVAs byte-for-byte against Mach-O __TEXT\n", matched, count);
}

// ============================================================================
// Test 6: Disabled JSON Contract
// ============================================================================
static void test_disabled_json_macos() {
    std::printf("\n[TEST 6] Module disabled JSON contract\n");
    mts::MtContext ctx{};
    mts::OptModuleResult r = mts::init_opt_scheduler(ctx);
    CHECK(!r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 0,
          "Disabled init returns clean OptModuleResult");

    char buf[256] = {};
    size_t pos = 0;
    mts::append_opt_scheduler_json(buf, sizeof(buf), &pos);
    std::printf("  Disabled JSON: %s\n", buf);
    CHECK(std::strcmp(buf, "{\"enabled\": false}") == 0, "Disabled JSON matches exact contract");
}

// ============================================================================
// Test 7: Live ARM64 Detour Install / Invoke / Uninstall Smoke Test
// ============================================================================
static std::atomic<int> g_arm64_detour_hits{0};
using Arm64JitFn = uint64_t (*)(uint64_t);
static Arm64JitFn g_arm64_orig = nullptr;

static uint64_t hk_arm64_test(uint64_t x) {
    g_arm64_detour_hits.fetch_add(1, std::memory_order_relaxed);
    return g_arm64_orig(x) + 1000ULL;
}

static void test_arm64_live_detour_smoke() {
    std::printf("\n[TEST 7] Live ARM64 detour install + trampoline call + clean uninstall\n");

    auto* page = static_cast<uint8_t*>(::mmap(
        nullptr, 16384u, PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0));
    CHECK(page != MAP_FAILED && page != nullptr, "mmap MAP_JIT page");
    if (page == MAP_FAILED || !page) return;

    const uint32_t code[6] = {
        0x91000400u, // add x0, x0, #1
        0x91000800u, // add x0, x0, #2
        0x91000C00u, // add x0, x0, #3
        0x91001000u, // add x0, x0, #4
        0x91001400u, // add x0, x0, #5
        0xD65F03C0u  // ret
    };
    pthread_jit_write_protect_np(0);
    std::memcpy(page, code, sizeof(code));
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(page, sizeof(code));

    auto fn = reinterpret_cast<Arm64JitFn>(page);
    CHECK(fn(5ULL) == 20ULL, "Baseline JIT fn(5) == 20");

    mts::hook_engine_init(reinterpret_cast<uintptr_t>(page));
    void* tramp = nullptr;
    g_arm64_detour_hits.store(0);
    const bool ok = mts::mts_install_detour(
        "Test_ARM64_Sched_Smoke",
        reinterpret_cast<uintptr_t>(page),
        reinterpret_cast<void*>(&hk_arm64_test),
        &tramp,
        reinterpret_cast<const uint8_t*>(code),
        16u);
    CHECK(ok && tramp != nullptr, "mts_install_detour succeeded on 16B ARM64 prologue");
    g_arm64_orig = reinterpret_cast<Arm64JitFn>(tramp);
    CHECK(fn(5ULL) == 1020ULL && g_arm64_detour_hits.load() == 1,
          "Detoured fn(5) returned 1020 with 1 hit");

    mts::mts_uninstall_all_detours();
    CHECK(fn(5ULL) == 20ULL, "mts_uninstall_all_detours restored baseline fn(5) == 20");
    ::munmap(page, 16384u);
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris opt_scheduler macOS ARM64 Verification Suite ===\n");
    test_zen_spin_wait_macos();
    test_midtick_render_gate_macos();
    test_smart_wakeup_engine_macos();
    test_macos_qos_and_bn_policy();
    test_stellaris_macho_signatures();
    test_disabled_json_macos();
    test_arm64_live_detour_smoke();

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}

#endif // _WIN32 / __APPLE__
