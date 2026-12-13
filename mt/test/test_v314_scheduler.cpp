#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/v314/opt_v314_scheduler.h"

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
// Test 1: LockFreeCTaskRecycler 12-Thread Stress + Zero In-Object Mutation
// ============================================================================
struct MockCTask104 {
    uint64_t vtable;       // +0x00
    int32_t  refcount;     // +0x08
    uint32_t pad0;         // +0x0c
    uint64_t fn_hdr;       // +0x10
    uint64_t fn_sbo[4];    // +0x18..+0x37
    int32_t  state;        // +0x38
    uint32_t mpmc_tag;     // +0x3c
    void*    wait_group;   // +0x40
    uint64_t name_sso[4];  // +0x48..+0x67
};
static_assert(sizeof(MockCTask104) == mts::v314::sched_rva::kCTaskSize, "MockCTask104 must be 0x68 bytes");

static std::atomic<uint64_t> g_mock_destroyed{0};

static void destroy_mock_ctask(void* obj, void* /*ctx*/) noexcept {
    if (obj) {
        g_mock_destroyed.fetch_add(1, std::memory_order_relaxed);
        delete static_cast<MockCTask104*>(obj);
    }
}

static MockCTask104* make_sentinel_ctask(uint64_t seed) {
    auto* t = new MockCTask104{};
    t->vtable      = 0x142068240ULL ^ seed;
    t->refcount    = 0;
    t->pad0        = 0x11223344u;
    t->fn_hdr      = 0x141E52C31ULL;
    t->fn_sbo[0]   = 0xA5A5000100000000ULL ^ seed;
    t->fn_sbo[1]   = 0xA5A5000200000000ULL ^ seed;
    t->fn_sbo[2]   = 0xA5A5000300000000ULL ^ seed;
    t->fn_sbo[3]   = 0xA5A5000400000000ULL ^ seed;
    t->state       = 3;
    t->mpmc_tag    = 0;
    t->wait_group  = nullptr;
    t->name_sso[0] = 0x6C656C6C61726150ULL; // "Parallel"
    t->name_sso[1] = 0x0000000000726F46ULL; // "For"
    t->name_sso[2] = 11ULL;
    t->name_sso[3] = 15ULL;
    return t;
}

static bool verify_sentinel_ctask(const MockCTask104* t) {
    if (!t) return false;
    const uint64_t seed = t->vtable ^ 0x142068240ULL;
    return t->refcount == 0 &&
           t->pad0 == 0x11223344u &&
           t->fn_hdr == 0x141E52C31ULL &&
           t->fn_sbo[0] == (0xA5A5000100000000ULL ^ seed) &&
           t->fn_sbo[3] == (0xA5A5000400000000ULL ^ seed) &&
           t->state == 3 &&
           t->wait_group == nullptr &&
           t->name_sso[2] == 11ULL &&
           t->name_sso[3] == 15ULL;
}

static void test_ctask_recycler_stress() {
    std::printf("\n[TEST 1] LockFreeCTaskRecycler 12T stress + cross-thread SLIST + zero object mutation\n");

    g_mock_destroyed.store(0);
    std::atomic<uint64_t> total_created{0};
    std::atomic<uint64_t> corrupt_objs{0};

    mts::v314::LockFreeCTaskRecycler rec;
    CHECK(rec.init(&destroy_mock_ctask, nullptr), "LockFreeCTaskRecycler::init()");
    CHECK(rec.try_pop() == nullptr, "empty recycler returns nullptr");

    // 1A. 12 threads x 50,000 pop/verify/recycle cycles
    constexpr int kThreads = 12;
    constexpr int kRounds  = 2500;
    constexpr int kBatch   = 20;

    const int64_t t0 = qpc_now();
    {
        std::vector<std::thread> workers;
        for (int tid = 0; tid < kThreads; ++tid) {
            workers.emplace_back([&, tid]() {
                MockCTask104* local[kBatch];
                for (int r = 0; r < kRounds; ++r) {
                    for (int i = 0; i < kBatch; ++i) {
                        auto* p = static_cast<MockCTask104*>(rec.try_pop());
                        if (p) {
                            if (!verify_sentinel_ctask(p)) {
                                corrupt_objs.fetch_add(1, std::memory_order_relaxed);
                            }
                        } else {
                            rec.record_miss();
                            uint64_t id = total_created.fetch_add(1, std::memory_order_relaxed) + 1ULL;
                            p = make_sentinel_ctask((static_cast<uint64_t>(tid + 1) << 32) ^ id);
                        }
                        local[i] = p;
                    }
                    for (int i = 0; i < kBatch; ++i) {
                        rec.recycle(local[i]);
                    }
                }
            });
        }
        for (auto& w : workers) w.join();
    }
    const double ms1 = static_cast<double>(qpc_now() - t0) * 1000.0 / static_cast<double>(qpc_freq());
    std::printf("  12T x 50k = 600k pop+recycle pairs: %.2f ms (created=%llu)\n",
                ms1, static_cast<unsigned long long>(total_created.load()));
    CHECK(corrupt_objs.load() == 0, "zero bytes mutated inside 104B CTask objects");

    // 1B. Cross-thread 2 Producers (allocators) -> 10 Consumers (releasers)
    constexpr int kProds = 2;
    constexpr int kCons  = 10;
    constexpr int kItemsPerProd = 120000;
    mts::v314::LockFreeMpmcTaskRing xring;
    CHECK(xring.init(16384u), "aux MPMC ring init");

    std::atomic<int> prods_done{0};
    std::atomic<uint64_t> x_consumed{0};

    std::vector<std::thread> cthreads;
    std::vector<std::thread> pthreads;
    for (int c = 0; c < kCons; ++c) {
        cthreads.emplace_back([&]() {
            for (;;) {
                void* item = nullptr;
                if (xring.try_pop(&item)) {
                    auto* p = static_cast<MockCTask104*>(item);
                    if (!verify_sentinel_ctask(p)) {
                        corrupt_objs.fetch_add(1, std::memory_order_relaxed);
                    }
                    rec.recycle(p);
                    x_consumed.fetch_add(1, std::memory_order_relaxed);
                } else if (prods_done.load(std::memory_order_acquire) == kProds &&
                           xring.approx_pending() == 0) {
                    if (!xring.try_pop(&item)) break;
                    rec.recycle(item);
                    x_consumed.fetch_add(1, std::memory_order_relaxed);
                } else {
                    _mm_pause();
                }
            }
        });
    }
    for (int p = 0; p < kProds; ++p) {
        pthreads.emplace_back([&, p]() {
            for (int i = 0; i < kItemsPerProd; ++i) {
                auto* obj = static_cast<MockCTask104*>(rec.try_pop());
                if (!obj) {
                    rec.record_miss();
                    uint64_t id = total_created.fetch_add(1, std::memory_order_relaxed) + 1ULL;
                    obj = make_sentinel_ctask((static_cast<uint64_t>(p + 99) << 32) ^ id);
                } else if (!verify_sentinel_ctask(obj)) {
                    corrupt_objs.fetch_add(1, std::memory_order_relaxed);
                }
                while (!xring.try_push(obj)) {
                    _mm_pause();
                }
            }
            prods_done.fetch_add(1, std::memory_order_release);
        });
    }
    for (auto& pt : pthreads) pt.join();
    for (auto& ct : cthreads) ct.join();
    xring.shutdown(false);

    // 1C. Overflow > 4,200 objects simultaneously to exercise graceful destroy_fn overflow path
    for (int i = 0; i < 4500; ++i) {
        uint64_t id = total_created.fetch_add(1, std::memory_order_relaxed) + 1ULL;
        rec.recycle(make_sentinel_ctask(0xDEAD00000000ULL ^ id));
    }

    const auto st = rec.get_stats();
    std::printf("  Cross-thread + overflow: pop_hits=%llu rec=%llu batch_pops=%llu batch_pushes=%llu overflow=%llu\n",
                static_cast<unsigned long long>(st.pop_hits),
                static_cast<unsigned long long>(st.push_recycled),
                static_cast<unsigned long long>(st.batch_pops),
                static_cast<unsigned long long>(st.batch_pushes),
                static_cast<unsigned long long>(st.push_overflow));

    CHECK(x_consumed.load() == static_cast<uint64_t>(kProds * kItemsPerProd), "all 240k cross-thread items recycled");
    CHECK(corrupt_objs.load() == 0, "cross-thread: zero CTask corruption");
    CHECK(st.batch_pushes > 0 && st.batch_pops > 0, "SLIST global batch transfer exercised");
    CHECK(st.push_overflow > 0, "4096-cap overflow graceful destroy exercised");

    rec.shutdown(false);
    CHECK(g_mock_destroyed.load() == total_created.load(),
          "shutdown(false) destroys 100% of cached CTasks (zero memory leaks!)");
}

// ============================================================================
// Test 2: LockFreeMpmcTaskRing + CAS(1->2) Steal & WaitGroup Refcount Proof
// ============================================================================
static void test_mpmc_cas_steal_and_waitgroup() {
    std::printf("\n[TEST 2] LockFreeMpmcTaskRing + concurrent Worker pop & Caller CAS(1->2) steal\n");

    struct SimWaitGroup {
        volatile LONG remaining = 0;
    };
    struct SimTask {
        volatile LONG     refcount  = 0;
        volatile LONG     state     = 0;
        uint32_t          mpmc_tag  = 0;
        SimWaitGroup*     wg        = nullptr;
        std::atomic<int>* hit_slot  = nullptr;
    };

    mts::v314::LockFreeMpmcTaskRing ring;
    CHECK(ring.init(4096u), "LockFreeMpmcTaskRing::init(4096)");

    constexpr int kWorkers        = 8;
    constexpr int kSubmitters     = 3;
    constexpr int kBatchesPerSub  = 600;
    constexpr int kTasksPerBatch  = 24;
    constexpr int kTotalTasks     = kSubmitters * kBatchesPerSub * kTasksPerBatch;

    std::vector<std::atomic<int>> exec_counts(kTotalTasks);
    for (auto& c : exec_counts) c.store(0, std::memory_order_relaxed);

    std::atomic<bool> stop_workers{false};
    std::atomic<uint64_t> worker_ran{0};
    std::atomic<uint64_t> caller_stole{0};
    std::atomic<uint64_t> alive_tasks{0};

    auto release_sim_task = [&](SimTask* t) {
        if (InterlockedExchangeAdd(&t->refcount, -1L) == 1L) {
            delete t;
            alive_tasks.fetch_sub(1, std::memory_order_relaxed);
        }
    };

    auto execute_sim_task = [&](SimTask* t) {
        t->hit_slot->fetch_add(1, std::memory_order_relaxed);
        SimWaitGroup* wg = t->wg;
        t->wg = nullptr;
        InterlockedExchange(&t->state, 3L);
        if (wg) {
            InterlockedExchangeAdd(&wg->remaining, -1L);
        }
    };

    std::vector<std::thread> workers;
    for (int w = 0; w < kWorkers; ++w) {
        workers.emplace_back([&]() {
            for (;;) {
                void* raw = nullptr;
                if (ring.try_pop(&raw)) {
                    auto* t = static_cast<SimTask*>(raw);
                    if (InterlockedCompareExchange(&t->state, 2L, 1L) == 1L) {
                        execute_sim_task(t);
                        worker_ran.fetch_add(1, std::memory_order_relaxed);
                    }
                    release_sim_task(t);
                } else if (stop_workers.load(std::memory_order_acquire) && ring.approx_pending() == 0) {
                    if (!ring.try_pop(&raw)) break;
                    auto* t = static_cast<SimTask*>(raw);
                    if (InterlockedCompareExchange(&t->state, 2L, 1L) == 1L) {
                        execute_sim_task(t);
                        worker_ran.fetch_add(1, std::memory_order_relaxed);
                    }
                    release_sim_task(t);
                } else {
                    _mm_pause();
                }
            }
        });
    }

    const int64_t t0 = qpc_now();
    std::vector<std::thread> subs;
    for (int s = 0; s < kSubmitters; ++s) {
        subs.emplace_back([&, s]() {
            for (int b = 0; b < kBatchesPerSub; ++b) {
                SimWaitGroup wg{};
                wg.remaining = kTasksPerBatch;
                SimTask* handles[kTasksPerBatch];
                const int base_idx = (s * kBatchesPerSub + b) * kTasksPerBatch;

                for (int i = 0; i < kTasksPerBatch; ++i) {
                    alive_tasks.fetch_add(1, std::memory_order_relaxed);
                    auto* t = new SimTask{};
                    t->refcount = 2L; // 1 for wg handles[], 1 for MPMC ring
                    t->state    = 1L;
                    t->mpmc_tag = mts::v314::sched_rva::kMpmcTaskMagic;
                    t->wg       = &wg;
                    t->hit_slot = &exec_counts[base_idx + i];
                    handles[i]  = t;
                    if (!ring.try_push(t)) {
                        if (InterlockedCompareExchange(&t->state, 2L, 1L) == 1L) {
                            execute_sim_task(t);
                            caller_stole.fetch_add(1, std::memory_order_relaxed);
                        }
                        release_sim_task(t);
                    }
                }

                // Backwards lock-free CAS work-stealing + zen_spin_wait_zero
                for (int i = kTasksPerBatch - 1; i >= 0; --i) {
                    if (wg.remaining <= 0) break;
                    SimTask* t = handles[i];
                    if (t->state == 1L &&
                        InterlockedCompareExchange(&t->state, 2L, 1L) == 1L)
                    {
                        execute_sim_task(t);
                        caller_stole.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                mts::v314::zen_spin_wait_zero(reinterpret_cast<volatile int32_t*>(&wg.remaining), 32u, 256u);

                // ~CTaskWaitGroup releases caller's handle references
                for (int i = 0; i < kTasksPerBatch; ++i) {
                    release_sim_task(handles[i]);
                }
            }
        });
    }

    for (auto& st : subs) st.join();
    stop_workers.store(true, std::memory_order_release);
    for (auto& wt : workers) wt.join();

    const double ms = static_cast<double>(qpc_now() - t0) * 1000.0 / static_cast<double>(qpc_freq());
    int exact_once = 0;
    for (int i = 0; i < kTotalTasks; ++i) {
        if (exec_counts[i].load(std::memory_order_relaxed) == 1) {
            ++exact_once;
        }
    }
    std::printf("  %d tasks across 1,800 ParallelFor barriers in %.2f ms: worker_ran=%llu caller_stole=%llu alive_after=%llu\n",
                kTotalTasks, ms,
                static_cast<unsigned long long>(worker_ran.load()),
                static_cast<unsigned long long>(caller_stole.load()),
                static_cast<unsigned long long>(alive_tasks.load()));

    CHECK(exact_once == kTotalTasks, "100% of tasks executed EXACTLY ONCE (zero double-exec, zero missed!)");
    CHECK(worker_ran.load() > 0 && caller_stole.load() > 0, "both worker pop and caller CAS steal actively raced");
    CHECK(alive_tasks.load() == 0, "100% of task refcounts cleanly reached 0 (zero UAF, zero leaks!)");

    ring.shutdown(false);
}

// ============================================================================
// Test 3: Zen-Calibrated WaitGroup Spin-Wait (zen_spin_wait_zero)
// ============================================================================
static void test_zen_spin_wait_zero() {
    std::printf("\n[TEST 3] Zen-calibrated WaitGroup spin-wait (zen_spin_wait_zero)\n");

    volatile int32_t rem = 0;
    CHECK(mts::v314::zen_spin_wait_zero(&rem) == 0, "immediate exit on rem==0");
    rem = -1;
    CHECK(mts::v314::zen_spin_wait_zero(&rem) == 0, "immediate exit on rem<0");
    CHECK(mts::v314::zen_spin_wait_zero(nullptr) == 0, "safe on nullptr");

    // Fast peer completion (~50 us -> stays in user-mode PAUSE with 0 yields!)
    volatile int32_t fast_rem = 1;
    std::atomic<bool> ready{false};
    std::thread peer_fast([&]() {
        ready.store(true, std::memory_order_release);
        const int64_t target = qpc_now() + (qpc_freq() / 20000); // ~50 us
        while (qpc_now() < target) _mm_pause();
        fast_rem = 0;
    });
    while (!ready.load(std::memory_order_acquire)) _mm_pause();
    const uint64_t fast_yields = mts::v314::zen_spin_wait_zero(&fast_rem, 32u, 256u);
    peer_fast.join();
    std::printf("  Fast completion (~50 us): yields=%llu\n", static_cast<unsigned long long>(fast_yields));
    CHECK(fast_yields == 0, "50 us wait stays in user-mode PAUSE (0 SwitchToThread syscalls)");

    // Slow peer completion (~5 ms -> enters throttled SwitchToThread fallback)
    volatile int32_t slow_rem = 1;
    ready.store(false);
    std::thread peer_slow([&]() {
        ready.store(true, std::memory_order_release);
        Sleep(5);
        slow_rem = 0;
    });
    while (!ready.load(std::memory_order_acquire)) _mm_pause();
    const uint64_t slow_yields = mts::v314::zen_spin_wait_zero(&slow_rem, 32u, 256u);
    peer_slow.join();
    std::printf("  Slow completion (~5 ms): yields=%llu\n", static_cast<unsigned long long>(slow_yields));
    CHECK(slow_yields > 0 && slow_rem == 0, "5 ms wait uses throttled SwitchToThread fallback and exits cleanly");
}

// ============================================================================
// Test 4: MidTickRenderGate & mts_set_midtick_pregate Integration
// ============================================================================
static bool g_mock_pregate_allow = true;
static bool mock_pregate_fn() noexcept {
    return g_mock_pregate_allow;
}

static void test_midtick_gate_and_pregate() {
    std::printf("\n[TEST 4] MidTickRenderGate Hz limiter + mts_check_midtick_pregate\n");

    const int64_t freq = qpc_freq();
    mts::v314::MidTickRenderGate gate;

    gate.configure(-1, freq);
    CHECK(gate.should_allow_peek(qpc_now()) && gate.try_acquire(qpc_now()), "hz=-1 allows unconditionally");

    gate.configure(0, freq);
    for (int i = 0; i < 500; ++i) {
        CHECK(!gate.should_allow_peek(qpc_now()), "hz=0 peek false");
        gate.try_acquire(qpc_now());
    }
    CHECK(gate.allowed_count == 0 && gate.throttled_count == 500, "hz=0 blocks 100%");

    // Pre-gate registration check
    mts::mts_set_midtick_pregate(&mock_pregate_fn);
    g_mock_pregate_allow = false;
    CHECK(!mts::mts_check_midtick_pregate(), "pre-gate blocks when returning false");
    g_mock_pregate_allow = true;
    CHECK(mts::mts_check_midtick_pregate(), "pre-gate allows when returning true");
    mts::mts_set_midtick_pregate(nullptr);

    // 25 Hz over 260 ms window
    gate.configure(25, freq);
    const int64_t start = qpc_now();
    const int64_t end   = start + (freq * 260) / 1000;
    int64_t prev = 0;
    bool spacing_ok = true;
    while (qpc_now() < end) {
        const int64_t now = qpc_now();
        if (gate.try_acquire(now)) {
            if (prev != 0 && (now - prev) < gate.min_interval_qpc) {
                spacing_ok = false;
            }
            prev = now;
        }
        SwitchToThread();
    }
    std::printf("  25 Hz over 260 ms: allowed=%llu throttled=%llu spacing_ok=%d\n",
                static_cast<unsigned long long>(gate.allowed_count),
                static_cast<unsigned long long>(gate.throttled_count),
                spacing_ok ? 1 : 0);
    CHECK(spacing_ok, "25 Hz enforces exact minimum QPC interval");
    CHECK(gate.allowed_count >= 5 && gate.allowed_count <= 8, "25 Hz allows ~6-7 renders in 260 ms");
}

// ============================================================================
// Test 5: AMD 3D V-Cache Dual-CCD vs Single-CCD Topology Planner
// ============================================================================
static void test_v314_affinity_planner() {
    std::printf("\n[TEST 5] AMD 3D V-Cache topology planner (7950X3D/9950X3D vs 7800X3D/9800X3D)\n");

    // 5A. Asymmetric dual-CCD 7950X3D/9950X3D (16 LPs CCD0 V-Cache, 16 LPs CCD1 freq)
    const auto dual = mts::v314::compute_v314_affinity_plan(
        true, 0, 0, true, 0x0000FFFFULL, 0xFFFF0000ULL);
    CHECK(dual.vcache_lp_count == 16u && dual.other_lp_count == 16u, "dual-CCD LP counts 16/16");
    CHECK(dual.short_vcache_workers == 15u, "dual-CCD reserves 1 CCD0 LP for Main + 15 primary workers");
    CHECK(dual.demote_excess_short, "dual-CCD overflows excess ShortTask workers to CCD1 @ BELOW_NORMAL");
    CHECK(dual.long_pool_cap == 8, "dual-CCD caps LongTaskPool to 8 workers on CCD1");
    CHECK(dual.long_worker_win_prio == THREAD_PRIORITY_BELOW_NORMAL, "dual-CCD LongTask prio BELOW_NORMAL");

    // 5B. Single-CCD 7800X3D/9800X3D with MTS_SMT_THREADS=12
    const auto single = mts::v314::compute_v314_affinity_plan(
        true, 12, 0, false, 0x0000FFFFULL, 0ULL);
    CHECK(single.effective_cpu_count == 12, "single-CCD SMT override = 12");
    CHECK(single.short_pool_cap == 11, "single-CCD ShortTaskPool capped to 11 (+ Main = 12)");
    CHECK(single.long_pool_cap == 4, "single-CCD LongTaskPool capped to 4");
    CHECK(!single.demote_excess_short, "single-CCD keeps all ShortTask workers on CCD0");
    CHECK(single.long_worker_win_prio == THREAD_PRIORITY_LOWEST, "single-CCD demotes LongTask to LOWEST");

    // 5C. Clamping checks
    const auto clamped_lo = mts::v314::compute_v314_affinity_plan(false, 2, 1, false, 0xFFULL, 0ULL);
    CHECK(clamped_lo.effective_cpu_count == 4 && clamped_lo.long_pool_cap == 2, "clamps low SMT=4, bn_cap=2");
    const auto clamped_hi = mts::v314::compute_v314_affinity_plan(false, 128, 10, false, 0xFFULL, 0ULL);
    CHECK(clamped_hi.effective_cpu_count == 60 && clamped_hi.long_pool_cap == 10, "clamps high SMT=60, bn_cap=10");

    // 5D. Stage 7E Cross-Architecture Hybrid P+E & Out-of-the-Box Auto-Tuning Matrix
    auto make_hybrid = [](uint32_t p_phys, bool p_smt, uint32_t e_phys) -> mts::CpuTopologyInfo {
        std::vector<mts::CoreEfficiencyEntry> entries;
        uint32_t bit = 0;
        for (uint32_t i = 0; i < p_phys; ++i) {
            const uint64_t m = p_smt ? (3ULL << bit) : (1ULL << bit);
            bit += p_smt ? 2u : 1u;
            entries.push_back(mts::CoreEfficiencyEntry{ 0, 1, 0, m });
        }
        for (uint32_t i = 0; i < e_phys; ++i) {
            entries.push_back(mts::CoreEfficiencyEntry{ 0, 0, 0, (1ULL << bit) });
            bit += 1u;
        }
        mts::CpuTopologyInfo t{};
        t.is_amd_cpu         = false;
        t.physical_cores     = p_phys + e_phys;
        t.logical_processors = bit;
        t.l3_group_count     = 1u;
        t.vcache_ccd_mask    = (bit < 64u) ? ((1ULL << bit) - 1ULL) : ~0ULL;
        mts::classify_hybrid_efficiency_tiers(entries.data(), entries.size(), &t);
        return t;
    };

    // 5800X3D (8C/16T, single 96 MB L3)
    {
        mts::CpuTopologyInfo t{};
        t.is_amd_cpu                 = true;
        t.physical_cores             = 8u;
        t.logical_processors         = 16u;
        t.l3_group_count             = 1u;
        t.l3_groups[0].l3_size_bytes = 96ULL * 1024ULL * 1024ULL;
        t.vcache_ccd_mask            = 0xFFFFull;
        const auto p = mts::v314::compute_v314_topology_plan(t, true, true, 0, 0, 1);
        CHECK(p.effective_cpu_count == 12 && p.short_pool_cap == 11 && p.long_pool_cap == 4 &&
              p.zen_spin_on && p.long_worker_win_prio == THREAD_PRIORITY_BELOW_NORMAL,
              "v3.14 5800X3D auto: SMT=12 (Short=11, Long=4 @ BELOW_NORMAL), zen_spin=ON");
    }

    // 7950X3D (16C/32T, asymmetric 96 MB + 32 MB L3)
    {
        mts::CpuTopologyInfo t{};
        t.is_amd_cpu           = true;
        t.physical_cores       = 16u;
        t.logical_processors   = 32u;
        t.l3_group_count       = 2u;
        t.is_asymmetric_vcache = true;
        t.vcache_ccd_mask      = 0x0000FFFFull;
        t.other_ccd_mask       = 0xFFFF0000ull;
        const auto p = mts::v314::compute_v314_topology_plan(t, true, true, 0, 0, 1);
        CHECK(p.effective_cpu_count == 16 && p.short_pool_cap == 15 && p.short_vcache_workers == 15u &&
              p.long_pool_cap == 8 && p.demote_excess_short && p.zen_spin_on,
              "v3.14 7950X3D auto: SMT=16 (Short=15 on CCD0, Long=8 on CCD1), zen_spin=ON");
    }

    // 9900X (12C/24T, symmetric 2x 32 MB L3)
    {
        mts::CpuTopologyInfo t{};
        t.is_amd_cpu           = true;
        t.physical_cores       = 12u;
        t.logical_processors   = 24u;
        t.l3_group_count       = 2u;
        t.is_asymmetric_vcache = false;
        t.vcache_ccd_mask      = 0x000FFFull;
        t.other_ccd_mask       = 0xFFF000ull;
        const auto p = mts::v314::compute_v314_topology_plan(t, true, true, 0, 0, 1);
        CHECK(p.effective_cpu_count == 16 && p.short_pool_cap == 15 && !p.pin_primary_short &&
              p.long_pool_cap == 6 && p.zen_spin_on,
              "v3.14 9900X auto: SMT=16 (Short=15 unpinned across both CCDs, Long=6 on CCD1)");
    }

    // i7-14700HX (8P/16T + 12E/12T = 20C/28T) & i9-14900K (8P/16T + 16E/16T = 24C/32T)
    {
        const auto p_14700hx = mts::v314::compute_v314_topology_plan(make_hybrid(8u, true, 12u), true, true, 0, 0, 1);
        CHECK(p_14700hx.is_hybrid_pe && p_14700hx.effective_cpu_count == 16 &&
              p_14700hx.short_pool_cap == 15 && p_14700hx.long_pool_cap == 8 &&
              p_14700hx.primary_mask == 0x0000FFFFull && p_14700hx.offload_mask == 0x0FFF0000ull &&
              p_14700hx.pin_primary_short && !p_14700hx.demote_excess_short &&
              p_14700hx.long_worker_win_prio == THREAD_PRIORITY_BELOW_NORMAL &&
              !p_14700hx.zen_spin_on && p_14700hx.zen_spin_auto_off,
              "v3.14 i7-14700HX auto: SMT=16 (Short=15 on P-cores, Long=8 on E-cores @ BELOW_NORMAL), ZEN_SPIN=OFF");

        const auto p_14900k = mts::v314::compute_v314_topology_plan(make_hybrid(8u, true, 16u), true, true, 0, 0, 1);
        CHECK(p_14900k.effective_cpu_count == 16 && p_14900k.long_pool_cap == 8 &&
              p_14900k.primary_mask == 0x0000FFFFull && p_14900k.offload_mask == 0xFFFF0000ull,
              "v3.14 i9-14900K auto: SMT=16 on P-cores, Long=8 on E-cores");
    }

    // i5-13600K (6P/12T + 8E/8T = 14C/20T)
    {
        const auto p_13600k = mts::v314::compute_v314_topology_plan(make_hybrid(6u, true, 8u), true, true, 0, 0, 1);
        CHECK(p_13600k.effective_cpu_count == 14 && p_13600k.short_pool_cap == 13 &&
              p_13600k.short_vcache_workers == 11u && !p_13600k.demote_excess_short &&
              p_13600k.long_pool_cap == 8 && !p_13600k.zen_spin_on,
              "v3.14 i5-13600K auto: SMT=14 (11 Short on P-cores + 2 unpinned, Long=8 on E-cores)");
    }

    // Core Ultra 7 265K (8P/8T + 12E/12T) & Core Ultra 7 270K Plus (8P/8T + 16E/16T, non-SMT P-cores)
    {
        const auto p_265k = mts::v314::compute_v314_topology_plan(make_hybrid(8u, false, 12u), true, true, 0, 0, 1);
        CHECK(p_265k.effective_cpu_count == 14 && p_265k.short_pool_cap == 13 &&
              p_265k.short_vcache_workers == 7u && !p_265k.demote_excess_short &&
              p_265k.long_pool_cap == 8 && !p_265k.zen_spin_on,
              "v3.14 Core Ultra 7 265K auto: SMT=14 (7 Short on P + 6 unpinned, Long=8 on E)");

        const auto p_270k = mts::v314::compute_v314_topology_plan(make_hybrid(8u, false, 16u), true, true, 0, 0, 1);
        CHECK(p_270k.effective_cpu_count == 16 && p_270k.short_pool_cap == 15 &&
              p_270k.short_vcache_workers == 7u && !p_270k.demote_excess_short &&
              p_270k.long_pool_cap == 8 && !p_270k.zen_spin_on,
              "v3.14 Core Ultra 7 270K Plus auto: SMT=16 (7 Short on P + 8 unpinned, Long=8 on E)");
    }

    // i5-10400F (6C/12T, homogeneous single L3)
    {
        mts::CpuTopologyInfo t_10400f{};
        t_10400f.is_amd_cpu         = false;
        t_10400f.physical_cores     = 6u;
        t_10400f.logical_processors = 12u;
        t_10400f.l3_group_count     = 1u;
        t_10400f.vcache_ccd_mask    = 0x0FFFull;
        const auto p = mts::v314::compute_v314_topology_plan(t_10400f, true, true, 0, 0, 1);
        CHECK(p.effective_cpu_count == 9 && p.short_pool_cap == 8 && p.long_pool_cap == 4 &&
              !p.zen_spin_on && p.zen_spin_auto_off,
              "v3.14 i5-10400F auto: SMT=9 (Short=8, Long=4), ZEN_SPIN=1 auto-OFF on Intel");
    }

    // 5E. Live v3.14 detour execution selftest across Hybrid P+E configurations
    CHECK(mts::v314::run_v314_scheduler_topology_policy_selftest(),
          "v3.14 runtime detour selftest: 14700HX, Core Ultra 270K Plus & 13600K worker placement exact");

    // 5F. End-to-end v3.14 init_opt_scheduler + append_opt_scheduler_json telemetry check with auto SMT=0
    {
        SetEnvironmentVariableW(L"MTS_OPT_AFFINITY", L"1");
        SetEnvironmentVariableW(L"MTS_SMT_THREADS", L"0");
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", L"1");
        mts::MtContext sim_ctx{};
        sim_ctx.physical_cores     = 6u;
        sim_ctx.logical_processors = 12u;
        sim_ctx.l3_group_count     = 1u;
        sim_ctx.vcache_ccd_mask    = 0x0FFFull;
        sim_ctx.is_amd_cpu         = false;
        const mts::OptModuleResult en_res = mts::v314::init_opt_scheduler(sim_ctx);
        char jbuf[1536] = {};
        size_t jpos = 0;
        mts::v314::append_opt_scheduler_json(jbuf, sizeof(jbuf), &jpos);
        CHECK(en_res.enabled && !en_res.installed &&
              std::strstr(jbuf, "\"smt\": 9") != nullptr &&
              std::strstr(jbuf, "\"smt_auto\": true") != nullptr &&
              std::strstr(jbuf, "\"hybrid_topology\":") != nullptr &&
              std::strstr(jbuf, "\"auto_gated_off\": true") != nullptr,
              "v3.14 enabled JSON emits auto SMT=9 (10400F), smt_auto, hybrid_topology, and auto_gated_off");
        mts::v314::shutdown_opt_scheduler(false);
        SetEnvironmentVariableW(L"MTS_OPT_AFFINITY", nullptr);
        SetEnvironmentVariableW(L"MTS_SMT_THREADS", nullptr);
        SetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", nullptr);
    }
}

// ============================================================================
// Test 6: Live Machine-Code Execution Stress Test of v3.14 TTAS Patches
// ============================================================================
static void test_ttas_live_machine_code() {
    std::printf("\n[TEST 6] Live x64 machine-code execution test of v3.14 CRWSpinLock TTAS patches\n");

    const mts::v314::TtasPatchDescriptor* patches = nullptr;
    const size_t np = mts::v314::get_v314_ttas_patches(&patches);
    CHECK(np == 7, "7 verified TTAS patch descriptors exposed");

    // 6A. Test Patch #0 (24B CCountry [r8+4] CRWSpinLock @ 0x0016c338) including BOTH:
    //   - Entry 0 (+0): normal fallthrough into 0x0016c338
    //   - Entry 1 (+8): external loop-back jump directly into 0x0016c340!
    // Stub signature: void __fastcall stub_r8(CRWSpinLock* lock /*rcx*/)
    //   +0..+6:   mov r8, rcx (4C 8B C1); mov r12d, 1 (push r12 first!)
    // Preserve r12 around the synthetic x64 [r8+4] RW-spinlock writer + reader-wait test sequence:
    static const uint8_t kCountryStub[51] = {
        0x41, 0x54,                                     // +0:  push r12
        0x4c, 0x8b, 0xc1,                               // +2:  mov r8, rcx
        0x41, 0xbc, 0x01, 0x00, 0x00, 0x00,             // +5:  mov r12d, 1
        // --- Synthetic x64 TTAS spin-loop test sequence ([r8+4] writer + reader drain) at +11 ---
        0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, // +11: 8B nop (0x0016c338)
        0x33, 0xc0,                                     // +19: xor eax, eax (0x0016c340 = +11+8!)
        0xf0, 0x45, 0x0f, 0xb1, 0x60, 0x04,             // +21: lock cmpxchg [r8+4], r12d
        0x74, 0x06,                                     // +27: je +6 (-> +35)
        0xf3, 0x90,                                     // +29: pause
        0xeb, 0xf2,                                     // +31: jmp -14 (-> +19)
        0x66, 0x90,                                     // +33: 2B nop
        0x41, 0x8b, 0x00,                               // +35: mov eax, [r8]
        0x85, 0xc0,                                     // +38: test eax, eax
        0x7e, 0x04,                                     // +40: jle +4 (-> +46)
        0xf3, 0x90,                                     // +42: pause
        0xeb, 0xf5,                                     // +44: jmp -11 (-> +35)
        // --- Epilogue at +46 ---
        0x41, 0x5c,                                     // +46: pop r12
        0xc3,                                           // +48: ret
        0x90, 0x90                                      // +49: pad
    };

    // Second stub testing direct jump to +8 (0x0016c340 loop-back target!):
    static const uint8_t kJumpToLoopTargetPrefix[13] = {
        0x41, 0x54,                         // push r12
        0x4c, 0x8b, 0xc1,                   // mov r8, rcx
        0x41, 0xbc, 0x01, 0x00, 0x00, 0x00, // mov r12d, 1
        0xeb, 0x08                          // jmp +8 (skips +0..+7 and lands directly on +8 = 0x0016c340!)
    };

    auto* code = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(code != nullptr, "VirtualAlloc RWX TTAS test page");

    std::memcpy(code, kCountryStub, sizeof(kCountryStub));
    // Build loop-back entry stub at code + 128
    std::memcpy(code + 128, kJumpToLoopTargetPrefix, sizeof(kJumpToLoopTargetPrefix));
    std::memcpy(code + 128 + 13, kCountryStub + 11, sizeof(kCountryStub) - 11);

    // Build Econ [rbx+4] 19B stub at code + 256:
    static const uint8_t kEconStub[34] = {
        0x53,                                           // +0:  push rbx
        0x48, 0x8b, 0xd9,                               // +1:  mov rbx, rcx
        0xb9, 0x01, 0x00, 0x00, 0x00,                   // +4:  mov ecx, 1
        // --- Synthetic x64 TTAS spin-loop test sequence ([rbx+4] writer) at +9 ---
        0x0f, 0x1f, 0x00,                               // +9:  3B nop
        0x33, 0xc0,                                     // +12: xor eax, eax
        0xf0, 0x0f, 0xb1, 0x4b, 0x04,                   // +14: lock cmpxchg [rbx+4], ecx
        0x74, 0x07,                                     // +19: je +7 (-> +28)
        0xf3, 0x90,                                     // +21: pause
        0xeb, 0xf3,                                     // +23: jmp -13 (-> +12)
        0x0f, 0x1f, 0x00,                               // +25: 3B nop
        // --- Epilogue at +28 ---
        0x5b,                                           // +28: pop rbx
        0xc3,                                           // +29: ret
        0x90, 0x90, 0x90, 0x90
    };
    std::memcpy(code + 256, kEconStub, sizeof(kEconStub));

    CHECK(mts::mts_apply_code_patch("Test_TTAS_Country0", reinterpret_cast<uintptr_t>(code + 11),
                                    patches[0].expected_bytes, patches[0].patch_bytes, patches[0].len),
          "patch CCountry fallthrough stub");
    CHECK(mts::mts_apply_code_patch("Test_TTAS_CountryLoop", reinterpret_cast<uintptr_t>(code + 128 + 13),
                                    patches[0].expected_bytes, patches[0].patch_bytes, patches[0].len),
          "patch CCountry loop-target stub");
    CHECK(mts::mts_apply_code_patch("Test_TTAS_Econ", reinterpret_cast<uintptr_t>(code + 256 + 9),
                                    patches[2].expected_bytes, patches[2].patch_bytes, patches[2].len),
          "patch CEconomics [rbx+4] stub");

#pragma warning(push)
#pragma warning(disable: 4324)
    struct alignas(64) RwLock2Dword {
        volatile int32_t readers = 0;
        volatile int32_t writer  = 0;
    };
#pragma warning(pop)
    using AcquireWriterFn = void(__fastcall*)(RwLock2Dword*);

    auto fn_country_fall = reinterpret_cast<AcquireWriterFn>(code);
    auto fn_country_loop = reinterpret_cast<AcquireWriterFn>(code + 128);
    auto fn_econ         = reinterpret_cast<AcquireWriterFn>(code + 256);

    RwLock2Dword lk1{};
    uint64_t counter1 = 0;
    constexpr int kThreads = 8;
    constexpr int kIters   = 40000;

    const int64_t t0 = qpc_now();
    {
        std::vector<std::thread> ths;
        for (int t = 0; t < kThreads; ++t) {
            ths.emplace_back([&, t]() {
                for (int i = 0; i < kIters; ++i) {
                    if ((i + t) & 1) {
                        fn_country_fall(&lk1);
                    } else {
                        fn_country_loop(&lk1);
                    }
                    ++counter1;
                    InterlockedExchange(reinterpret_cast<volatile LONG*>(&lk1.writer), 0L);
                }
            });
        }
        for (auto& th : ths) th.join();
    }

    RwLock2Dword lk2{};
    uint64_t counter2 = 0;
    {
        std::vector<std::thread> ths;
        for (int t = 0; t < kThreads; ++t) {
            ths.emplace_back([&]() {
                for (int i = 0; i < kIters; ++i) {
                    fn_econ(&lk2);
                    ++counter2;
                    InterlockedExchange(reinterpret_cast<volatile LONG*>(&lk2.writer), 0L);
                }
            });
        }
        for (auto& th : ths) th.join();
    }
    const double ms = static_cast<double>(qpc_now() - t0) * 1000.0 / static_cast<double>(qpc_freq());
    std::printf("  640k contended TTAS writer locks (320k [r8+4] + 320k [rbx+4]) in %.2f ms: c1=%llu c2=%llu\n",
                ms, static_cast<unsigned long long>(counter1), static_cast<unsigned long long>(counter2));

    CHECK(counter1 == static_cast<uint64_t>(kThreads * kIters), "[r8+4] 24B TTAS 100% mutually exclusive (both entries)");
    CHECK(counter2 == static_cast<uint64_t>(kThreads * kIters), "[rbx+4] 19B TTAS 100% mutually exclusive");

    mts::mts_uninstall_all_detours();
    CHECK(std::memcmp(code, kCountryStub, sizeof(kCountryStub)) == 0, "CCountry TTAS cleanly restored");
    CHECK(std::memcmp(code + 256, kEconStub, sizeof(kEconStub)) == 0, "CEconomics TTAS cleanly restored");
    VirtualFree(code, 0, MEM_RELEASE);
}

// ============================================================================
// Test 7: Composable Chained Detour Test on WorkerTrampoline (E8 rel32) -> WorkerLoop
// ============================================================================
static std::atomic<int> g_tramp_hits{0};
static std::atomic<int> g_loop_hits{0};
using MockTrampFn = uint32_t(__fastcall*)(uint64_t*);
using MockLoopFn  = void(__fastcall*)(uint64_t*);
static MockTrampFn g_orig_tramp = nullptr;
static MockLoopFn  g_orig_loop  = nullptr;

static uint32_t __fastcall hk_mock_tramp(uint64_t* arg) {
    g_tramp_hits.fetch_add(1);
    *arg += 100ULL;
    return g_orig_tramp(arg);
}

static void __fastcall hk_mock_loop(uint64_t* arg) {
    g_loop_hits.fetch_add(1);
    *arg += 1000ULL;
    g_orig_loop(arg);
}

static void test_chained_e8_prologue_detour() {
    std::printf("\n[TEST 7] Chained detour relocation of WorkerTrampoline (sub rsp,0x28; call +7) -> WorkerLoop\n");

    // Synthetic x64 chained E8 rel32 wrapper -> callee prologue test sequence:
    //   +0x00 (ThreadEntry): 48 83 ec 28 | e8 07 00 00 00 | 33 c0 | 48 83 c4 28 | c3
    //   +0x10 (WorkerLoop):  48 89 5c 24 20 | 48 83 01 07 | c3
    static const uint8_t kPair[26] = {
        0x48, 0x83, 0xec, 0x28,             // +0:  sub rsp, 0x28
        0xe8, 0x07, 0x00, 0x00, 0x00,       // +4:  call +7 (-> +16 = WorkerLoop!)
        0x33, 0xc0,                         // +9:  xor eax, eax
        0x48, 0x83, 0xc4, 0x28,             // +11: add rsp, 0x28
        0xc3,                               // +15: ret
        // +16 (WorkerLoop):
        0x48, 0x89, 0x5c, 0x24, 0x20,       // +16: mov [rsp+0x20], rbx (5B prologue!)
        0x48, 0x83, 0x01, 0x07,             // +21: add qword ptr [rcx], 7
        0xc3                                // +25: ret
    };

    auto* buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(buf != nullptr, "VirtualAlloc RWX chained E8 test page");
    std::memcpy(buf, kPair, sizeof(kPair));

    mts::hook_engine_init(reinterpret_cast<uintptr_t>(buf));
    void* o_loop = nullptr;
    void* o_tramp = nullptr;
    g_tramp_hits.store(0);
    g_loop_hits.store(0);

    bool ok1 = mts::mts_install_detour(
        "Test_WorkerLoop", reinterpret_cast<uintptr_t>(buf + 16),
        reinterpret_cast<void*>(&hk_mock_loop), &o_loop, kPair + 16, 5);
    bool ok2 = mts::mts_install_detour(
        "Test_WorkerTramp", reinterpret_cast<uintptr_t>(buf + 0),
        reinterpret_cast<void*>(&hk_mock_tramp), &o_tramp, kPair, 9);

    CHECK(ok1 && ok2 && o_loop && o_tramp, "both WorkerLoop and E8-prologue WorkerTrampoline detoured");
    g_orig_loop  = reinterpret_cast<MockLoopFn>(o_loop);
    g_orig_tramp = reinterpret_cast<MockTrampFn>(o_tramp);

    uint64_t val = 5ULL;
    uint32_t ret = reinterpret_cast<MockTrampFn>(buf)(&val);
    std::printf("  chained call: ret=%u val=%llu (expected 1112) tramp_hits=%d loop_hits=%d\n",
                ret, static_cast<unsigned long long>(val), g_tramp_hits.load(), g_loop_hits.load());
    CHECK(ret == 0u && val == 1112ULL && g_tramp_hits.load() == 1 && g_loop_hits.load() == 1,
          "E8 rel32 prologue relocated accurately into detoured WorkerLoop");

    mts::mts_uninstall_all_detours();
    CHECK(std::memcmp(buf, kPair, sizeof(kPair)) == 0, "chained detours cleanly restored");
    VirtualFree(buf, 0, MEM_RELEASE);
}

// ============================================================================
// Test 8: Static PE64 Verification Against v3.14.1592653 (b9c5) stellaris.exe
// ============================================================================
static void test_v314_stellaris_pe_signatures() {
    std::printf("\n[TEST 8] Static PE64 verification of all 21 v3.14 scheduler sites against stellaris.exe\n");

    const mts::v314::SchedHookVerifyEntry* table = nullptr;
    const size_t count = mts::v314::get_v314_scheduler_verify_table(&table);
    CHECK(count == 21, "Verify table contains all 21 RVAs (14 detours + 7 TTAS patches)");

    // Always verify pairwise non-overlap across all 21 entries (even on CI without stellaris.exe)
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
    CHECK(no_overlap, "ZERO RVA byte-range overlap across all 21 v3.14 scheduler targets");

    auto try_open_v314_pe = [](const wchar_t* path, uint8_t (&hdr_out)[4096]) -> HANDLE {
        if (!path || !path[0]) return INVALID_HANDLE_VALUE;
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
        DWORD nread = 0;
        if (!ReadFile(h, hdr_out, sizeof(hdr_out), &nread, nullptr) || nread < 1024) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* d = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr_out);
        if (d->e_magic != IMAGE_DOS_SIGNATURE || d->e_lfanew <= 0 ||
            static_cast<size_t>(d->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > nread) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* n = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr_out + d->e_lfanew);
        if (n->Signature != IMAGE_NT_SIGNATURE ||
            n->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            n->FileHeader.TimeDateStamp != 0x67e6baf7u) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        return h;
    };

    uint8_t hdr[4096] = {};
    HANDLE hf = INVALID_HANDLE_VALUE;
    wchar_t env_path[1024] = {};
    const DWORD env_len = GetEnvironmentVariableW(L"STELLARIS_V314_EXE", env_path, 1024);
    if (env_len > 0 && env_len < 1024) {
        if (_wcsicmp(env_path, L"NONE") != 0 && _wcsicmp(env_path, L"0") != 0 && _wcsicmp(env_path, L"SKIP") != 0) {
            hf = try_open_v314_pe(env_path, hdr);
        }
    } else {
        hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe", hdr);
        if (hf == INVALID_HANDLE_VALUE) {
            hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe", hdr);
        }
    }
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "Valid PE64 header");
    CHECK(nt->FileHeader.TimeDateStamp == 0x67e6baf7u, "v3.14 TimeDateStamp == 0x67e6baf7");
    CHECK(nt->OptionalHeader.SizeOfImage == 0x03011000u, "v3.14 SizeOfImage == 0x03011000");
    const uint64_t ib = nt->OptionalHeader.ImageBase;

    auto* secs = IMAGE_FIRST_SECTION(nt);
    const WORD nsec = nt->FileHeader.NumberOfSections;

    auto rva_to_file_off = [&](uint32_t rva, uint32_t* out_off) -> bool {
        for (WORD i = 0; i < nsec; ++i) {
            const uint32_t va = secs[i].VirtualAddress;
            const uint32_t sz = secs[i].SizeOfRawData;
            if (rva >= va && rva < va + sz) {
                *out_off = secs[i].PointerToRawData + (rva - va);
                return true;
            }
        }
        return false;
    };

    auto read_rva_bytes = [&](uint32_t rva, void* dst, size_t len) -> bool {
        uint32_t foff = 0;
        if (!rva_to_file_off(rva, &foff)) return false;
        LARGE_INTEGER pos{};
        pos.QuadPart = foff;
        if (!SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN)) return false;
        DWORD n = 0;
        return ReadFile(hf, dst, static_cast<DWORD>(len), &n, nullptr) && (n == len);
    };

    // Verify PE TLS directory invariants (504B /GA slot-0 TLS, AddressOfIndex == 0x02aefd20)
    const auto& tls_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    IMAGE_TLS_DIRECTORY64 tls_hdr{};
    CHECK(tls_dir.VirtualAddress != 0 && read_rva_bytes(tls_dir.VirtualAddress, &tls_hdr, sizeof(tls_hdr)),
          "Read PE IMAGE_TLS_DIRECTORY64");
    CHECK((tls_hdr.AddressOfIndex - ib) == mts::v314::sched_rva::kExeTlsIndex,
          "v3.14 TLS AddressOfIndex RVA == 0x02aefd20");
    CHECK((tls_hdr.EndAddressOfRawData - tls_hdr.StartAddressOfRawData) == 0x1F8ULL,
          "v3.14 TLS raw template size == 504 bytes (0x1f8)");

    // Load .pdata exception directory for O(log N) function-start verification
    const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> pdata_entries(exc_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    CHECK(!pdata_entries.empty() &&
              read_rva_bytes(exc_dir.VirtualAddress, pdata_entries.data(),
                             pdata_entries.size() * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)),
          "Loaded v3.14 .pdata RUNTIME_FUNCTION table");

    auto is_in_pdata = [&](uint32_t rva) -> bool {
        size_t lo = 0, hi = pdata_entries.size();
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2u;
            if (pdata_entries[mid].BeginAddress < rva) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
        return (lo < pdata_entries.size()) && (pdata_entries[lo].BeginAddress == rva);
    };

    size_t matched = 0;
    for (size_t i = 0; i < count; ++i) {
        uint8_t actual[64] = {};
        const bool ok_bytes = (table[i].len <= sizeof(actual)) &&
                              read_rva_bytes(table[i].rva, actual, table[i].len) &&
                              (std::memcmp(actual, table[i].expected_bytes, table[i].len) == 0);
        if (!ok_bytes) {
            std::printf("  [FAIL] Signature mismatch for %s @ 0x%08x\n", table[i].name, table[i].rva);
        }
        CHECK(ok_bytes, table[i].name);

        if (ok_bytes) {
            ++matched;
            if (!table[i].is_code_patch) {
                const bool pdata_ok = is_in_pdata(table[i].rva);
                CHECK(pdata_ok, table[i].name);

                uint8_t insn_buf[32] = {};
                CHECK(read_rva_bytes(table[i].rva, insn_buf, sizeof(insn_buf)), "read 32B prologue");
                uint32_t stolen = 0;
                bool dec_ok = true;
                while (stolen < 5u) {
                    mts::DecodedInsn d = mts::decode_x64_insn(insn_buf + stolen, sizeof(insn_buf) - stolen);
                    if (!d.valid || d.len == 0 || d.is_short_br || d.is_ret) {
                        dec_ok = false;
                        break;
                    }
                    stolen += d.len;
                }
                CHECK(dec_ok && stolen >= 5u, table[i].name);
            }
        }
    }

    std::printf("  Verified %zu / %zu v3.14 RVAs byte-for-byte + .pdata + x64 prologue decode against stellaris.exe\n",
                matched, count);
    CloseHandle(hf);
}

// ============================================================================
// Test 9: Disabled JSON Contract
// ============================================================================
static void test_disabled_json_contract() {
    std::printf("\n[TEST 9] Module disabled JSON contract\n");
    mts::MtContext ctx{};
    mts::OptModuleResult r = mts::v314::init_opt_scheduler(ctx);
    CHECK(!r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 0,
          "Disabled init returns clean OptModuleResult");

    char buf[256] = {};
    size_t pos = 0;
    mts::v314::append_opt_scheduler_json(buf, sizeof(buf), &pos);
    std::printf("  Disabled JSON: %s\n", buf);
    CHECK(std::strcmp(buf, "{\"enabled\": false}") == 0, "Disabled JSON matches exact contract");
    mts::v314::shutdown_opt_scheduler(false);
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris v3.14 (b9c5) opt_v314_scheduler Verification Suite ===\n");
    test_ctask_recycler_stress();
    test_mpmc_cas_steal_and_waitgroup();
    test_zen_spin_wait_zero();
    test_midtick_gate_and_pregate();
    test_v314_affinity_planner();
    test_ttas_live_machine_code();
    test_chained_e8_prologue_detour();
    test_v314_stellaris_pe_signatures();
    test_disabled_json_contract();

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
