#include "../opt_s5_daily.h"
#include "../pal/pal_platform.h"
#include "../pal/pal_sync.h"
#include "../pal/pal_thread.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace mts {

namespace {

class S5DailyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t /*affinity_mask*/, bool /*is_amd*/) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 16u ? 16u : total_threads);
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    bool try_acquire_dispatch() noexcept {
        bool expected = false;
        return dispatch_busy_.compare_exchange_strong(expected, true, std::memory_order_acquire, std::memory_order_relaxed);
    }

    void release_dispatch() noexcept {
        dispatch_busy_.store(false, std::memory_order_release);
    }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> g(lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                const uint32_t wi = i + 1u;
                workers_.emplace_back([this, wi]() { worker_loop(wi); });
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
    }

    void run_parallel_locked(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
        if (max_workers <= 1u || total_threads_ <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        ensure_started();
        const uint32_t n = (active_total_ < max_workers) ? active_total_ : max_workers;
        if (n <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }

        const uint32_t bg = active_total_ - 1u;
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg, std::memory_order_release);

        {
            std::lock_guard<std::mutex> g(lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            cv_.notify_all();
        }

        fn(ctx, 0u, n);

        uint32_t spins = 0;
        while (remaining_.load(std::memory_order_acquire) != 0u) {
            mts_spin_backoff(spins++);
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (!started_.load(std::memory_order_acquire) || process_terminating) return;
        std::vector<std::thread> to_join;
        {
            std::lock_guard<std::mutex> g(lock_);
            stopping_.store(true, std::memory_order_release);
            gen_.fetch_add(1u, std::memory_order_release);
            cv_.notify_all();
            to_join.swap(workers_);
        }
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
        started_.store(false, std::memory_order_release);
    }

private:
    void worker_loop(uint32_t my_idx) {
        mts_set_current_thread_qos(MtsThreadRole::ComputeWorker);
        uint64_t seen_gen = 0;
        for (;;) {
            uint64_t cur_gen = gen_.load(std::memory_order_acquire);
            if (cur_gen == seen_gen) {
                uint32_t spins = 0;
                while (spins < 1200u) {
                    if (gen_.load(std::memory_order_acquire) != seen_gen) break;
                    mts_cpu_relax();
                    ++spins;
                }
                cur_gen = gen_.load(std::memory_order_acquire);
                if (cur_gen == seen_gen) {
                    std::unique_lock<std::mutex> lk(lock_);
                    while ((cur_gen = gen_.load(std::memory_order_acquire)) == seen_gen &&
                           !stopping_.load(std::memory_order_acquire)) {
                        cv_.wait(lk);
                    }
                }
            }
            if (stopping_.load(std::memory_order_acquire)) break;
            seen_gen = cur_gen;

            TaskFn fn = job_fn_;
            void* ctx = job_ctx_;
            const uint32_t n = job_num_workers_;
            if (fn && my_idx < n) {
                fn(ctx, my_idx, n);
            }
            remaining_.fetch_sub(1u, std::memory_order_release);
        }
    }

    uint32_t                 total_threads_   = 1u;
    uint32_t                 active_total_    = 1u;
    std::atomic<bool>        dispatch_busy_{false};
    std::atomic<bool>        started_{false};
    std::atomic<bool>        stopping_{false};
    std::atomic<uint64_t>    gen_{0};
    std::atomic<uint32_t>    remaining_{0};
    TaskFn                   job_fn_          = nullptr;
    void*                    job_ctx_         = nullptr;
    uint32_t                 job_num_workers_ = 1u;
    std::mutex               lock_;
    std::condition_variable  cv_;
    std::vector<std::thread> workers_;
};

} // namespace

#include "s5_daily_kernel.inl"

} // namespace mts
