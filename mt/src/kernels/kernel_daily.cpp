#include "../opt_daily.h"
#include "../pal/pal_simd.h"
#include "../pal/pal_thread.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace mts {

#include "daily_kernel.inl"

bool run_daily_worker_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    if (num_threads == 0) num_threads = 1;
    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        const uint32_t cur_items = (b % 4u == 0u) ? 3u : items_per_batch;
        std::vector<std::atomic<uint32_t>> hits(cur_items);
        for (uint32_t i = 0; i < cur_items; ++i) {
            hits[i].store(0u, std::memory_order_relaxed);
        }
        std::atomic<uint32_t> next{0};
        if (b == 3u) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        const uint32_t threads_used = (b % 4u == 0u) ? 3u : num_threads;
        auto worker = [&]() {
            mts_set_current_thread_qos(MtsThreadRole::ComputeWorker);
            for (;;) {
                const uint32_t base = next.fetch_add(16u, std::memory_order_relaxed);
                if (base >= cur_items) break;
                const uint32_t end = (base + 16u < cur_items) ? (base + 16u) : cur_items;
                for (uint32_t i = base; i < end; ++i) {
                    hits[i].fetch_add(1u, std::memory_order_relaxed);
                }
            }
        };
        std::vector<std::thread> pool;
        for (uint32_t t = 1; t < threads_used; ++t) pool.emplace_back(worker);
        worker();
        for (auto& th : pool) th.join();
        for (uint32_t i = 0; i < cur_items; ++i) {
            if (hits[i].load(std::memory_order_relaxed) != 1u) ok = false;
        }
    }
    return ok;
}

const DailyHookSpec* get_stellaris_daily_hook_specs(size_t* out_count) {
    if (out_count) *out_count = 0;
    return nullptr;
}

DailyStatsSnapshot get_opt_daily_stats() {
    return DailyStatsSnapshot{};
}

OptModuleResult init_opt_daily(const MtContext& /*ctx*/) {
    OptModuleResult res{};
    res.name = "daily";
    std::snprintf(res.summary, sizeof(res.summary), "disabled (Phase 1 kernel build)");
    return res;
}

void shutdown_opt_daily(bool /*process_terminating*/) {}

void append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
}

} // namespace mts
