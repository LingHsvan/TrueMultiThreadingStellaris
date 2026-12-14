// Pure C++20 core algorithms for opt_s5_daily (shared by Windows opt_s5_daily.cpp
// and portable macOS/CTest kernel_s5_daily.cpp).

bool s5_daily_cpu_supports_avx2() {
#if defined(__aarch64__)
    return true;
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = (info[2] & (1 << 27)) != 0;
    const bool avx     = (info[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
#else
    return false;
#endif
}

int64_t s5_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kBias = 0xb504f333ULL;
    constexpr uint64_t kSpan = 0x16a09e666ULL;
    const uint64_t ua = static_cast<uint64_t>(a) + kBias;
    const uint64_t ub = static_cast<uint64_t>(b) + kBias;
    if (ua <= kSpan && ub <= kSpan) {
        return (a * b) / s5_daily_rva::kFixedPointOne;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / s5_daily_rva::kFixedPointOne;
    const int64_t r  = hi - q * s5_daily_rva::kFixedPointOne;
    return (r * lo) / s5_daily_rva::kFixedPointOne + q * lo;
}

int64_t s5_to_q7_exact(int64_t v) noexcept {
    const int64_t q = v / s5_daily_rva::kFixedPointOne;
    const int64_t r = v - q * s5_daily_rva::kFixedPointOne;
    return (q * 128LL) + ((r * 128LL) / s5_daily_rva::kFixedPointOne);
}

int32_t s5_mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target, bool use_avx2) noexcept {
    if (!ids || count <= 0) return -1;
    int32_t i = 0;
#if defined(__aarch64__)
    if (use_avx2 && count >= 8) {
        const int32x4_t vt = vdupq_n_s32(target);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const uint32x4_t c0 = vceqq_s32(vld1q_s32(ids + i), vt);
            const uint32x4_t c1 = vceqq_s32(vld1q_s32(ids + i + 4), vt);
            if (vmaxvq_u32(vorrq_u32(c0, c1)) != 0u) {
                for (int32_t k = 0; k < 8; ++k) {
                    if (ids[i + k] == target) return i + k;
                }
            }
        }
    }
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    if (use_avx2 && count >= 8) {
        const __m256i vt = _mm256_set1_epi32(target);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const int m = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vt));
            if (m != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(m));
                _mm256_zeroupper();
                return i + static_cast<int32_t>(bit >> 2);
            }
        }
        _mm256_zeroupper();
    }
#endif
    for (; i < count; ++i) {
        if (ids[i] == target) return i;
    }
    return -1;
}

void s5_build_lpt_bucket_order(
    const uint32_t*       weights,
    int32_t               begin,
    int32_t               end,
    uint32_t              heavy_thresh,
    uint32_t              med_thresh,
    std::vector<int32_t>& out_order,
    size_t*               out_heavy_count)
{
    const int32_t n = (end > begin) ? (end - begin) : 0;
    out_order.resize(static_cast<size_t>(n));
    if (n == 0) {
        if (out_heavy_count) *out_heavy_count = 0;
        return;
    }

    size_t c_heavy = 0;
    size_t c_med   = 0;
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t w = weights[i];
        if (w >= heavy_thresh) ++c_heavy;
        else if (w >= med_thresh) ++c_med;
    }

    size_t pos_h = 0;
    size_t pos_m = c_heavy;
    size_t pos_l = c_heavy + c_med;
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t w = weights[i];
        if (w >= heavy_thresh)    out_order[pos_h++] = begin + i;
        else if (w >= med_thresh) out_order[pos_m++] = begin + i;
        else                      out_order[pos_l++] = begin + i;
    }
    if (out_heavy_count) *out_heavy_count = c_heavy;
}

void s5_cloak_sparse_merge_pure(
    const std::vector<const std::vector<S5CloakEntry>*>& sources,
    std::vector<uint32_t>&     stamp,
    std::vector<int32_t>&      best_val,
    std::vector<uint32_t>&     best_handle,
    uint32_t&                  cur_gen,
    std::vector<S5CloakEntry>& out_merged)
{
    out_merged.clear();
    if (sources.empty()) return;

    ++cur_gen;
    if (cur_gen == 0u) {
        std::fill(stamp.begin(), stamp.end(), 0u);
        cur_gen = 1u;
    }
    const uint32_t g = cur_gen;

    static thread_local std::vector<uint32_t> t_touched;
    t_touched.clear();

    for (const auto* src : sources) {
        if (!src) continue;
        for (const auto& e : *src) {
            if (e.strength <= 0) continue;
            const uint32_t sidx = e.sys_h & 0x00FFFFFFu;
            if (sidx >= stamp.size()) {
                const size_t new_sz = static_cast<size_t>(sidx) + 256u;
                stamp.resize(new_sz, 0u);
                best_val.resize(new_sz, 0);
                best_handle.resize(new_sz, 0u);
            }
            if (stamp[sidx] != g) {
                stamp[sidx]       = g;
                best_val[sidx]    = e.strength;
                best_handle[sidx] = e.sys_h;
                t_touched.push_back(sidx);
            } else if (e.strength > best_val[sidx]) {
                best_val[sidx] = e.strength;
            }
        }
    }

    out_merged.reserve(t_touched.size());
    for (uint32_t sidx : t_touched) {
        out_merged.push_back({ best_handle[sidx], best_val[sidx] });
    }
}

bool run_s5_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    S5DailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0, true);

    struct TestJob {
        std::vector<std::atomic<uint32_t>>* hits;
        std::atomic<uint32_t>               next{0};
        uint32_t                            count = 0;
    };

    auto worker = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* j = static_cast<TestJob*>(raw);
        for (;;) {
            const uint32_t base = j->next.fetch_add(4u, std::memory_order_relaxed);
            if (base >= j->count) break;
            const uint32_t end = (base + 4u < j->count) ? (base + 4u) : j->count;
            for (uint32_t i = base; i < end; ++i) {
                (*j->hits)[i].fetch_add(1u, std::memory_order_relaxed);
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        if (!test_pool.try_acquire_dispatch()) { ok = false; break; }
        std::vector<std::atomic<uint32_t>> hits(items_per_batch);
        for (uint32_t i = 0; i < items_per_batch; ++i) hits[i].store(0u, std::memory_order_relaxed);

        TestJob job{};
        job.hits  = &hits;
        job.count = items_per_batch;

        const uint32_t widths[] = { 2u, num_threads, 3u, num_threads, 4u, 2u, 1u, num_threads };
        uint32_t req = widths[b % MTS_COUNTOF(widths)];
        if (req > num_threads) req = num_threads;
        if (b == 3u) {
#if defined(_WIN32)
            Sleep(2);
#else
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
#endif
        }
        test_pool.run_parallel_locked(worker, &job, req);
        test_pool.release_dispatch();

        for (uint32_t i = 0; i < items_per_batch; ++i) {
            if (hits[i].load() != 1u) ok = false;
        }
    }

    test_pool.shutdown(false);
    return ok;
}
