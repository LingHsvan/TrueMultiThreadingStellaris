// Pure C++20 core algorithms for opt_s4_daily (shared by Windows opt_s4_daily.cpp
// and portable macOS/CTest kernel_s4_daily.cpp).

inline int64_t clamp_mod_val_s4(int64_t val, int32_t mod_id, const uint8_t* defs) noexcept {
    if (defs && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<size_t>(mod_id) * s4_daily_rva::kModDefStride + s4_daily_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > s4_daily_rva::kFixedPointOne) return s4_daily_rva::kFixedPointOne;
        }
    }
    return val;
}

bool s4_daily_cpu_supports_avx2() {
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

size_t s4_robinhood_drain_u32(
    uint8_t*  buckets,
    int32_t*  count_ptr,
    uint32_t  mask,
    uint8_t   max_psl,
    uint32_t* out_keys,
    size_t    out_cap,
    bool      use_avx2)
{
    if (!buckets || !count_ptr) return 0u;
    const int32_t target_cnt = *count_ptr;
    if (target_cnt <= 0) return 0u;

    const int64_t total_slots = static_cast<int64_t>(static_cast<int32_t>(mask + 1u + static_cast<uint32_t>(max_psl)));
    if (total_slots <= 0) {
        *count_ptr = 0;
        return 0u;
    }

    size_t extracted = 0;
    int32_t remaining = target_cnt;
    int64_t i = 0;

#if defined(__aarch64__)
    if (use_avx2 && total_slots >= 4) {
        const uint64x2_t psl_mask = vdupq_n_u64(0xFFULL);
        const int64_t limit = total_slots - 3;
        for (; i < limit && remaining > 0; i += 4) {
            const uint64x2_t v0 = vld1q_u64(reinterpret_cast<const uint64_t*>(buckets + i * 8));
            const uint64x2_t v1 = vld1q_u64(reinterpret_cast<const uint64_t*>(buckets + (i + 2) * 8));
            const uint64x2_t any = vorrq_u64(vandq_u64(v0, psl_mask), vandq_u64(v1, psl_mask));
            if (vmaxvq_u32(vreinterpretq_u32_u64(any)) != 0u) {
                for (int64_t lane = 0; lane < 4 && remaining > 0; ++lane) {
                    uint8_t* b = buckets + (i + lane) * 8;
                    if (b[0] != 0u) {
                        b[0] = 0u;
                        if (out_keys && extracted < out_cap) {
                            out_keys[extracted] = *reinterpret_cast<const uint32_t*>(b + 4);
                        }
                        ++extracted;
                        --remaining;
                    }
                }
            }
        }
    }
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    if (use_avx2 && total_slots >= 4) {
        const __m256i vzero = _mm256_setzero_si256();
        const int64_t limit = total_slots - 3;
        for (; i < limit && remaining > 0; i += 4) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buckets + i * 8));
            const uint32_t eq_zero = static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, vzero)));
            // Bit 0, 8, 16, 24 correspond to byte 0 (PSL) of buckets i+0..i+3
            uint32_t occupied = (~eq_zero) & 0x01010101u;
            while (occupied != 0u && remaining > 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, occupied);
                occupied &= (occupied - 1u);
                const int64_t slot = i + static_cast<int64_t>(bit >> 3);
                uint8_t* b = buckets + slot * 8;
                b[0] = 0u;
                if (out_keys && extracted < out_cap) {
                    out_keys[extracted] = *reinterpret_cast<const uint32_t*>(b + 4);
                }
                ++extracted;
                --remaining;
            }
        }
        _mm256_zeroupper();
    }
#endif

    for (; i < total_slots && remaining > 0; ++i) {
        uint8_t* b = buckets + i * 8;
        if (b[0] != 0u) {
            b[0] = 0u;
            if (out_keys && extracted < out_cap) {
                out_keys[extracted] = *reinterpret_cast<const uint32_t*>(b + 4);
            }
            ++extracted;
            --remaining;
        }
    }

    *count_ptr = remaining;
    return extracted;
}

bool s4_robinhood_contains_u32(
    const uint8_t* buckets,
    uint32_t       mask,
    uint8_t        max_psl,
    uint32_t       key) noexcept
{
    if (!buckets) return false;
    const uint32_t h   = s4_fnv1a_u32(key);
    const int64_t  idx = static_cast<int64_t>(static_cast<int32_t>(h)) & static_cast<int64_t>(static_cast<int32_t>(mask));
    const uint8_t* b   = buckets + idx * 8;
    uint32_t psl = 1u;
    if (b[0] < psl || b[0] == 0xFFu) return false;
    const uint32_t limit_psl = static_cast<uint32_t>(max_psl) + 1u;
    for (;;) {
        if (*reinterpret_cast<const uint32_t*>(b + 4) == key) {
            return true;
        }
        b += 8;
        ++psl;
        const uint8_t cur_psl = b[0];
        if (cur_psl == 0xFFu || psl > cur_psl || psl > limit_psl) break;
    }
    return false;
}

int64_t s4_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kBias = 0xb504f333ULL;    // 3037000499
    constexpr uint64_t kSpan = 0x16a09e666ULL;   // 2 * 3037000499
    const uint64_t ua = static_cast<uint64_t>(a) + kBias;
    const uint64_t ub = static_cast<uint64_t>(b) + kBias;
    if (ua <= kSpan && ub <= kSpan) {
        return (a * b) / s4_daily_rva::kFixedPointOne;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / s4_daily_rva::kFixedPointOne;
    const int64_t r  = hi - q * s4_daily_rva::kFixedPointOne;
    return (r * lo) / s4_daily_rva::kFixedPointOne + q * lo;
}

void s4_mod_lookup_multi_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    const int32_t* target_ids,
    int64_t*       out_vals,
    size_t         num_targets,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept
{
    if (num_targets == 0u) return;
    if (num_targets > 10u) num_targets = 10u;

    int32_t found[10];
    uint32_t pending_mask = 0u;
    for (size_t t = 0; t < num_targets; ++t) {
        out_vals[t] = 0;
        found[t]    = -1;
        if (target_ids[t] >= 0) {
            pending_mask |= (1u << t);
        }
    }
    if (count <= 0 || pending_mask == 0u || !ids || !vals_stride16_qwords) return;

    int32_t i = 0;
#if defined(__aarch64__)
    if (use_avx2 && count >= 8) {
        int32x4_t vt[10];
        for (size_t t = 0; t < num_targets; ++t) {
            vt[t] = vdupq_n_s32(target_ids[t]);
        }

        const int32_t limit = count - 7;
        for (; i < limit && pending_mask != 0u; i += 8) {
            const int32x4_t v0 = vld1q_s32(ids + i);
            const int32x4_t v1 = vld1q_s32(ids + i + 4);
            uint32_t pm = pending_mask;
            while (pm != 0u) {
                const uint32_t t = static_cast<uint32_t>(__builtin_ctz(pm));
                pm &= (pm - 1u);
                const uint32x4_t c0 = vceqq_s32(v0, vt[t]);
                const uint32x4_t c1 = vceqq_s32(v1, vt[t]);
                if (vmaxvq_u32(vorrq_u32(c0, c1)) != 0u) {
                    const int32_t target = target_ids[t];
                    for (int32_t k = 0; k < 8; ++k) {
                        if (ids[i + k] == target) {
                            found[t] = i + k;
                            pending_mask &= ~(1u << t);
                            break;
                        }
                    }
                }
            }
        }
    }
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    if (use_avx2 && count >= 8) {
        __m256i vt[10];
        for (size_t t = 0; t < num_targets; ++t) {
            vt[t] = _mm256_set1_epi32(target_ids[t]);
        }

        const int32_t limit = count - 7;
        for (; i < limit && pending_mask != 0u; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            uint32_t pm = pending_mask;
            while (pm != 0u) {
                unsigned long t = 0;
                _BitScanForward(&t, pm);
                pm &= (pm - 1u);
                const int m = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vt[t]));
                if (m != 0) {
                    unsigned long bit = 0;
                    _BitScanForward(&bit, static_cast<unsigned long>(m));
                    found[t] = i + static_cast<int32_t>(bit >> 2);
                    pending_mask &= ~(1u << t);
                }
            }
        }
        _mm256_zeroupper();
    }
#endif

    if (pending_mask != 0u) {
        for (; i < count && pending_mask != 0u; ++i) {
            const int32_t cur = ids[i];
            uint32_t pm = pending_mask;
            while (pm != 0u) {
#if defined(_MSC_VER)
                unsigned long t = 0;
                _BitScanForward(&t, pm);
#else
                const unsigned t = static_cast<unsigned>(__builtin_ctz(pm));
#endif
                pm &= (pm - 1u);
                if (cur == target_ids[t]) {
                    found[t] = i;
                    pending_mask &= ~(1u << t);
                }
            }
        }
    }

    for (size_t t = 0; t < num_targets; ++t) {
        if (found[t] >= 0) {
            const int64_t raw = vals_stride16_qwords[static_cast<size_t>(found[t]) * 2u];
            out_vals[t] = clamp_mod_val_s4(raw, target_ids[t], mod_defs_base);
        }
    }
}

size_t s4_sector_build_reach_set(
    const S4SectorEnv& env,
    const void*        capital,
    uint32_t           country_id,
    uint32_t           sector_id,
    uint16_t           max_jumps,
    uint32_t*          reach_gen,
    int32_t            num_sys,
    uint32_t           gen)
{
    if (!env.gal_pool || !capital || !reach_gen || num_sys <= 0) return 0u;

    const auto* cap_b = static_cast<const uint8_t*>(capital);
    const uint32_t cap_h   = *reinterpret_cast<const uint32_t*>(cap_b + s4_daily_rva::kGalObjHandleOff);
    const uint32_t cap_idx = cap_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(cap_idx) >= num_sys) return 0u;

    struct QItem {
        const void* sys;
        uint16_t    dist;
    };
    static thread_local std::vector<QItem> t_bfs_q;
    t_bfs_q.clear();
    if (t_bfs_q.capacity() < 128u) t_bfs_q.reserve(128u);

    reach_gen[cap_idx] = gen;
    t_bfs_q.push_back({ capital, 0u });
    size_t reached = 1u;

    const uint32_t pool_cap   = *reinterpret_cast<const uint32_t*>(env.gal_pool + s4_daily_rva::kPoolCapOff);
    const uint8_t* pool_slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + s4_daily_rva::kPoolSlotsOff);

    size_t head = 0;
    while (head < t_bfs_q.size()) {
        const QItem cur = t_bfs_q[head++];
        // Expand edges only while cur.dist < max_jumps (so neighbors have dist <= max_jumps,
        // matching 0x00a58f63: cmp ax, r14w; ja reject).
        if (cur.dist >= max_jumps) continue;

        const auto* cur_b = static_cast<const uint8_t*>(cur.sys);
        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(cur_b + s4_daily_rva::kGalObjHyperlanesCountOff);
        if (edge_cnt <= 0) continue;
        const uint8_t* edge_base = *reinterpret_cast<const uint8_t* const*>(cur_b + s4_daily_rva::kGalObjHyperlanesDataOff);
        const uint16_t next_d = static_cast<uint16_t>(cur.dist + 1u);

        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint32_t nb_h = *reinterpret_cast<const uint32_t*>(
                edge_base + static_cast<size_t>(e) * s4_daily_rva::kHyperlaneStride + s4_daily_rva::kHyperlaneTargetOff);
            const int16_t nb_s16 = static_cast<int16_t>(nb_h & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;
            const uint32_t nb_idx = static_cast<uint32_t>(static_cast<int32_t>(nb_s16));
            if (reach_gen[nb_idx] == gen) continue;

            const void* nb_obj = env.null_gal;
            const uint32_t pidx = nb_h & 0x00FFFFFFu;
            if (pidx < pool_cap && pool_slots) {
                const void* cand = *reinterpret_cast<const void* const*>(
                    pool_slots + static_cast<size_t>(pidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(cand) + s4_daily_rva::kGalObjHandleOff) == nb_h) {
                    nb_obj = cand;
                }
            }

            const auto* nb_b = static_cast<const uint8_t*>(nb_obj);
            const uint32_t nb_owner = *reinterpret_cast<const uint32_t*>(nb_b + s4_daily_rva::kGalObjOwnerHandleOff);
            if (nb_owner != country_id) continue;
            const uint32_t nb_sec = *reinterpret_cast<const uint32_t*>(nb_b + s4_daily_rva::kGalObjSectorOff);
            if (nb_sec != sector_id && nb_sec != 0xFFFFFFFFu) continue;

            reach_gen[nb_idx] = gen;
            ++reached;
            if (next_d < max_jumps) {
                t_bfs_q.push_back({ nb_obj, next_d });
            }
        }
    }

    return reached;
}

bool run_s4_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    S4DailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0, true);

    struct TestJob {
        std::vector<std::atomic<uint32_t>>* hits;
        std::atomic<uint32_t>               next{0};
        std::atomic<uint32_t>               found{0};
        uint32_t                            count      = 0;
        uint32_t                            target_idx = UINT32_MAX;
    };

    auto worker = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* j = static_cast<TestJob*>(raw);
        for (;;) {
            if (j->found.load(std::memory_order_relaxed) != 0u) break;
            const uint32_t base = j->next.fetch_add(4u, std::memory_order_relaxed);
            if (base >= j->count) break;
            const uint32_t end = (base + 4u < j->count) ? (base + 4u) : j->count;
            for (uint32_t i = base; i < end; ++i) {
                if (j->found.load(std::memory_order_relaxed) != 0u) break;
                (*j->hits)[i].fetch_add(1u, std::memory_order_relaxed);
                if (i == j->target_idx) {
                    j->found.store(1u, std::memory_order_relaxed);
                    break;
                }
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        if (!test_pool.try_acquire_dispatch()) {
            ok = false;
            break;
        }
        // Confirm nested try_acquire returns false while held!
        if (test_pool.try_acquire_dispatch()) {
            ok = false;
        }

        std::vector<std::atomic<uint32_t>> hits(items_per_batch);
        for (uint32_t i = 0; i < items_per_batch; ++i) hits[i].store(0u, std::memory_order_relaxed);

        TestJob job{};
        job.hits       = &hits;
        job.count      = items_per_batch;
        job.target_idx = (b % 3u == 0u) ? (items_per_batch / 2u) : UINT32_MAX;

        // Exercise alternating worker counts (2..num_threads) to verify zero stale-gen races
        const uint32_t widths[] = { 2u, num_threads, 3u, num_threads, 4u, 2u, num_threads, 5u };
        uint32_t req_w = widths[b % MTS_COUNTOF(widths)];
        if (req_w > num_threads) req_w = num_threads;
        if (b == 2u) {
#if defined(_WIN32)
            Sleep(2); // force spin->CV sleep->wake cycle
#else
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
#endif
        }
        test_pool.run_parallel_locked(worker, &job, req_w);
        test_pool.release_dispatch();
        // Zero ctx pointers immediately after return (matches stack pop in detour_any_relation_trigger)
        job.hits  = nullptr;
        job.count = 0u;

        if (job.target_idx == UINT32_MAX) {
            if (job.found.load() != 0u) ok = false;
            for (uint32_t i = 0; i < items_per_batch; ++i) {
                if (hits[i].load() != 1u) ok = false;
            }
        } else {
            if (job.found.load() != 1u) ok = false;
            for (uint32_t i = 0; i < items_per_batch; ++i) {
                if (hits[i].load() > 1u) ok = false;
            }
        }
    }

    test_pool.shutdown(false);
    return ok;
}
