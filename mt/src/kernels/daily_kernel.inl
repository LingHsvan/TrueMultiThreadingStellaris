// Pure C++20 DailyUpdate Kernel (D1 Sector Hop BFS + D3 SIMD Modifier Scans)
// Shared between Windows opt_daily.cpp and macOS kernel_daily.cpp.

namespace detail_daily {

struct SectorBfsTlsScratch {
    std::vector<uint32_t> visit_gen;
    uint32_t              cur_gen = 0u;
    struct QueueItem {
        const void* sys;
        uint16_t    dist;
    };
    std::vector<QueueItem> queue;

    void prepare(int32_t num_systems) {
        const size_t need = static_cast<size_t>(num_systems);
        if (visit_gen.size() < need) {
            visit_gen.assign(need, 0u);
            cur_gen = 1u;
        } else {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::fill(visit_gen.begin(), visit_gen.end(), 0u);
                cur_gen = 1u;
            }
        }
        queue.clear();
        if (queue.capacity() < 256u) {
            queue.reserve(256u);
        }
    }
};

inline thread_local SectorBfsTlsScratch t_sector_bfs;

inline bool system_passes_sector_pred(
    const uint8_t* sys,
    uint32_t       country_id,
    uint32_t       allowed_sector_id,
    bool           allow_unassigned) noexcept
{
    const uint32_t owner = *reinterpret_cast<const uint32_t*>(sys + daily_rva::kGalObjOwnerHandleOff);
    if (owner != country_id) return false;
    const uint32_t sec = *reinterpret_cast<const uint32_t*>(sys + daily_rva::kGalObjSectorOff);
    if (sec == allowed_sector_id) return true;
    return allow_unassigned && (sec == 0xFFFFFFFFu);
}

inline int64_t clamp_mod_val(int64_t val, int32_t mod_id, const uint8_t* mod_defs_base) noexcept {
    if (mod_defs_base && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            mod_defs_base + static_cast<size_t>(mod_id) * daily_rva::kModDefStride + daily_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > daily_rva::kFixedPointOne) return daily_rva::kFixedPointOne;
        }
    }
    return val;
}

} // namespace detail_daily

bool daily_cpu_supports_avx2() {
#if defined(__aarch64__) || defined(_M_ARM64)
    return true; // ARM64 baseline NEON (2x unrolled 128-bit)
#elif defined(_WIN32) || defined(__x86_64__)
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

uint16_t sector_hop_bfs_core(
    const SectorBfsEnv& env,
    const void*         src,
    const void*         dst,
    uint16_t*           out_err,
    uint32_t            country_id,
    uint32_t            allowed_sector_id,
    uint16_t            max_jumps,
    bool                allow_unassigned,
    uint64_t*           stat_self_hit,
    uint64_t*           stat_pred_reject,
    uint64_t*           stat_lb_reject,
    uint64_t*           stat_bfs_run,
    uint64_t*           stat_nodes_vis)
{
    const int32_t max_id  = *reinterpret_cast<const int32_t*>(env.gal_pool + daily_rva::kPoolMaxIdOff);
    const int32_t num_sys = max_id + 1;

    const auto* src_b = static_cast<const uint8_t*>(src);
    const auto* dst_b = static_cast<const uint8_t*>(dst);

    const uint32_t src_handle = *reinterpret_cast<const uint32_t*>(src_b + daily_rva::kGalObjHandleOff);
    const uint32_t src_idx    = src_handle & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_idx) >= num_sys) {
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }

    if (src == dst) {
        if (stat_self_hit) ++(*stat_self_hit);
        return 0u;
    }

    const uint32_t dst_handle = *reinterpret_cast<const uint32_t*>(dst_b + daily_rva::kGalObjHandleOff);
    const int16_t  dst_s16    = static_cast<int16_t>(dst_handle & 0xFFFFu);
    if (dst_s16 < 0 || static_cast<int32_t>(dst_s16) >= num_sys ||
        !detail_daily::system_passes_sector_pred(dst_b, country_id, allowed_sector_id, allow_unassigned))
    {
        if (stat_pred_reject) ++(*stat_pred_reject);
        if (out_err) *out_err = daily_rva::kUnreachableHops;
        return daily_rva::kUnreachableHops;
    }

    const uint32_t dst_idx = dst_handle & 0x00FFFFFFu;
    if (env.hop_values && env.hop_row_offsets && env.hop_row_offsets_size > 0) {
        const uint32_t hop_dim = static_cast<uint32_t>(env.hop_row_offsets_size + 1);
        if (src_idx < hop_dim && dst_idx < hop_dim && src_idx != dst_idx) {
            const uint32_t u = (src_idx < dst_idx) ? src_idx : dst_idx;
            const uint32_t v = (src_idx < dst_idx) ? dst_idx : src_idx;
            const uint32_t flat = env.hop_row_offsets[u] + (v - u - 1u);
            if (env.hop_values[flat] == daily_rva::kUnreachableHops) {
                if (stat_lb_reject) ++(*stat_lb_reject);
                if (out_err) *out_err = daily_rva::kUnreachableHops;
                return daily_rva::kUnreachableHops;
            }
        }
    }

    if (stat_bfs_run) ++(*stat_bfs_run);
    detail_daily::t_sector_bfs.prepare(num_sys);
    uint32_t* const vgen = detail_daily::t_sector_bfs.visit_gen.data();
    const uint32_t  gen  = detail_daily::t_sector_bfs.cur_gen;

    vgen[src_idx] = gen;
    detail_daily::t_sector_bfs.queue.push_back({src, 0u});

    const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(env.gal_pool + daily_rva::kPoolCapOff);
    const uint8_t* pool_slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + daily_rva::kPoolSlotsOff);
    uint64_t visited_cnt = 1u;

    size_t head = 0;
    while (head < detail_daily::t_sector_bfs.queue.size()) {
        const auto cur = detail_daily::t_sector_bfs.queue[head++];
        const uint16_t cur_g = cur.dist;
        if (cur_g > max_jumps) continue;

        const auto* cur_b = static_cast<const uint8_t*>(cur.sys);
        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(cur_b + daily_rva::kGalObjHyperlanesCountOff);
        if (edge_cnt <= 0) continue;
        const uint8_t* edge_base = *reinterpret_cast<const uint8_t* const*>(cur_b + daily_rva::kGalObjHyperlanesDataOff);

        const uint16_t next_g = static_cast<uint16_t>(cur_g + 1u);

        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint32_t nb_handle = *reinterpret_cast<const uint32_t*>(
                edge_base + static_cast<size_t>(e) * daily_rva::kHyperlaneStride + daily_rva::kHyperlaneTargetOff);
            const int16_t nb_s16 = static_cast<int16_t>(nb_handle & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;

            const uint32_t nb_idx_s16 = static_cast<uint32_t>(static_cast<int32_t>(nb_s16));
            if (vgen[nb_idx_s16] == gen) continue;

            const void* nb_obj = env.null_gal;
            const uint32_t pool_idx = nb_handle & 0x00FFFFFFu;
            if (pool_idx < pool_cap && pool_slots) {
                const void* cand = *reinterpret_cast<const void* const*>(
                    pool_slots + static_cast<size_t>(pool_idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(cand) + daily_rva::kGalObjHandleOff) == nb_handle) {
                    nb_obj = cand;
                }
            }

            vgen[nb_idx_s16] = gen;
            ++visited_cnt;

            const auto* nb_b = static_cast<const uint8_t*>(nb_obj);
            if (!detail_daily::system_passes_sector_pred(nb_b, country_id, allowed_sector_id, allow_unassigned)) {
                continue;
            }

            if (nb_obj == dst) {
                if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
                return next_g;
            }

            if (next_g <= max_jumps) {
                detail_daily::t_sector_bfs.queue.push_back({nb_obj, next_g});
            }
        }
    }

    if (stat_nodes_vis) *stat_nodes_vis += visited_cnt;
    if (out_err) *out_err = daily_rva::kUnreachableHops;
    return daily_rva::kUnreachableHops;
}

int64_t mod_lookup_single_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        target_id,
    const uint8_t* mod_defs_base,
    bool           use_avx2)
{
    int32_t found = -1;
    int32_t i = 0;

    if (use_avx2 && count >= 8) {
#if defined(__aarch64__) || defined(_M_ARM64)
        const int32x4_t vt = vdupq_n_s32(target_id);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const uint32x4_t c0 = vceqq_s32(vld1q_s32(ids + i), vt);
            const uint32x4_t c1 = vceqq_s32(vld1q_s32(ids + i + 4), vt);
            if (vmaxvq_u32(vorrq_u32(c0, c1)) != 0u) {
                const uint8x8_t p8 = vmovn_u16(vcombine_u16(vmovn_u32(c0), vmovn_u32(c1)));
                uint64_t m = 0;
                std::memcpy(&m, &p8, sizeof(m));
                if (m != 0ULL) {
                    found = i + (static_cast<int32_t>(__builtin_ctzll(m)) >> 3);
                    break;
                }
            }
        }
#elif defined(_WIN32) || defined(__AVX2__)
        const __m256i vtarget = _mm256_set1_epi32(target_id);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const int mask  = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vtarget));
            if (mask != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(mask));
                found = i + static_cast<int32_t>(bit >> 2);
                break;
            }
        }
        _mm256_zeroupper();
#endif
    }

    if (found < 0) {
        for (; i < count; ++i) {
            if (ids[i] == target_id) {
                found = i;
                break;
            }
        }
    }

    if (found < 0) return 0;
    const int64_t raw = vals_stride16_qwords[static_cast<size_t>(found) * 2u];
    return detail_daily::clamp_mod_val(raw, target_id, mod_defs_base);
}

int64_t mod_lookup_dual_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id1,
    int32_t        id2,
    const uint8_t* mod_defs_base,
    bool           use_avx2)
{
    int32_t found1 = -1;
    int32_t found2 = -1;
    int32_t i = 0;

    if (use_avx2 && count >= 8) {
#if defined(__aarch64__) || defined(_M_ARM64)
        const int32x4_t v1 = vdupq_n_s32(id1);
        const int32x4_t v2 = vdupq_n_s32(id2);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const int32x4_t d0 = vld1q_s32(ids + i);
            const int32x4_t d1 = vld1q_s32(ids + i + 4);
            const uint32x4_t c10 = vceqq_s32(d0, v1);
            const uint32x4_t c11 = vceqq_s32(d1, v1);
            const uint32x4_t c20 = vceqq_s32(d0, v2);
            const uint32x4_t c21 = vceqq_s32(d1, v2);
            const uint32x4_t any = vorrq_u32(vorrq_u32(c10, c11), vorrq_u32(c20, c21));
            if (vmaxvq_u32(any) != 0u) {
                if (found1 < 0 && vmaxvq_u32(vorrq_u32(c10, c11)) != 0u) {
                    const uint8x8_t p8 = vmovn_u16(vcombine_u16(vmovn_u32(c10), vmovn_u32(c11)));
                    uint64_t m1 = 0;
                    std::memcpy(&m1, &p8, sizeof(m1));
                    if (m1 != 0ULL) found1 = i + (static_cast<int32_t>(__builtin_ctzll(m1)) >> 3);
                }
                if (found2 < 0 && vmaxvq_u32(vorrq_u32(c20, c21)) != 0u) {
                    const uint8x8_t p8 = vmovn_u16(vcombine_u16(vmovn_u32(c20), vmovn_u32(c21)));
                    uint64_t m2 = 0;
                    std::memcpy(&m2, &p8, sizeof(m2));
                    if (m2 != 0ULL) found2 = i + (static_cast<int32_t>(__builtin_ctzll(m2)) >> 3);
                }
                if (found1 >= 0 && found2 >= 0) break;
            }
        }
#elif defined(_WIN32) || defined(__AVX2__)
        const __m256i v1 = _mm256_set1_epi32(id1);
        const __m256i v2 = _mm256_set1_epi32(id2);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i c1 = _mm256_cmpeq_epi32(v, v1);
            const __m256i c2 = _mm256_cmpeq_epi32(v, v2);
            const int combined = _mm256_movemask_epi8(_mm256_or_si256(c1, c2));
            if (combined != 0) {
                if (found1 < 0) {
                    const int m1 = _mm256_movemask_epi8(c1);
                    if (m1 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m1));
                        found1 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (found2 < 0) {
                    const int m2 = _mm256_movemask_epi8(c2);
                    if (m2 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m2));
                        found2 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (found1 >= 0 && found2 >= 0) break;
            }
        }
        _mm256_zeroupper();
#endif
    }

    if (found1 < 0 || found2 < 0) {
        for (; i < count; ++i) {
            const int32_t cur = ids[i];
            if (found1 < 0 && cur == id1) found1 = i;
            if (found2 < 0 && cur == id2) found2 = i;
            if (found1 >= 0 && found2 >= 0) break;
        }
    }

    int64_t sum = 0;
    if (found1 >= 0) {
        sum += detail_daily::clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(found1) * 2u], id1, mod_defs_base);
    }
    if (found2 >= 0) {
        sum += detail_daily::clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(found2) * 2u], id2, mod_defs_base);
    }
    return sum;
}
