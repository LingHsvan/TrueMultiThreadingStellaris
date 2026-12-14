#include "opt_v314_pops_trade.h"

#include <immintrin.h>
#include <intrin.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

namespace mts::v314 {

// ============================================================================
// Pure Algorithmic Building Blocks (Shared by Live Detours & Unit Tests)
// ============================================================================

bool v314_cpu_supports_avx2() noexcept {
    static int s_cached = -1;
    int v = s_cached;
    if (v >= 0) return v != 0;

    int info[4] = {};
    __cpuid(info, 0);
    bool ok = false;
    if (info[0] >= 7) {
        __cpuid(info, 1);
        const bool osxsave = (info[2] & (1 << 27)) != 0;
        const bool avx     = (info[2] & (1 << 28)) != 0;
        if (osxsave && avx) {
            const unsigned long long xcr0 = _xgetbv(0);
            if ((xcr0 & 0x6ULL) == 0x6ULL) {
                int ext[4] = {};
                __cpuidex(ext, 7, 0);
                ok = (ext[1] & (1 << 5)) != 0; // AVX2 bit
            }
        }
    }
    s_cached = ok ? 1 : 0;
    return ok;
}

namespace {

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t rotl64_val(uint64_t x, int r) noexcept {
    return (x << r) | (x >> (64 - r));
}

// Exact signed division by 100000 matching Stellaris magic 0x29f16b11c6d1e109 >> 14.
inline int64_t div_100000_exact(int64_t v) noexcept {
    return v / 100000LL;
}

} // namespace

void v314_scan_planet_mods_3(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    int32_t        id0,
    int32_t        id1,
    int32_t        id2,
    bool*          out_found0,
    bool*          out_found1,
    bool*          out_found2,
    int64_t*       out_raw0,
    int64_t*       out_raw1,
    int64_t*       out_raw2,
    bool           use_avx2) noexcept
{
    bool f0 = (id0 < 0);
    bool f1 = (id1 < 0);
    bool f2 = (id2 < 0);
    int64_t r0 = 0;
    int64_t r1 = 0;
    int64_t r2 = 0;

    if (ids != nullptr && vals_stride16 != nullptr && count > 0 && !(f0 && f1 && f2)) {
        int32_t i = 0;
        if (use_avx2 && count >= 8) {
            const __m256i v_t0 = _mm256_set1_epi32(f0 ? -0x7fffffff : id0);
            const __m256i v_t1 = _mm256_set1_epi32(f1 ? -0x7fffffff : id1);
            const __m256i v_t2 = _mm256_set1_epi32(f2 ? -0x7fffffff : id2);

            for (; i + 8 <= count; i += 8) {
                const __m256i cur = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
                if (!f0) {
                    const int m0 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpeq_epi32(cur, v_t0)));
                    if (m0 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m0));
                        r0 = vals_stride16[static_cast<size_t>(i + static_cast<int32_t>(bit)) * 2u];
                        f0 = true;
                    }
                }
                if (!f1) {
                    const int m1 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpeq_epi32(cur, v_t1)));
                    if (m1 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m1));
                        r1 = vals_stride16[static_cast<size_t>(i + static_cast<int32_t>(bit)) * 2u];
                        f1 = true;
                    }
                }
                if (!f2) {
                    const int m2 = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpeq_epi32(cur, v_t2)));
                    if (m2 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m2));
                        r2 = vals_stride16[static_cast<size_t>(i + static_cast<int32_t>(bit)) * 2u];
                        f2 = true;
                    }
                }
                if (f0 && f1 && f2) break;
            }
        }

        if (!(f0 && f1 && f2)) {
            for (; i < count; ++i) {
                const int32_t cid = ids[i];
                if (!f0 && cid == id0) {
                    r0 = vals_stride16[static_cast<size_t>(i) * 2u];
                    f0 = true;
                }
                if (!f1 && cid == id1) {
                    r1 = vals_stride16[static_cast<size_t>(i) * 2u];
                    f1 = true;
                }
                if (!f2 && cid == id2) {
                    r2 = vals_stride16[static_cast<size_t>(i) * 2u];
                    f2 = true;
                }
                if (f0 && f1 && f2) break;
            }
        }
    }

    if (out_found0) *out_found0 = (id0 >= 0) && f0;
    if (out_found1) *out_found1 = (id1 >= 0) && f1;
    if (out_found2) *out_found2 = (id2 >= 0) && f2;
    if (out_raw0)   *out_raw0   = r0;
    if (out_raw1)   *out_raw1   = r1;
    if (out_raw2)   *out_raw2   = r2;
}

void V314PlanetModCache::build(
    const void*    planet,
    const void*    mod_cont,
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count) noexcept
{
    ++cur_gen;
    if (cur_gen == 0u) {
        std::memset(slot_gen, 0, sizeof(slot_gen));
        cur_gen = 1u;
    }

    planet_ptr   = planet;
    mod_cont_ptr = mod_cont;
    ids_ptr      = ids;
    vals_ptr     = vals_stride16;
    mod_count    = count;

    if (ids == nullptr || vals_stride16 == nullptr || count < 0 ||
        static_cast<uint32_t>(count) > (kCapacity * 3u) / 4u) {
        valid = false;
        return;
    }

    const uint32_t gen = cur_gen;
    for (int32_t i = 0; i < count; ++i) {
        const int32_t k = ids[i];
        if (k < 0) continue;
        uint32_t slot = (static_cast<uint32_t>(k) * 2654435761u) & kMask;
        for (uint32_t step = 0; step < kCapacity; ++step) {
            if (slot_gen[slot] != gen) {
                slot_gen[slot] = gen;
                keys[slot]     = k;
                raw_vals[slot] = vals_stride16[static_cast<size_t>(i) * 2u];
                break;
            }
            if (keys[slot] == k) {
                // Keep FIRST occurrence to match vanilla linear-scan break-on-first!
                break;
            }
            slot = (slot + 1u) & kMask;
        }
    }
    valid = true;
}

bool V314PlanetModCache::lookup_raw(int32_t mod_id, int64_t* out_raw) const noexcept {
    if (!valid || mod_id < 0) return false;
    const uint32_t gen = cur_gen;
    uint32_t slot = (static_cast<uint32_t>(mod_id) * 2654435761u) & kMask;
    for (uint32_t step = 0; step < kCapacity; ++step) {
        if (slot_gen[slot] != gen) {
            return false;
        }
        if (keys[slot] == mod_id) {
            if (out_raw) *out_raw = raw_vals[slot];
            return true;
        }
        slot = (slot + 1u) & kMask;
    }
    return false;
}

int32_t v314_compute_max_job_slots_exact(
    int32_t        scale_int,
    int64_t        scale_fix_fp,
    int32_t        id0_per_pop,
    bool           found0,
    int64_t        raw0,
    int32_t        id1_per_fix,
    bool           found1,
    int64_t        raw1,
    int32_t        id2_add,
    bool           found2,
    int64_t        raw2,
    const uint8_t* mod_defs_base) noexcept
{
    // Exact instruction-for-instruction replica of 0x00ae842d..0x00ae8715:
    // r13 = 0x00000000ffffffffLL (`mov r13d, 0xffffffff` zero-extends to 64-bit!)
    constexpr int64_t kR13Sentinel = 0x00000000ffffffffLL;
    constexpr int64_t kFixedOne    = 100000LL;        // 0x186a0
    constexpr int64_t kInvNumer    = 10000000000LL;   // 0x2540be400
    constexpr int64_t kInt64Max    = 0x7fffffffffffffffLL;

    // Term 0: per-pop / size divisor ([job + 0x3c])
    const int64_t rdi = static_cast<int64_t>(scale_int) * kFixedOne;
    int64_t rsi = 0;
    if (rdi > 0 && found0) {
        const int64_t v0 = v314_clamp_planet_mod_val(id0_per_pop, raw0, mod_defs_base);
        if (v0 > 0) {
            const int64_t q     = kInvNumer / v0;
            const int64_t trunc = static_cast<int64_t>(static_cast<int32_t>(div_100000_exact(q))); // cdqe
            const int64_t denom = trunc * kFixedOne;
            if (denom > 0) {
                if (rdi >= kInt64Max) {
                    rsi = kR13Sentinel;
                } else {
                    int64_t hi = 0;
                    const int64_t lo = _mul128(rdi, kFixedOne, &hi);
                    if (hi == (lo < 0 ? -1LL : 0LL)) {
                        rsi = lo / denom;
                    } else {
                        rsi = _div128(hi, lo, denom, nullptr);
                    }
                }
            }
        }
    }

    // Term 1: per-fixed-scale divisor ([job + 0x40])
    const int64_t r8 = scale_fix_fp;
    int64_t r9 = 0;
    if (r8 > 0) {
        int64_t rcx_div = kR13Sentinel;
        if (found1) {
            const int64_t v1 = v314_clamp_planet_mod_val(id1_per_fix, raw1, mod_defs_base);
            if (v1 != 0) {
                rcx_div = kInvNumer / v1;
            }
        }
        const int64_t trunc = static_cast<int64_t>(static_cast<int32_t>(div_100000_exact(rcx_div))); // cdqe
        const int64_t denom = trunc * kFixedOne;
        if (denom > 0) {
            if (r8 >= kInt64Max) {
                r9 = kR13Sentinel;
            } else {
                int64_t hi = 0;
                const int64_t lo = _mul128(r8, kFixedOne, &hi);
                if (hi == (lo < 0 ? -1LL : 0LL)) {
                    r9 = lo / denom;
                } else {
                    r9 = _div128(hi, lo, denom, nullptr);
                }
            }
        }
    }

    // Term 2: flat job_<type>_add ([job + 0x38])
    int64_t rbx = 0;
    if (found2) {
        rbx = v314_clamp_planet_mod_val(id2_add, raw2, mod_defs_base);
    }

    const int32_t add_slots = static_cast<int32_t>(div_100000_exact(rbx));
    const int32_t fix_slots = static_cast<int32_t>(div_100000_exact(r9));
    const int32_t pop_slots = static_cast<int32_t>(div_100000_exact(rsi));
    return static_cast<int32_t>(
        static_cast<uint32_t>(add_slots) +
        static_cast<uint32_t>(fix_slots) +
        static_cast<uint32_t>(pop_slots));
}

int64_t v314_compute_pop_housing_exact(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    bool           arch_use_id10,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept
{
    // Target IDs in 0x004d1160: {6, 7, 8, (arch_use_id10 ? 10 : 9), 11, 12, 13} -> all in [6 .. 13]!
    const int32_t sp_id    = arch_use_id10 ? 10 : 9;
    const uint8_t req_mask = static_cast<uint8_t>(
        (1u << 0) | (1u << 1) | (1u << 2) | (1u << (sp_id - 6)) | (1u << 5) | (1u << 6) | (1u << 7));

    uint8_t seen_mask = 0u;
    int64_t raw[8]    = {}; // raw[cid - 6] for cid in 6..13

    if (ids != nullptr && vals_stride16 != nullptr && count > 0) {
        int32_t i = 0;
        if (use_avx2 && count >= 8) {
            const __m256i v_lo = _mm256_set1_epi32(5);
            const __m256i v_hi = _mm256_set1_epi32(14);
            for (; i + 8 <= count; i += 8) {
                const __m256i cur   = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
                const __m256i in_rg = _mm256_and_si256(_mm256_cmpgt_epi32(cur, v_lo), _mm256_cmpgt_epi32(v_hi, cur));
                unsigned int m = static_cast<unsigned int>(_mm256_movemask_ps(_mm256_castsi256_ps(in_rg)));
                while (m != 0u) {
                    unsigned long bit = 0;
                    _BitScanForward(&bit, m);
                    m &= (m - 1u);
                    const int32_t idx  = i + static_cast<int32_t>(bit);
                    const uint32_t off = static_cast<uint32_t>(ids[idx] - 6);
                    const uint8_t bmsk = static_cast<uint8_t>(1u << off);
                    if ((seen_mask & bmsk) == 0u) {
                        seen_mask |= bmsk;
                        raw[off]   = vals_stride16[static_cast<size_t>(idx) * 2u];
                    }
                }
                if ((seen_mask & req_mask) == req_mask) break;
            }
        }
        if ((seen_mask & req_mask) != req_mask) {
            for (; i < count; ++i) {
                const uint32_t off = static_cast<uint32_t>(ids[i]) - 6u;
                if (off < 8u) {
                    const uint8_t bmsk = static_cast<uint8_t>(1u << off);
                    if ((seen_mask & bmsk) == 0u) {
                        seen_mask |= bmsk;
                        raw[off]   = vals_stride16[static_cast<size_t>(i) * 2u];
                        if ((seen_mask & req_mask) == req_mask) break;
                    }
                }
            }
        }
    }

    auto get_clamped = [&](int32_t id) noexcept -> int64_t {
        const uint32_t off = static_cast<uint32_t>(id - 6);
        if ((seen_mask & static_cast<uint8_t>(1u << off)) == 0u) return 0LL;
        return v314_clamp_planet_mod_val(id, raw[off], mod_defs_base);
    };

    const int64_t rdi_base = get_clamped(6) + get_clamped(7) + get_clamped(11) + get_clamped(12);
    const int64_t rbx_mult = 100000LL + get_clamped(8) + get_clamped(13) + get_clamped(sp_id);

    // Exact 64-bit wrap + signed / 100000 + non-negative clamp matching 0x004d134c..0x004d137c
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(rbx_mult) * static_cast<uint64_t>(rdi_base));
    const int64_t res  = div_100000_exact(prod);
    return (res < 0) ? 0LL : res;
}

int64_t v314_compute_pop_political_power_exact(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    int64_t        base_pol_power_fp,
    bool           has_cat_mod,
    int32_t        cat_mod_id,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept
{
    bool f1 = false, fc = false, fdummy = false;
    int64_t r1 = 0, rc = 0, rdummy = 0;
    const int32_t query_cat = (has_cat_mod && cat_mod_id >= 0 && cat_mod_id < 0x7fffffff) ? cat_mod_id : -1;

    v314_scan_planet_mods_3(
        ids, vals_stride16, count,
        1, query_cat, -1,
        &f1, &fc, &fdummy,
        &r1, &rc, &rdummy,
        use_avx2);

    // Term 1: mod_id == 1 (0x004cb393..0x004cb3fe)
    const int64_t v1   = f1 ? v314_clamp_planet_mod_val(1, r1, mod_defs_base) : 0LL;
    int64_t mult1      = 100000LL + v1;
    if (mod_defs_base != nullptr) {
        const int64_t floor1 = *reinterpret_cast<const int64_t*>(
            mod_defs_base + 1u * pops_trade_rva::kModDefStride + pops_trade_rva::kModDefMinFloorOff);
        if (floor1 > mult1) mult1 = floor1;
    }
    int64_t val = div_100000_exact(
        static_cast<int64_t>(static_cast<uint64_t>(mult1) * static_cast<uint64_t>(base_pol_power_fp)));

    // Term 2: pop->category->mod_id (0x004cb416..0x004cb492)
    if (query_cat >= 0) {
        const int64_t vc = fc ? v314_clamp_planet_mod_val(query_cat, rc, mod_defs_base) : 0LL;
        int64_t mult2    = 100000LL + vc;
        if (mod_defs_base != nullptr) {
            const int64_t floor_c = *reinterpret_cast<const int64_t*>(
                mod_defs_base + static_cast<size_t>(query_cat) * pops_trade_rva::kModDefStride +
                pops_trade_rva::kModDefMinFloorOff);
            if (floor_c > mult2) mult2 = floor_c;
        }
        val = div_100000_exact(
            static_cast<int64_t>(static_cast<uint64_t>(mult2) * static_cast<uint64_t>(val)));
    }

    return val;
}

bool V314PopEquivKey::operator==(const V314PopEquivKey& o) const noexcept {
    return planet_ptr          == o.planet_ptr          &&
           planet_env_hash     == o.planet_env_hash     &&
           category_ptr        == o.category_ptr        &&
           current_job_ptr     == o.current_job_ptr     &&
           previous_job_ptr    == o.previous_job_ptr    &&
           extra_410_ptr       == o.extra_410_ptr       &&
           ethics_u64          == o.ethics_u64          &&
           traits_hash         == o.traits_hash         &&
           prev_cur_job_weight == o.prev_cur_job_weight &&
           happiness           == o.happiness           &&
           power_4f0           == o.power_4f0           &&
           crime_4f8           == o.crime_4f8           &&
           timer_4d0           == o.timer_4d0           &&
           timer_4d8           == o.timer_4d8           &&
           timer_4e0           == o.timer_4e0           &&
           species_handle      == o.species_handle      &&
           faction_handle      == o.faction_handle      &&
           status_flags_500    == o.status_flags_500    &&
           extra_flags_6e0     == o.extra_flags_6e0;
}

uint64_t V314PopEquivKey::hash64() const noexcept {
    uint64_t h = mix64(static_cast<uint64_t>(planet_ptr) ^ planet_env_hash);
    h ^= mix64(static_cast<uint64_t>(category_ptr) + 0x9e3779b97f4a7c15ULL * static_cast<uint64_t>(species_handle));
    h ^= mix64(static_cast<uint64_t>(current_job_ptr) ^ (static_cast<uint64_t>(previous_job_ptr) << 1));
    h ^= mix64(ethics_u64 ^ traits_hash ^ static_cast<uint64_t>(extra_410_ptr));
    h ^= mix64(static_cast<uint64_t>(prev_cur_job_weight) ^ (static_cast<uint64_t>(happiness) * 0x517cc1b727220a95ULL));
    h ^= mix64(static_cast<uint64_t>(power_4f0) ^ (static_cast<uint64_t>(crime_4f8) << 7));
    h ^= mix64(static_cast<uint64_t>(timer_4d0) ^ static_cast<uint64_t>(timer_4d8) ^ static_cast<uint64_t>(timer_4e0));
    h ^= mix64((static_cast<uint64_t>(status_flags_500) << 32) |
               (static_cast<uint64_t>(faction_handle) ^ (static_cast<uint64_t>(extra_flags_6e0) << 16)));
    return h;
}

V314PopEquivCache::~V314PopEquivCache() noexcept {
    std::free(weights_arena);
    weights_arena   = nullptr;
    arena_cap_int64 = 0;
}

void V314PopEquivCache::reset_for_epoch(int32_t date_ticks, int32_t tick_cnt, int32_t job_count) noexcept {
    if (job_count <= 0) {
        entry_count = 0;
        num_jobs    = 0;
        return;
    }
    const size_t needed = static_cast<size_t>(kMaxEntries) * static_cast<size_t>(job_count);
    if (needed > arena_cap_int64) {
        int64_t* nw = static_cast<int64_t*>(std::malloc(needed * sizeof(int64_t)));
        if (!nw) {
            entry_count = 0;
            num_jobs    = 0;
            return;
        }
        std::free(weights_arena);
        weights_arena   = nw;
        arena_cap_int64 = needed;
    }

    if (epoch_date != date_ticks || epoch_tick != tick_cnt || num_jobs != job_count) {
        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(slot_gen, 0, sizeof(slot_gen));
            cur_gen = 1u;
        }
        entry_count = 0;
        epoch_date  = date_ticks;
        epoch_tick  = tick_cnt;
        num_jobs    = job_count;
    }
}

const int64_t* V314PopEquivCache::lookup(const V314PopEquivKey& key, uint64_t h) const noexcept {
    if (weights_arena == nullptr || num_jobs <= 0 || entry_count == 0) {
        return nullptr;
    }
    const uint32_t gen = cur_gen;
    uint32_t slot = static_cast<uint32_t>(h) & kTableMask;
    for (uint32_t step = 0; step < kTableCap; ++step) {
        if (slot_gen[slot] != gen) {
            return nullptr;
        }
        const uint32_t idx = slot_idx[slot];
        if (keys[idx] == key) {
            return weights_arena + static_cast<size_t>(idx) * static_cast<size_t>(num_jobs);
        }
        slot = (slot + 1u) & kTableMask;
    }
    return nullptr;
}

void V314PopEquivCache::insert(const V314PopEquivKey& key, uint64_t h, const int64_t* weights, int32_t job_count) noexcept {
    if (weights_arena == nullptr || weights == nullptr || job_count <= 0 || job_count != num_jobs) {
        return;
    }
    if (entry_count >= kMaxEntries) {
        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(slot_gen, 0, sizeof(slot_gen));
            cur_gen = 1u;
        }
        entry_count = 0;
    }

    const uint32_t gen = cur_gen;
    uint32_t slot = static_cast<uint32_t>(h) & kTableMask;
    for (uint32_t step = 0; step < kTableCap; ++step) {
        if (slot_gen[slot] != gen) {
            const uint32_t idx = entry_count++;
            slot_gen[slot] = gen;
            slot_idx[slot] = idx;
            keys[idx]      = key;
            std::memcpy(
                weights_arena + static_cast<size_t>(idx) * static_cast<size_t>(job_count),
                weights,
                static_cast<size_t>(job_count) * sizeof(int64_t));
            return;
        }
        const uint32_t existing = slot_idx[slot];
        if (keys[existing] == key) {
            std::memcpy(
                weights_arena + static_cast<size_t>(existing) * static_cast<size_t>(job_count),
                weights,
                static_cast<size_t>(job_count) * sizeof(int64_t));
            return;
        }
        slot = (slot + 1u) & kTableMask;
    }
}

V314BoundedBfsScratch::~V314BoundedBfsScratch() noexcept {
    std::free(state_gen);
    std::free(best_rem);
    std::free(bucket_head);
    std::free(node_sys);
    std::free(node_rem);
    std::free(node_next);
}

bool V314BoundedBfsScratch::grow_arena(int32_t min_arena_cap) noexcept {
    int32_t new_ac = (arena_cap > 0) ? arena_cap : 4096;
    while (new_ac < min_arena_cap) {
        new_ac *= 2;
    }
    auto* n_sys  = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_ac) * sizeof(int32_t)));
    auto* n_rem  = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_ac) * sizeof(int32_t)));
    auto* n_next = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_ac) * sizeof(int32_t)));
    if (!n_sys || !n_rem || !n_next) {
        std::free(n_sys);
        std::free(n_rem);
        std::free(n_next);
        return false;
    }
    if (arena_cap > 0) {
        std::memcpy(n_sys,  node_sys,  static_cast<size_t>(arena_cap) * sizeof(int32_t));
        std::memcpy(n_rem,  node_rem,  static_cast<size_t>(arena_cap) * sizeof(int32_t));
        std::memcpy(n_next, node_next, static_cast<size_t>(arena_cap) * sizeof(int32_t));
    }
    std::free(node_sys);
    std::free(node_rem);
    std::free(node_next);
    node_sys  = n_sys;
    node_rem  = n_rem;
    node_next = n_next;
    arena_cap = new_ac;
    return true;
}

bool V314BoundedBfsScratch::ensure_capacity(int32_t max_sys_count) noexcept {
    if (max_sys_count <= 0) return false;
    if (bucket_head == nullptr) {
        bucket_head = static_cast<int32_t*>(
            std::malloc(static_cast<size_t>(kMaxRangeBuckets) * sizeof(int32_t)));
        if (!bucket_head) return false;
    }
    if (max_sys_count > sys_cap) {
        int32_t new_sc = (sys_cap > 0) ? sys_cap : 2048;
        while (new_sc < max_sys_count) {
            new_sc *= 2;
        }
        auto* n_gen = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(new_sc), sizeof(uint32_t)));
        auto* n_rem = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_sc) * sizeof(int32_t)));
        if (!n_gen || !n_rem) {
            std::free(n_gen);
            std::free(n_rem);
            return false;
        }
        std::free(state_gen);
        std::free(best_rem);
        state_gen = n_gen;
        best_rem  = n_rem;
        sys_cap   = new_sc;
        cur_gen   = 1u;
    }
    const int32_t min_arena = (max_sys_count * 4 > 4096) ? (max_sys_count * 4) : 4096;
    if (arena_cap < min_arena) {
        if (!grow_arena(min_arena)) return false;
    }
    return true;
}

uint32_t V314BoundedBfsScratch::next_gen(int32_t max_sys_count) noexcept {
    ++cur_gen;
    if (cur_gen == 0u) {
        std::memset(state_gen, 0, static_cast<size_t>(sys_cap > max_sys_count ? sys_cap : max_sys_count) * sizeof(uint32_t));
        cur_gen = 1u;
    }
    return cur_gen;
}

V314TradeDijkstraScratch::~V314TradeDijkstraScratch() noexcept {
    std::free(node_gen);
    std::free(node_state);
    std::free(heap_pos);
    std::free(parent_idx);
    std::free(hops);
    std::free(via_bypass);
    std::free(g_cost);
    std::free(sys_ptrs);
    std::free(heap_buf);
    std::free(rev_hops);
    std::free(bypass_cache_gen);
    std::free(bypass_cache_val);
}

bool V314TradeDijkstraScratch::ensure_node_cap(int32_t n) noexcept {
    if (n <= 0) return false;
    if (n <= node_cap) return true;

    int32_t nc = (node_cap > 0) ? node_cap : 2048;
    while (nc < n) nc *= 2;

    auto* p_gen   = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(nc), sizeof(uint32_t)));
    auto* p_state = static_cast<uint8_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(uint8_t)));
    auto* p_hpos  = static_cast<int16_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int16_t)));
    auto* p_par   = static_cast<int16_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int16_t)));
    auto* p_hops  = static_cast<int32_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int32_t)));
    auto* p_via   = static_cast<int32_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int32_t)));
    auto* p_cost  = static_cast<int64_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int64_t)));
    auto* p_ptrs  = static_cast<const void**>(std::malloc(static_cast<size_t>(nc) * sizeof(const void*)));
    auto* p_heap  = static_cast<V314TradeHeapNode*>(std::malloc(static_cast<size_t>(nc) * sizeof(V314TradeHeapNode)));
    auto* p_rev   = static_cast<V314TradePathHop*>(std::malloc(static_cast<size_t>(nc) * sizeof(V314TradePathHop)));

    if (!p_gen || !p_state || !p_hpos || !p_par || !p_hops || !p_via || !p_cost || !p_ptrs || !p_heap || !p_rev) {
        std::free(p_gen);
        std::free(p_state);
        std::free(p_hpos);
        std::free(p_par);
        std::free(p_hops);
        std::free(p_via);
        std::free(p_cost);
        std::free(p_ptrs);
        std::free(p_heap);
        std::free(p_rev);
        return false;
    }

    std::free(node_gen);
    std::free(node_state);
    std::free(heap_pos);
    std::free(parent_idx);
    std::free(hops);
    std::free(via_bypass);
    std::free(g_cost);
    std::free(sys_ptrs);
    std::free(heap_buf);
    std::free(rev_hops);

    node_gen   = p_gen;
    node_state = p_state;
    heap_pos   = p_hpos;
    parent_idx = p_par;
    hops       = p_hops;
    via_bypass = p_via;
    g_cost     = p_cost;
    sys_ptrs   = p_ptrs;
    heap_buf   = p_heap;
    rev_hops   = p_rev;
    node_cap   = nc;
    cur_gen    = 1u;
    if (bypass_cache_gen && bypass_cap > 0) {
        std::memset(bypass_cache_gen, 0, static_cast<size_t>(bypass_cap) * sizeof(uint32_t));
    }
    return true;
}

bool V314TradeDijkstraScratch::ensure_bypass_cap(int32_t b_cap) noexcept {
    if (b_cap <= 0) return true;
    if (b_cap <= bypass_cap) return true;

    int32_t nb = (bypass_cap > 0) ? bypass_cap : 1024;
    while (nb < b_cap) nb *= 2;

    auto* bg = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(nb), sizeof(uint32_t)));
    auto* bv = static_cast<uint8_t*>(std::malloc(static_cast<size_t>(nb) * sizeof(uint8_t)));
    if (!bg || !bv) {
        std::free(bg);
        std::free(bv);
        return false;
    }
    if (bypass_cap > 0) {
        std::memcpy(bg, bypass_cache_gen, static_cast<size_t>(bypass_cap) * sizeof(uint32_t));
        std::memcpy(bv, bypass_cache_val, static_cast<size_t>(bypass_cap) * sizeof(uint8_t));
    }
    std::free(bypass_cache_gen);
    std::free(bypass_cache_val);
    bypass_cache_gen = bg;
    bypass_cache_val = bv;
    bypass_cap       = nb;
    return true;
}

uint32_t V314TradeDijkstraScratch::next_gen(int32_t /*n*/, int32_t /*b_cap*/) noexcept {
    ++cur_gen;
    if (cur_gen == 0u) {
        if (node_gen && node_cap > 0) {
            std::memset(node_gen, 0, static_cast<size_t>(node_cap) * sizeof(uint32_t));
        }
        if (bypass_cache_gen && bypass_cap > 0) {
            std::memset(bypass_cache_gen, 0, static_cast<size_t>(bypass_cap) * sizeof(uint32_t));
        }
        cur_gen = 1u;
    }
    return cur_gen;
}

// ============================================================================
// Live Stellaris v3.14.1592653 (b9c5) Detours, State, and Shadow Verifiers
// ============================================================================
namespace {

using CalcAvailableJobSlotsFn = void     (__fastcall*)(void* planet, void* out_job_slots);
using GetMaxJobSlotsFn        = int32_t  (__fastcall*)(void* planet, void* job_type);
using UpdatePopJobWeightsFn   = void     (__fastcall*)(void* planet);
using PopCalcJobWeightsFn     = void     (__fastcall*)(void* pop, void* out_weights);
using PopCalcHousingUsageFn   = int64_t* (__fastcall*)(void* pop, int64_t* out_fp, const void* mod_view);
using PopCalcPoliticalPowerFn = int64_t* (__fastcall*)(void* pop, int64_t* out_fp, const void* mod_view, void* tooltip);
using PopPreCalcJobWeightsFn  = void     (__fastcall*)(void* pop);
using PdxArrayReserveInt64Fn  = void     (__fastcall*)(void* arr, int32_t new_cap);

using StarbaseBoundedBfsFn    = void     (__fastcall*)(void* visitor);
using TradeRouteFindPathFn    = int64_t* (__fastcall*)(int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, void* country);
using TradeCanEnterSystemFn   = bool     (__fastcall*)(void* country, void* sys);
using BypassCanCountryUseFn   = bool     (__fastcall*)(void* country, void* bypass);
using StellarisNewFn          = void*    (__fastcall*)(size_t sz);
using StellarisDeleteFn       = void     (__fastcall*)(void* ptr, size_t sz);

uintptr_t g_exe_base            = 0;
MtLogFn   g_log_fn              = nullptr;
bool      g_pops_enabled        = false;
bool      g_pops_jobmemo_enabled= false;
bool      g_trade_enabled       = false;
bool      g_pops_installed      = false;
bool      g_trade_installed     = false;
bool      g_use_avx2            = false;
uint32_t  g_pops_verify_n       = 0;
uint32_t  g_trade_verify_n      = 0;

CalcAvailableJobSlotsFn g_orig_calc_avail_job_slots   = nullptr;
GetMaxJobSlotsFn        g_orig_get_max_job_slots      = nullptr;
UpdatePopJobWeightsFn   g_orig_update_pop_job_weights = nullptr;
PopCalcJobWeightsFn     g_orig_pop_calc_job_weights   = nullptr;
PopCalcHousingUsageFn   g_orig_pop_calc_housing       = nullptr;
PopCalcPoliticalPowerFn g_orig_pop_calc_pol_power     = nullptr;
StarbaseBoundedBfsFn    g_orig_starbase_bfs           = nullptr;
TradeRouteFindPathFn    g_orig_trade_find_path        = nullptr;

PopPreCalcJobWeightsFn  g_fn_pop_precalc_weights      = nullptr;
PdxArrayReserveInt64Fn  g_fn_pdx_reserve_i64          = nullptr;
TradeCanEnterSystemFn   g_fn_trade_can_enter_sys      = nullptr;
BypassCanCountryUseFn   g_fn_bypass_can_use           = nullptr;
StellarisNewFn          g_fn_stellaris_new            = nullptr;
StellarisDeleteFn       g_fn_stellaris_delete         = nullptr;

struct PopsTradeTelemetry {
    std::atomic<uint64_t> job_slots_passes{0};
    std::atomic<uint64_t> max_job_slots_calls{0};
    std::atomic<uint64_t> max_job_slots_cache_hits{0};
    std::atomic<uint64_t> max_job_slots_scan_calls{0};
    std::atomic<uint64_t> update_planet_weights_calls{0};
    std::atomic<uint64_t> update_planet_pop_hits{0};
    std::atomic<uint64_t> update_planet_pop_misses{0};
    std::atomic<uint64_t> pop_calc_weights_calls{0};
    std::atomic<uint64_t> pop_calc_weights_hits{0};
    std::atomic<uint64_t> pop_calc_weights_misses{0};
    std::atomic<uint64_t> pop_calc_weights_bypasses{0};
    std::atomic<uint64_t> pop_housing_calls{0};
    std::atomic<uint64_t> pop_pol_power_calls{0};
    std::atomic<uint64_t> pop_pol_power_tooltip_bypasses{0};
    std::atomic<uint64_t> pops_verify_ok{0};
    std::atomic<uint64_t> pops_verify_fail{0};

    std::atomic<uint64_t> trade_bfs_calls{0};
    std::atomic<uint64_t> trade_bfs_zero_range_fast{0};
    std::atomic<uint64_t> trade_bfs_positive_fast{0};
    std::atomic<uint64_t> trade_bfs_fallbacks{0};
    std::atomic<uint64_t> trade_dijkstra_calls{0};
    std::atomic<uint64_t> trade_dijkstra_paths_found{0};
    std::atomic<uint64_t> trade_dijkstra_unreachable{0};
    std::atomic<uint64_t> trade_verify_ok{0};
    std::atomic<uint64_t> trade_verify_fail{0};
} g_stats;

// Zero-allocation per-colony scratch for CPlanet::UpdatePopJobWeights (0x00ae0ac0)
struct V314ColonyJobWeightScratch {
    static constexpr uint32_t kHashCap   = 512u;
    static constexpr uint32_t kHashMask  = kHashCap - 1u;
    static constexpr uint32_t kMaxGroups = 256u;

    uint32_t slot_gen[kHashCap]      = {};
    uint32_t slot_group[kHashCap]    = {};
    uint32_t key_species[kMaxGroups] = {};
    int32_t  key_job[kMaxGroups]     = {};
    int32_t  key_cat[kMaxGroups]     = {};
    int32_t  group_len[kMaxGroups]   = {};
    uint32_t cur_gen                 = 1u;
    uint32_t group_count             = 0;
    int64_t* arena                   = nullptr;
    int32_t  arena_stride            = 0;

    bool begin_colony(int32_t max_jobs_stride) noexcept {
        if (max_jobs_stride <= 0) max_jobs_stride = 256;
        if (max_jobs_stride > arena_stride || arena == nullptr) {
            int32_t ns = (arena_stride > 0) ? arena_stride : 256;
            while (ns < max_jobs_stride) ns *= 2;
            auto* na = static_cast<int64_t*>(
                std::malloc(static_cast<size_t>(kMaxGroups) * static_cast<size_t>(ns) * sizeof(int64_t)));
            if (!na) return false;
            std::free(arena);
            arena        = na;
            arena_stride = ns;
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(slot_gen, 0, sizeof(slot_gen));
            cur_gen = 1u;
        }
        group_count = 0;
        return true;
    }

    const int64_t* lookup(uint32_t species_id, int32_t job_id, int32_t cat_id, int32_t* out_len) const noexcept {
        if (!arena || group_count == 0) return nullptr;
        const uint64_t h = mix64(
            static_cast<uint64_t>(species_id) ^
            (static_cast<uint64_t>(static_cast<uint32_t>(job_id)) << 21) ^
            (static_cast<uint64_t>(static_cast<uint32_t>(cat_id)) << 42));
        uint32_t slot = static_cast<uint32_t>(h) & kHashMask;
        const uint32_t gen = cur_gen;
        for (uint32_t step = 0; step < kHashCap; ++step) {
            if (slot_gen[slot] != gen) return nullptr;
            const uint32_t g = slot_group[slot];
            if (key_species[g] == species_id && key_job[g] == job_id && key_cat[g] == cat_id) {
                if (out_len) *out_len = group_len[g];
                return arena + static_cast<size_t>(g) * static_cast<size_t>(arena_stride);
            }
            slot = (slot + 1u) & kHashMask;
        }
        return nullptr;
    }

    void insert(uint32_t species_id, int32_t job_id, int32_t cat_id, const int64_t* weights, int32_t len) noexcept {
        if (!arena || !weights || len < 0 || len > arena_stride || group_count >= kMaxGroups) return;
        const uint64_t h = mix64(
            static_cast<uint64_t>(species_id) ^
            (static_cast<uint64_t>(static_cast<uint32_t>(job_id)) << 21) ^
            (static_cast<uint64_t>(static_cast<uint32_t>(cat_id)) << 42));
        uint32_t slot = static_cast<uint32_t>(h) & kHashMask;
        const uint32_t gen = cur_gen;
        for (uint32_t step = 0; step < kHashCap; ++step) {
            if (slot_gen[slot] != gen) {
                const uint32_t g = group_count++;
                slot_gen[slot]   = gen;
                slot_group[slot] = g;
                key_species[g]   = species_id;
                key_job[g]       = job_id;
                key_cat[g]       = cat_id;
                group_len[g]     = len;
                if (len > 0) {
                    std::memcpy(
                        arena + static_cast<size_t>(g) * static_cast<size_t>(arena_stride),
                        weights,
                        static_cast<size_t>(len) * sizeof(int64_t));
                }
                return;
            }
            slot = (slot + 1u) & kHashMask;
        }
    }
};

// Trivial pointer TLS (no __dyn_tls_dtor on ExitProcess!)
struct V314TlsState {
    V314PlanetModCache         planet_mod_cache;
    V314ColonyJobWeightScratch colony_weights_scratch;
    V314PopEquivCache          pop_equiv_cache;
    V314BoundedBfsScratch      bfs_scratch;
    V314TradeDijkstraScratch   dijkstra_scratch;
    void**                     bfs_sys_ptrs           = nullptr;
    int32_t                    bfs_sys_ptrs_cap       = 0;
    const void*                active_colony_planet   = nullptr;
    uint64_t                   active_colony_env_hash = 0;
    bool                       in_pops_shadow_verify  = false;
    bool                       in_trade_shadow_verify = false;
    uint32_t                   pops_call_seq          = 0;
    uint32_t                   trade_call_seq         = 0;

    bool ensure_bfs_ptrs(int32_t n) noexcept {
        if (n <= bfs_sys_ptrs_cap) return true;
        int32_t nc = (bfs_sys_ptrs_cap > 0) ? bfs_sys_ptrs_cap : 2048;
        while (nc < n) nc *= 2;
        auto** np = static_cast<void**>(std::calloc(static_cast<size_t>(nc), sizeof(void*)));
        if (!np) return false;
        std::free(bfs_sys_ptrs);
        bfs_sys_ptrs     = np;
        bfs_sys_ptrs_cap = nc;
        return true;
    }
};

thread_local V314TlsState* g_tls = nullptr;

inline V314TlsState* get_tls() noexcept {
    V314TlsState* t = g_tls;
    if (t != nullptr) return t;
    void* mem = std::calloc(1, sizeof(V314TlsState));
    if (!mem) return nullptr;
    t = new (mem) V314TlsState();
    g_tls = t;
    return t;
}

inline uint8_t* resolve_pool_entity(uint32_t pool_rva, uint32_t null_sentinel_rva, uint32_t handle, uint32_t handle_off) noexcept {
    uint8_t* const null_ent = *reinterpret_cast<uint8_t**>(g_exe_base + null_sentinel_rva);
    uint8_t* const pool     = *reinterpret_cast<uint8_t**>(g_exe_base + pool_rva);
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00ffffffu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + 0x20);
        if (idx < cap) {
            uint8_t* const slots = *reinterpret_cast<uint8_t* const*>(pool + 0x18);
            uint8_t* const ent   = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
            if (ent != nullptr && *reinterpret_cast<const uint32_t*>(ent + handle_off) == handle) {
                return ent;
            }
        }
    }
    return null_ent;
}

inline bool call_vtable_bool_0(void* obj, size_t slot_byte_off) noexcept {
    if (!obj) return false;
    void* const vtbl = *reinterpret_cast<void* const*>(obj);
    using Fn = bool (__fastcall*)(void*);
    const Fn fn = *reinterpret_cast<const Fn*>(static_cast<const uint8_t*>(vtbl) + slot_byte_off);
    return fn(obj);
}

inline const uint8_t* get_planet_mod_container(void* planet) noexcept {
    uint8_t* const sub = static_cast<uint8_t*>(planet) + pops_trade_rva::kPlanetModSubObjOff;
    void* const vtbl   = *reinterpret_cast<void* const*>(sub);
    using Fn = const uint8_t* (__fastcall*)(void*);
    const Fn fn = *reinterpret_cast<const Fn*>(static_cast<const uint8_t*>(vtbl) + pops_trade_rva::kPlanetModVtblSlotOff);
    return fn(sub);
}

uint32_t parse_verify_stride(const wchar_t* env_name) noexcept {
    const int iv = mts::mts_env_int(env_name, -1);
    if (iv > 0) return static_cast<uint32_t>(iv);
    if (iv == 0) return 0u;
    return mts::mts_env_bool(env_name, false) ? 1u : 0u;
}

inline bool should_verify(uint32_t stride, uint32_t& seq_counter) noexcept {
    if (stride == 0u) return false;
    ++seq_counter;
    return (stride == 1u) || ((seq_counter % stride) == 0u);
}

// ============================================================================
// Part 1 Detours: Planet Job Slots (0x00ac78a0 & 0x00ae8400)
// ============================================================================

void __fastcall detour_calc_available_job_slots(void* planet, void* out_job_slots) {
    g_stats.job_slots_passes.fetch_add(1, std::memory_order_relaxed);
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || planet == nullptr) {
        g_orig_calc_avail_job_slots(planet, out_job_slots);
        return;
    }

    const uint8_t* const mod_cont = get_planet_mod_container(planet);
    if (mod_cont != nullptr) {
        const auto* ids   = *reinterpret_cast<const int32_t* const*>(mod_cont + pops_trade_rva::kModContIdsPtrOff);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(mod_cont + pops_trade_rva::kModContIdsCountOff);
        const auto* vals  = *reinterpret_cast<const int64_t* const*>(mod_cont + pops_trade_rva::kModContValsPtrOff);
        tls->planet_mod_cache.build(planet, mod_cont, ids, vals, cnt);
    } else {
        tls->planet_mod_cache.invalidate();
    }

    g_orig_calc_avail_job_slots(planet, out_job_slots);
    tls->planet_mod_cache.invalidate();
}

int32_t __fastcall detour_get_max_job_slots(void* planet, void* job_type) {
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || planet == nullptr || job_type == nullptr) {
        return g_orig_get_max_job_slots(planet, job_type);
    }

    g_stats.max_job_slots_calls.fetch_add(1, std::memory_order_relaxed);

    const auto* job_bytes = static_cast<const uint8_t*>(job_type);
    if (!call_vtable_bool_0(job_type, 0x08u) ||
        ((*reinterpret_cast<const uint32_t*>(job_bytes + pops_trade_rva::kJobFlagsOff)) & 1u) == 0u) {
        return -1;
    }

    const auto* planet_bytes  = static_cast<const uint8_t*>(planet);
    const int32_t scale_int   = *reinterpret_cast<const int32_t*>(planet_bytes + pops_trade_rva::kPlanetScaleIntOff);
    const int64_t scale_fix   = *reinterpret_cast<const int64_t*>(planet_bytes + pops_trade_rva::kPlanetScaleFixOff);
    const int32_t id0_per_pop = *reinterpret_cast<const int32_t*>(job_bytes + pops_trade_rva::kJobPerPopModIdOff);
    const int32_t id1_per_fix = *reinterpret_cast<const int32_t*>(job_bytes + pops_trade_rva::kJobPerFixModIdOff);
    const int32_t id2_add     = *reinterpret_cast<const int32_t*>(job_bytes + pops_trade_rva::kJobAddModIdOff);

    const uint8_t* const mod_cont = get_planet_mod_container(planet);
    const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalModDefsTablePtr);

    bool found0 = false, found1 = false, found2 = false;
    int64_t raw0 = 0, raw1 = 0, raw2 = 0;

    if (mod_cont != nullptr) {
        const auto* ids   = *reinterpret_cast<const int32_t* const*>(mod_cont + pops_trade_rva::kModContIdsPtrOff);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(mod_cont + pops_trade_rva::kModContIdsCountOff);
        const auto* vals  = *reinterpret_cast<const int64_t* const*>(mod_cont + pops_trade_rva::kModContValsPtrOff);

        if (tls->planet_mod_cache.valid &&
            tls->planet_mod_cache.planet_ptr   == planet   &&
            tls->planet_mod_cache.mod_cont_ptr == mod_cont &&
            tls->planet_mod_cache.ids_ptr      == ids      &&
            tls->planet_mod_cache.vals_ptr     == vals     &&
            tls->planet_mod_cache.mod_count    == cnt)
        {
            g_stats.max_job_slots_cache_hits.fetch_add(1, std::memory_order_relaxed);
            if (scale_int > 0) found0 = tls->planet_mod_cache.lookup_raw(id0_per_pop, &raw0);
            if (scale_fix > 0) found1 = tls->planet_mod_cache.lookup_raw(id1_per_fix, &raw1);
            found2 = tls->planet_mod_cache.lookup_raw(id2_add, &raw2);
        } else {
            g_stats.max_job_slots_scan_calls.fetch_add(1, std::memory_order_relaxed);
            v314_scan_planet_mods_3(
                ids, vals, cnt,
                (scale_int > 0) ? id0_per_pop : -1,
                (scale_fix > 0) ? id1_per_fix : -1,
                id2_add,
                &found0, &found1, &found2,
                &raw0, &raw1, &raw2,
                g_use_avx2);
        }
    }

    const int32_t fast_res = v314_compute_max_job_slots_exact(
        scale_int, scale_fix,
        id0_per_pop, found0, raw0,
        id1_per_fix, found1, raw1,
        id2_add,     found2, raw2,
        mod_defs);

    if (should_verify(g_pops_verify_n, tls->pops_call_seq)) {
        tls->in_pops_shadow_verify = true;
        const int32_t orig_res = g_orig_get_max_job_slots(planet, job_type);
        tls->in_pops_shadow_verify = false;
        if (fast_res == orig_res) {
            g_stats.pops_verify_ok.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_stats.pops_verify_fail.fetch_add(1, std::memory_order_relaxed);
            if (g_log_fn) {
                g_log_fn("V314_POPS VERIFY MISMATCH in GetMaxJobSlots: fast=%d orig=%d", fast_res, orig_res);
            }
            return orig_res;
        }
    }

    return fast_res;
}

// ============================================================================
// Part 1 Detours: CPlanet::UpdatePopJobWeights (0x00ae0ac0) & CPop::CalcJobWeights (0x004cdcd0)
// ============================================================================

inline void assign_pdx_int64_array(uint8_t* arr_base, const int64_t* src, int32_t len) noexcept {
    int32_t& cur_size = *reinterpret_cast<int32_t*>(arr_base + 0x14);
    const int32_t cap = *reinterpret_cast<const int32_t*>(arr_base + 0x10);
    if (len <= 0) {
        cur_size = 0;
        return;
    }
    if (cap < len) {
        cur_size = 0;
        g_fn_pdx_reserve_i64(arr_base, len);
    }
    int64_t* const dst = *reinterpret_cast<int64_t* const*>(arr_base + 0x08);
    if (dst != nullptr) {
        std::memcpy(dst, src, static_cast<size_t>(len) * sizeof(int64_t));
        cur_size = len;
    }
}

uint64_t compute_planet_env_hash(void* planet_void) noexcept {
    const auto* planet = static_cast<const uint8_t*>(planet_void);
    uint64_t h = mix64(reinterpret_cast<uintptr_t>(planet) ^
                       static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(planet + pops_trade_rva::kPlanetOwnerHandleOff)));

    // 1. Planet modifier container fingerprint (hash ALL cnt modifier entries!)
    const uint8_t* const mod_cont = get_planet_mod_container(planet_void);
    if (mod_cont != nullptr) {
        const auto* ids   = *reinterpret_cast<const int32_t* const*>(mod_cont + pops_trade_rva::kModContIdsPtrOff);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(mod_cont + pops_trade_rva::kModContIdsCountOff);
        const auto* vals  = *reinterpret_cast<const int64_t* const*>(mod_cont + pops_trade_rva::kModContValsPtrOff);
        uint64_t mh = mix64(reinterpret_cast<uintptr_t>(ids) ^ (static_cast<uint64_t>(static_cast<uint32_t>(cnt)) << 32));
        if (ids != nullptr && vals != nullptr && cnt > 0 && cnt <= 2048) {
            for (int32_t k = 0; k < cnt; ++k) {
                mh = mix64(mh ^ static_cast<uint64_t>(static_cast<uint32_t>(ids[k])) ^
                           static_cast<uint64_t>(vals[static_cast<size_t>(k) * 2u]));
            }
        }
        h ^= mh;
    }

    // 2. Job slots full 24B table fingerprint ([planet + 0x1468], count [planet + 0x1474], stride 24B)
    const uint8_t* const slots_ptr = *reinterpret_cast<const uint8_t* const*>(planet + pops_trade_rva::kPlanetJobSlotsPtrOff);
    const int32_t slots_cnt        = *reinterpret_cast<const int32_t*>(planet + pops_trade_rva::kPlanetJobSlotsCountOff);
    if (slots_ptr != nullptr && slots_cnt > 0 && slots_cnt <= 512) {
        uint64_t sh = static_cast<uint64_t>(slots_cnt);
        for (int32_t j = 0; j < slots_cnt; ++j) {
            const uint64_t* const sq = reinterpret_cast<const uint64_t*>(slots_ptr + static_cast<size_t>(j) * 24u);
            if (sq[1] != 0ULL || sq[2] != 0ULL) {
                sh = mix64(sh ^ sq[0] ^ rotl64_val(sq[1], 19) ^ rotl64_val(sq[2], 37));
            }
        }
        h ^= mix64(sh);
    }

    // 3. Owned pops multiset hash (catches any_owned_pop / count_owned_pop / necro_apprentice changes!)
    const uint32_t* const pop_handles = *reinterpret_cast<const uint32_t* const*>(planet + pops_trade_rva::kPlanetPopsPtrOff);
    const int32_t pop_cnt             = *reinterpret_cast<const int32_t*>(planet + pops_trade_rva::kPlanetPopsCountOff);
    if (pop_handles != nullptr && pop_cnt > 0 && pop_cnt <= 4096) {
        uint64_t sum_h = 0;
        uint64_t xor_h = static_cast<uint64_t>(pop_cnt);
        for (int32_t i = 0; i < pop_cnt; ++i) {
            const uint8_t* const p = resolve_pool_entity(
                pops_trade_rva::kPoolPop, pops_trade_rva::kNullPop,
                pop_handles[i], pops_trade_rva::kPopHandleOff);
            if (p != nullptr) {
                const uint64_t pj = *reinterpret_cast<const uintptr_t*>(p + pops_trade_rva::kPopCurrentJobPtrOff);
                const uint64_t pc = *reinterpret_cast<const uintptr_t*>(p + pops_trade_rva::kPopCategoryPtrOff);
                const uint32_t ps = *reinterpret_cast<const uint32_t*>(p + pops_trade_rva::kPopSpeciesHandleOff);
                const uint32_t pf = *reinterpret_cast<const uint32_t*>(p + pops_trade_rva::kPopStatusFlagsOff) & 0xffu;
                const uint64_t ph = mix64(pj ^ (pc << 1) ^ (static_cast<uint64_t>(ps) << 32) ^ pf);
                sum_h += ph;
                xor_h ^= ph;
            }
        }
        h ^= mix64(sum_h ^ rotl64_val(xor_h, 23));
    }

    return h;
}

void run_update_planet_pop_job_weights_fast(V314TlsState* tls, uint8_t* planet, int32_t num_jobs) {
    const uint32_t* const pop_handles = *reinterpret_cast<const uint32_t* const*>(planet + pops_trade_rva::kPlanetPopsPtrOff);
    const int32_t pop_cnt             = *reinterpret_cast<const int32_t*>(planet + pops_trade_rva::kPlanetPopsCountOff);
    if (pop_handles == nullptr || pop_cnt <= 0) return;

    if (!tls->colony_weights_scratch.begin_colony(num_jobs > 0 ? num_jobs : 256)) {
        g_orig_update_pop_job_weights(planet);
        return;
    }

    const void* const prev_colony = tls->active_colony_planet;
    const uint64_t prev_env_hash  = tls->active_colony_env_hash;
    tls->active_colony_planet     = planet;
    tls->active_colony_env_hash   = compute_planet_env_hash(planet);

    uint64_t local_hits   = 0;
    uint64_t local_misses = 0;

    for (int32_t i = 0; i < pop_cnt; ++i) {
        uint8_t* const pop = resolve_pool_entity(
            pops_trade_rva::kPoolPop, pops_trade_rva::kNullPop,
            pop_handles[i], pops_trade_rva::kPopHandleOff);
        if (pop == nullptr) continue;

        // Exact 0x00ae0ca3: skip growing/assembling pops (`test byte ptr [pop + 0x500], 1`)
        if ((*reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopStatusFlagsOff) & 1u) != 0u) {
            continue;
        }

        // Exact 0x00ae0cb0..0x00ae0d10 key extraction: (resolved species->handle, current_job->id, category->id)
        const uint32_t raw_sp_handle = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopSpeciesHandleOff);
        const uint8_t* const species = resolve_pool_entity(
            pops_trade_rva::kPoolSpecies, pops_trade_rva::kNullSpecies,
            raw_sp_handle, 0x10u);
        const uint32_t species_id    = *reinterpret_cast<const uint32_t*>(species + 0x10u);

        const uint8_t* const cur_job = *reinterpret_cast<const uint8_t* const*>(pop + pops_trade_rva::kPopCurrentJobPtrOff);
        const int32_t cur_job_id     = *reinterpret_cast<const int32_t*>(cur_job + pops_trade_rva::kJobIdOff);

        const uint8_t* const pop_cat = *reinterpret_cast<const uint8_t* const*>(pop + pops_trade_rva::kPopCategoryPtrOff);
        const int32_t pop_cat_id     = *reinterpret_cast<const int32_t*>(pop_cat + 0x08u);

        int32_t cached_len = 0;
        const int64_t* const cached = tls->colony_weights_scratch.lookup(species_id, cur_job_id, pop_cat_id, &cached_len);
        if (cached != nullptr) {
            assign_pdx_int64_array(pop + pops_trade_rva::kPopJobWeightsOff, cached, cached_len);
            ++local_hits;
        } else {
            g_fn_pop_precalc_weights(pop);
            // Invoke CPop::CalcJobWeights at its entry RVA (whether hooked by optional JOBMEMO or vanilla):
            uint8_t* const weights_arr = pop + pops_trade_rva::kPopJobWeightsOff;
            using CalcFn = void (__fastcall*)(void*, void*);
            reinterpret_cast<CalcFn>(g_exe_base + pops_trade_rva::kPopCalcJobWeights)(pop, weights_arr);
            const int64_t* const w_data = *reinterpret_cast<const int64_t* const*>(pop + pops_trade_rva::kPopJobWeightsDataOff);
            const int32_t w_size        = *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopJobWeightsSizeOff);
            tls->colony_weights_scratch.insert(species_id, cur_job_id, pop_cat_id, w_data, w_size);
            ++local_misses;
        }
    }

    tls->active_colony_planet   = prev_colony;
    tls->active_colony_env_hash = prev_env_hash;

    if (local_hits)   g_stats.update_planet_pop_hits.fetch_add(local_hits, std::memory_order_relaxed);
    if (local_misses) g_stats.update_planet_pop_misses.fetch_add(local_misses, std::memory_order_relaxed);
}

void __fastcall detour_update_pop_job_weights(void* planet_void) {
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || planet_void == nullptr) {
        g_orig_update_pop_job_weights(planet_void);
        return;
    }

    g_stats.update_planet_weights_calls.fetch_add(1, std::memory_order_relaxed);
    auto* const planet = static_cast<uint8_t*>(planet_void);

    const uint8_t* const job_db = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalJobTypeDbPtr);
    const int32_t num_jobs      = (job_db != nullptr) ? *reinterpret_cast<const int32_t*>(job_db + pops_trade_rva::kJobDbArrayCountOff) : 256;

    if (!should_verify(g_pops_verify_n, tls->pops_call_seq)) {
        run_update_planet_pop_job_weights_fast(tls, planet, num_jobs);
        return;
    }

    // Live Shadow Verification against vanilla 0x00ae0ac0:
    // Snapshot pre-pass [pop + 0x500] and job_weights for every pop on the planet, run fast pass,
    // snapshot fast outputs, restore pre-pass state, run vanilla, and verify 100% bit-exactness!
    struct PopShadowSnap {
        uint8_t*             pop_ptr     = nullptr;
        uint32_t             flags_500   = 0;
        std::vector<int64_t> weights;
    };
    const uint32_t* const pop_handles = *reinterpret_cast<const uint32_t* const*>(planet + pops_trade_rva::kPlanetPopsPtrOff);
    const int32_t pop_cnt             = *reinterpret_cast<const int32_t*>(planet + pops_trade_rva::kPlanetPopsCountOff);

    std::vector<PopShadowSnap> pre_snap;
    std::vector<PopShadowSnap> fast_snap;
    if (pop_handles != nullptr && pop_cnt > 0 && pop_cnt <= 2048) {
        pre_snap.reserve(static_cast<size_t>(pop_cnt));
        for (int32_t i = 0; i < pop_cnt; ++i) {
            uint8_t* const p = resolve_pool_entity(
                pops_trade_rva::kPoolPop, pops_trade_rva::kNullPop,
                pop_handles[i], pops_trade_rva::kPopHandleOff);
            PopShadowSnap s;
            s.pop_ptr   = p;
            s.flags_500 = *reinterpret_cast<const uint32_t*>(p + pops_trade_rva::kPopStatusFlagsOff);
            const int32_t sz   = *reinterpret_cast<const int32_t*>(p + pops_trade_rva::kPopJobWeightsSizeOff);
            const int64_t* dat = *reinterpret_cast<const int64_t* const*>(p + pops_trade_rva::kPopJobWeightsDataOff);
            if (dat != nullptr && sz > 0) {
                s.weights.assign(dat, dat + sz);
            }
            pre_snap.push_back(std::move(s));
        }

        run_update_planet_pop_job_weights_fast(tls, planet, num_jobs);

        fast_snap.reserve(pre_snap.size());
        for (size_t i = 0; i < pre_snap.size(); ++i) {
            uint8_t* const p = pre_snap[i].pop_ptr;
            PopShadowSnap fs;
            fs.pop_ptr   = p;
            fs.flags_500 = *reinterpret_cast<const uint32_t*>(p + pops_trade_rva::kPopStatusFlagsOff);
            const int32_t sz   = *reinterpret_cast<const int32_t*>(p + pops_trade_rva::kPopJobWeightsSizeOff);
            const int64_t* dat = *reinterpret_cast<const int64_t* const*>(p + pops_trade_rva::kPopJobWeightsDataOff);
            if (dat != nullptr && sz > 0) {
                fs.weights.assign(dat, dat + sz);
            }
            fast_snap.push_back(std::move(fs));

            // Restore pre-pass state before invoking vanilla
            *reinterpret_cast<uint32_t*>(p + pops_trade_rva::kPopStatusFlagsOff) = pre_snap[i].flags_500;
            assign_pdx_int64_array(
                p + pops_trade_rva::kPopJobWeightsOff,
                pre_snap[i].weights.data(),
                static_cast<int32_t>(pre_snap[i].weights.size()));
        }

        tls->in_pops_shadow_verify = true;
        g_orig_update_pop_job_weights(planet_void);
        tls->in_pops_shadow_verify = false;

        bool match = true;
        for (size_t i = 0; i < fast_snap.size(); ++i) {
            uint8_t* const p = fast_snap[i].pop_ptr;
            const uint32_t orig_flags = *reinterpret_cast<const uint32_t*>(p + pops_trade_rva::kPopStatusFlagsOff);
            const int32_t orig_sz     = *reinterpret_cast<const int32_t*>(p + pops_trade_rva::kPopJobWeightsSizeOff);
            const int64_t* orig_dat   = *reinterpret_cast<const int64_t* const*>(p + pops_trade_rva::kPopJobWeightsDataOff);
            if (orig_flags != fast_snap[i].flags_500 ||
                static_cast<size_t>(orig_sz < 0 ? 0 : orig_sz) != fast_snap[i].weights.size()) {
                match = false;
                break;
            }
            if (orig_sz > 0 && std::memcmp(orig_dat, fast_snap[i].weights.data(),
                                           static_cast<size_t>(orig_sz) * sizeof(int64_t)) != 0) {
                match = false;
                break;
            }
        }

        if (match) {
            g_stats.pops_verify_ok.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_stats.pops_verify_fail.fetch_add(1, std::memory_order_relaxed);
            if (g_log_fn) {
                g_log_fn("V314_POPS VERIFY MISMATCH in UpdatePopJobWeights (planet=%p, pops=%d) -> vanilla kept",
                         planet_void, pop_cnt);
            }
        }
    } else {
        run_update_planet_pop_job_weights_fast(tls, planet, num_jobs);
    }
}

void __fastcall detour_pop_calc_job_weights(void* pop_void, void* out_weights_void) {
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || pop_void == nullptr || out_weights_void == nullptr) {
        g_orig_pop_calc_job_weights(pop_void, out_weights_void);
        return;
    }

    g_stats.pop_calc_weights_calls.fetch_add(1, std::memory_order_relaxed);
    auto* const pop         = static_cast<uint8_t*>(pop_void);
    auto* const out_weights = static_cast<uint8_t*>(out_weights_void);

    // Impurity & dynamic per-pop container safety gate:
    // Bypass memoization if script profiler is active or if pop carries any rare per-pop flags,
    // variables, or timed pop modifiers.
    const uint8_t script_prof = *reinterpret_cast<const uint8_t*>(g_exe_base + pops_trade_rva::kGlobalScriptProfFlag);
    if (script_prof != 0u ||
        *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopFlagsCountOff)    != 0 ||
        *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopVarsCountOff)     != 0 ||
        *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopExtra4a4CountOff) != 0 ||
        *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopTimedModsCountOff)!= 0u||
        *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopTimedArrCountOff) != 0 ||
        *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopExtra4ccCountOff) != 0)
    {
        g_stats.pop_calc_weights_bypasses.fetch_add(1, std::memory_order_relaxed);
        g_orig_pop_calc_job_weights(pop_void, out_weights_void);
        return;
    }

    const uint8_t* const gs     = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalGameStatePtr);
    const uint8_t* const job_db = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalJobTypeDbPtr);
    if (gs == nullptr || job_db == nullptr) {
        g_orig_pop_calc_job_weights(pop_void, out_weights_void);
        return;
    }

    const int32_t num_jobs = *reinterpret_cast<const int32_t*>(job_db + pops_trade_rva::kJobDbArrayCountOff);
    if (num_jobs <= 0 || num_jobs > 1024) {
        g_orig_pop_calc_job_weights(pop_void, out_weights_void);
        return;
    }

    const int32_t date_ticks = *reinterpret_cast<const int32_t*>(gs + pops_trade_rva::kGsDateTicksOff);
    const int32_t tick_cnt   = *reinterpret_cast<const int32_t*>(gs + pops_trade_rva::kGsTickCountOff);
    tls->pop_equiv_cache.reset_for_epoch(date_ticks, tick_cnt, num_jobs);

    // Resolve planet from [pop + 0x4b0]
    const uint32_t planet_handle = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopPlanetHandleOff);
    uint8_t* const planet        = resolve_pool_entity(
        pops_trade_rva::kPoolPlanet, pops_trade_rva::kNullPlanet,
        planet_handle, pops_trade_rva::kPlanetHandleOff);
    if (planet == nullptr) {
        g_orig_pop_calc_job_weights(pop_void, out_weights_void);
        return;
    }

    // Compute exact prev_cur_job_weight (`rdi` in 0x004cddb0..0x004cdde6) BEFORE modifying out_weights!
    int64_t prev_cur_job_weight = 0;
    void* const cur_job_ptr = *reinterpret_cast<void* const*>(pop + pops_trade_rva::kPopCurrentJobPtrOff);
    if (cur_job_ptr != nullptr && call_vtable_bool_0(cur_job_ptr, 0x08u)) {
        const int32_t cj_id = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(cur_job_ptr) + pops_trade_rva::kJobIdOff);
        const int32_t pw_sz = *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopJobWeightsSizeOff);
        if (cj_id >= 0 && cj_id < pw_sz) {
            const int64_t* const pw_data = *reinterpret_cast<const int64_t* const*>(pop + pops_trade_rva::kPopJobWeightsDataOff);
            if (pw_data != nullptr) {
                prev_cur_job_weight = pw_data[cj_id];
            }
        }
    }

    // Hash pop->traits ([pop + 0x120], count [pop + 0x12c])
    uint64_t traits_h = 0;
    const int32_t traits_cnt   = *reinterpret_cast<const int32_t*>(pop + pops_trade_rva::kPopTraitsCountOff);
    const uintptr_t* traits_pt = *reinterpret_cast<const uintptr_t* const*>(pop + pops_trade_rva::kPopTraitsPtrOff);
    if (traits_pt != nullptr && traits_cnt > 0 && traits_cnt <= 64) {
        traits_h = static_cast<uint64_t>(traits_cnt);
        for (int32_t t = 0; t < traits_cnt; ++t) {
            traits_h = mix64(traits_h ^ traits_pt[t]);
        }
    }

    const uint64_t planet_env_h = compute_planet_env_hash(planet);

    V314PopEquivKey key;
    key.planet_ptr          = reinterpret_cast<uintptr_t>(planet);
    key.planet_env_hash     = planet_env_h;
    key.category_ptr        = *reinterpret_cast<const uintptr_t*>(pop + pops_trade_rva::kPopCategoryPtrOff);
    key.current_job_ptr     = reinterpret_cast<uintptr_t>(cur_job_ptr);
    key.previous_job_ptr    = *reinterpret_cast<const uintptr_t*>(pop + pops_trade_rva::kPopPreviousJobPtrOff);
    key.extra_410_ptr       = *reinterpret_cast<const uintptr_t*>(pop + pops_trade_rva::kPopExtra410PtrOff);
    key.ethics_u64          = *reinterpret_cast<const uint64_t*>(pop + pops_trade_rva::kPopEthicsU64Off);
    key.traits_hash         = traits_h;
    key.prev_cur_job_weight = prev_cur_job_weight;
    key.happiness           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopHappinessOff);
    key.power_4f0           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopPower4f0Off);
    key.crime_4f8           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopCrime4f8Off);
    key.timer_4d0           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopTimer4d0Off);
    key.timer_4d8           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopTimer4d8Off);
    key.timer_4e0           = *reinterpret_cast<const int64_t*>(pop + pops_trade_rva::kPopTimer4e0Off);
    key.species_handle      = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopSpeciesHandleOff);
    key.faction_handle      = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopFactionHandleOff);
    key.status_flags_500    = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopStatusFlagsOff);
    key.extra_flags_6e0     = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopExtraFlags6e0Off);

    const uint64_t kh = key.hash64();
    const int64_t* const cached = tls->pop_equiv_cache.lookup(key, kh);
    if (cached != nullptr) {
        g_stats.pop_calc_weights_hits.fetch_add(1, std::memory_order_relaxed);
        if (should_verify(g_pops_verify_n, tls->pops_call_seq)) {
            int64_t saved_buf[256];
            std::vector<int64_t> heap_saved;
            int64_t* saved_ptr = saved_buf;
            if (num_jobs > 256) {
                heap_saved.resize(static_cast<size_t>(num_jobs));
                saved_ptr = heap_saved.data();
            }
            std::memcpy(saved_ptr, cached, static_cast<size_t>(num_jobs) * sizeof(int64_t));

            tls->in_pops_shadow_verify = true;
            g_orig_pop_calc_job_weights(pop_void, out_weights_void);
            tls->in_pops_shadow_verify = false;

            const int32_t out_sz   = *reinterpret_cast<const int32_t*>(out_weights + 0x14);
            const int64_t* out_dat = *reinterpret_cast<const int64_t* const*>(out_weights + 0x08);
            if (out_sz == num_jobs && out_dat != nullptr &&
                std::memcmp(out_dat, saved_ptr, static_cast<size_t>(num_jobs) * sizeof(int64_t)) == 0)
            {
                g_stats.pops_verify_ok.fetch_add(1, std::memory_order_relaxed);
            } else {
                g_stats.pops_verify_fail.fetch_add(1, std::memory_order_relaxed);
                if (g_log_fn) {
                    g_log_fn("V314_POPS VERIFY MISMATCH in CPop::CalcJobWeights (pop=%p, planet=%p)", pop_void, planet);
                }
            }
            return;
        }

        assign_pdx_int64_array(out_weights, cached, num_jobs);
        return;
    }

    g_stats.pop_calc_weights_misses.fetch_add(1, std::memory_order_relaxed);
    tls->in_pops_shadow_verify = true;
    g_orig_pop_calc_job_weights(pop_void, out_weights_void);
    tls->in_pops_shadow_verify = false;

    const int32_t out_sz   = *reinterpret_cast<const int32_t*>(out_weights + 0x14);
    const int64_t* out_dat = *reinterpret_cast<const int64_t* const*>(out_weights + 0x08);
    if (out_sz == num_jobs && out_dat != nullptr) {
        tls->pop_equiv_cache.insert(key, kh, out_dat, num_jobs);
    }
}

// ============================================================================
// Part 1 Live X-Ray Daily Self-CPU Hotspots: CPop::CalcHousingUsage (0x004d1160)
// & CPop::CalcPoliticalPower (0x004cb350)
// ============================================================================

int64_t* __fastcall detour_pop_calc_housing_usage(void* pop_void, int64_t* out_fp, const void* mod_view_void) {
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || pop_void == nullptr || out_fp == nullptr || mod_view_void == nullptr) {
        return g_orig_pop_calc_housing(pop_void, out_fp, mod_view_void);
    }

    g_stats.pop_housing_calls.fetch_add(1, std::memory_order_relaxed);
    const auto* const pop      = static_cast<const uint8_t*>(pop_void);
    const auto* const mod_view = static_cast<const uint8_t*>(mod_view_void);

    const uint32_t sp_handle = *reinterpret_cast<const uint32_t*>(pop + pops_trade_rva::kPopSpeciesHandleOff);
    const uint8_t* const sp  = resolve_pool_entity(
        pops_trade_rva::kPoolSpecies, pops_trade_rva::kNullSpecies, sp_handle, 0x10u);
    void* const arch_obj     = *reinterpret_cast<void* const*>(sp + 0x18u);
    const bool arch_use_id10 = call_vtable_bool_0(arch_obj, 0x10u);

    const auto* const ids  = *reinterpret_cast<const int32_t* const*>(mod_view + 0x10u);
    const int32_t cnt      = *reinterpret_cast<const int32_t*>(mod_view + 0x1cu);
    const auto* const vals = *reinterpret_cast<const int64_t* const*>(mod_view + 0x38u);
    const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(
        g_exe_base + pops_trade_rva::kGlobalModDefsTablePtr);

    const int64_t fast_val = v314_compute_pop_housing_exact(ids, vals, cnt, arch_use_id10, mod_defs, g_use_avx2);

    if (should_verify(g_pops_verify_n, tls->pops_call_seq)) {
        int64_t orig_val = 0;
        tls->in_pops_shadow_verify = true;
        g_orig_pop_calc_housing(pop_void, &orig_val, mod_view_void);
        tls->in_pops_shadow_verify = false;
        if (fast_val == orig_val) {
            g_stats.pops_verify_ok.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_stats.pops_verify_fail.fetch_add(1, std::memory_order_relaxed);
            if (g_log_fn) {
                g_log_fn("V314_POPS VERIFY MISMATCH in CPop::CalcHousingUsage: fast=%lld orig=%lld",
                         static_cast<long long>(fast_val), static_cast<long long>(orig_val));
            }
            *out_fp = orig_val;
            return out_fp;
        }
    }

    *out_fp = fast_val;
    return out_fp;
}

int64_t* __fastcall detour_pop_calc_political_power(void* pop_void, int64_t* out_fp, const void* mod_view_void, void* tooltip) {
    if (tooltip != nullptr) {
        g_stats.pop_pol_power_tooltip_bypasses.fetch_add(1, std::memory_order_relaxed);
        return g_orig_pop_calc_pol_power(pop_void, out_fp, mod_view_void, tooltip);
    }

    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_pops_shadow_verify || pop_void == nullptr || out_fp == nullptr || mod_view_void == nullptr) {
        return g_orig_pop_calc_pol_power(pop_void, out_fp, mod_view_void, tooltip);
    }

    const auto* const pop      = static_cast<const uint8_t*>(pop_void);
    const auto* const mod_view = static_cast<const uint8_t*>(mod_view_void);

    void* const pop_cat = *reinterpret_cast<void* const*>(pop + pops_trade_rva::kPopCategoryPtrOff);
    bool has_cat_mod    = false;
    int32_t cat_mod_id  = -1;
    if (pop_cat != nullptr && call_vtable_bool_0(pop_cat, 0x08u)) {
        const int32_t cm = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(pop_cat) + 0xac4u);
        if (cm < 0) {
            return g_orig_pop_calc_pol_power(pop_void, out_fp, mod_view_void, tooltip);
        }
        if (cm < 0x7fffffff) {
            has_cat_mod = true;
            cat_mod_id  = cm;
        }
    }

    g_stats.pop_pol_power_calls.fetch_add(1, std::memory_order_relaxed);

    const int64_t base_pp  = *reinterpret_cast<const int64_t*>(g_exe_base + pops_trade_rva::kGlobalBasePolPowerFp);
    const auto* const ids  = *reinterpret_cast<const int32_t* const*>(mod_view + 0x10u);
    const int32_t cnt      = *reinterpret_cast<const int32_t*>(mod_view + 0x1cu);
    const auto* const vals = *reinterpret_cast<const int64_t* const*>(mod_view + 0x38u);
    const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(
        g_exe_base + pops_trade_rva::kGlobalModDefsTablePtr);

    const int64_t fast_val = v314_compute_pop_political_power_exact(
        ids, vals, cnt, base_pp, has_cat_mod, cat_mod_id, mod_defs, g_use_avx2);

    if (should_verify(g_pops_verify_n, tls->pops_call_seq)) {
        int64_t orig_val = 0;
        tls->in_pops_shadow_verify = true;
        g_orig_pop_calc_pol_power(pop_void, &orig_val, mod_view_void, nullptr);
        tls->in_pops_shadow_verify = false;
        if (fast_val == orig_val) {
            g_stats.pops_verify_ok.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_stats.pops_verify_fail.fetch_add(1, std::memory_order_relaxed);
            if (g_log_fn) {
                g_log_fn("V314_POPS VERIFY MISMATCH in CPop::CalcPoliticalPower: fast=%lld orig=%lld",
                         static_cast<long long>(fast_val), static_cast<long long>(orig_val));
            }
            *out_fp = orig_val;
            return out_fp;
        }
    }

    *out_fp = fast_val;
    return out_fp;
}

// ============================================================================
// Part 2 Detour 1: StarbaseBoundedBfsVisit (0x01370050)
// ============================================================================

struct STradeRangeVisitorRaw {
    void**  vtable;
    void*   start_sys;
    void*   country;
    int32_t max_range;
};

inline void invoke_visitor_callback(STradeRangeVisitorRaw* visitor, void* visited_sys, int32_t dist) noexcept {
    using GetNodeFn  = void* (__fastcall*)(void* visitor, void* sys);
    using VisitNodeFn= void  (__fastcall*)(void* node, void* country, void* start_sys, int32_t dist);

    const auto get_node = reinterpret_cast<GetNodeFn>(visitor->vtable[0]);
    void* const node    = get_node(visitor, visited_sys);
    void** const n_vtbl = *reinterpret_cast<void***>(node);
    const auto on_visit = reinterpret_cast<VisitNodeFn>(n_vtbl[7]); // +0x38
    on_visit(node, visitor->country, visitor->start_sys, dist);
}

// Side-effect-free proxy visitor for MTS_V314_TRADE_VERIFY=1 on StarbaseBoundedBfsVisit
struct RecordedBfsVisit {
    void*   visited_sys;
    void*   country;
    void*   start_sys;
    int32_t dist;

    bool operator==(const RecordedBfsVisit& o) const noexcept {
        return visited_sys == o.visited_sys &&
               country     == o.country     &&
               start_sys   == o.start_sys   &&
               dist        == o.dist;
    }
};

struct ProxyTradeRangeNode {
    void**                        vtable;
    void*                         cur_visited_sys;
    std::vector<RecordedBfsVisit>* log;
};

struct ProxyTradeRangeVisitor {
    STradeRangeVisitorRaw hdr;
    ProxyTradeRangeNode   dummy_node;
};

void __fastcall proxy_node_on_visit(void* node_void, void* country, void* start_sys, int32_t dist) {
    auto* const n = static_cast<ProxyTradeRangeNode*>(node_void);
    n->log->push_back(RecordedBfsVisit{n->cur_visited_sys, country, start_sys, dist});
}

void* __fastcall proxy_visitor_get_node(void* visitor_void, void* visited_sys) {
    auto* const pv = static_cast<ProxyTradeRangeVisitor*>(visitor_void);
    pv->dummy_node.cur_visited_sys = visited_sys;
    return &pv->dummy_node;
}

void* g_proxy_node_vtbl[8] = {
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&proxy_node_on_visit)
};
void* g_proxy_visitor_vtbl[2] = {
    reinterpret_cast<void*>(&proxy_visitor_get_node),
    nullptr
};

bool run_starbase_bfs_live(V314TlsState* tls, STradeRangeVisitorRaw* visitor) {
    void* const start_sys = visitor->start_sys;
    const int32_t max_r   = visitor->max_range;
    if (start_sys == nullptr) return true;
    if (max_r < 0 || max_r >= V314BoundedBfsScratch::kMaxRangeBuckets) {
        return false; // Fall back to vanilla on out-of-bounds range
    }

    // Exact 0x01370192..0x0137019d: start_sys->IsValid()
    if (!call_vtable_bool_0(start_sys, 0x08u)) {
        return true;
    }

    // Fast Path 1: max_range == 0 (80%+ of non-starbase owned systems in UpdateStarbaseProtectionRanges!)
    // Skips 100 KB 2x _chkstk + O(N_galaxy) -1 fill + neighbor heap array completely!
    if (max_r == 0) {
        g_stats.trade_bfs_zero_range_fast.fetch_add(1, std::memory_order_relaxed);
        invoke_visitor_callback(visitor, start_sys, 0);
        return true;
    }

    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalGameStatePtr);
    if (gs == nullptr) return false;
    const uint8_t* const gal = *reinterpret_cast<const uint8_t* const*>(gs + pops_trade_rva::kGsGalaxyImplOff);
    if (gal == nullptr) return false;

    const int32_t max_sys_count = *reinterpret_cast<const int32_t*>(gal + pops_trade_rva::kGalaxyMaxObjIdOff) + 1;
    if (max_sys_count <= 0 || !tls->ensure_bfs_ptrs(max_sys_count)) {
        return false;
    }

    const uint32_t start_handle = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(start_sys) + pops_trade_rva::kGalObjHandleOff);
    const int32_t start_idx = static_cast<int32_t>(start_handle & 0x00ffffffu);
    if (start_idx < 0 || start_idx >= max_sys_count) {
        return false;
    }

    tls->bfs_sys_ptrs[start_idx] = start_sys;
    void* const target_country   = visitor->country;

    g_stats.trade_bfs_positive_fast.fetch_add(1, std::memory_order_relaxed);

    v314_run_bounded_bfs_exact(
        tls->bfs_scratch,
        max_sys_count,
        start_idx,
        true,
        max_r,
        [&](int32_t u_idx, auto&& emit_owned_neighbor) {
            const auto* u_sys = static_cast<const uint8_t*>(tls->bfs_sys_ptrs[u_idx]);
            if (!u_sys) return;

            // Replicate 0x005a7d90 (CGalacticObject::GetConnectedSystems) WITHOUT per-node heap alloc:
            //   1) All hyperlanes [u_sys + 0x338] (count [u_sys + 0x344], stride 0x20, handle @ +8)
            //   2) Active linked bypasses [u_sys + 0x358/+0x364] -> [byp + 0x40/+0x4c] -> [linked + 0x78],
            //      deduplicated against the collected neighbor list!
            void* stack_nbs[128];
            std::vector<void*> overflow_nbs;
            void** nbs = stack_nbs;
            int32_t nb_cnt = 0;
            int32_t nb_cap = 128;

            auto push_nb = [&](void* nb_ptr) {
                if (nb_cnt >= nb_cap) {
                    if (overflow_nbs.empty()) {
                        overflow_nbs.assign(stack_nbs, stack_nbs + nb_cnt);
                        overflow_nbs.resize(static_cast<size_t>(nb_cap * 2));
                    } else {
                        overflow_nbs.resize(overflow_nbs.size() * 2u);
                    }
                    nbs    = overflow_nbs.data();
                    nb_cap = static_cast<int32_t>(overflow_nbs.size());
                }
                nbs[nb_cnt++] = nb_ptr;
            };

            const uint8_t* const hl_base = *reinterpret_cast<const uint8_t* const*>(u_sys + pops_trade_rva::kGalObjHyperlanesPtrOff);
            const int32_t hl_cnt         = *reinterpret_cast<const int32_t*>(u_sys + pops_trade_rva::kGalObjHyperlanesCntOff);
            if (hl_base != nullptr && hl_cnt > 0) {
                for (int32_t i = 0; i < hl_cnt; ++i) {
                    const uint32_t h = *reinterpret_cast<const uint32_t*>(hl_base + static_cast<size_t>(i) * 0x20u + 8u);
                    uint8_t* const nb = resolve_pool_entity(
                        pops_trade_rva::kPoolGalacticObject, pops_trade_rva::kNullGalacticObject,
                        h, pops_trade_rva::kGalObjHandleOff);
                    push_nb(nb);
                }
            }

            const uint32_t* const byp_handles = *reinterpret_cast<const uint32_t* const*>(u_sys + pops_trade_rva::kGalObjBypassesPtrOff);
            const int32_t byp_cnt             = *reinterpret_cast<const int32_t*>(u_sys + pops_trade_rva::kGalObjBypassesCntOff);
            if (byp_handles != nullptr && byp_cnt > 0) {
                for (int32_t b = 0; b < byp_cnt; ++b) {
                    const uint8_t* const local_byp = resolve_pool_entity(
                        pops_trade_rva::kPoolBypass, pops_trade_rva::kNullBypass,
                        byp_handles[b], pops_trade_rva::kBypassHandleOff);
                    const uint32_t* const linked_arr = *reinterpret_cast<const uint32_t* const*>(
                        local_byp + pops_trade_rva::kBypassLinkedPtrOff);
                    const int32_t linked_cnt = *reinterpret_cast<const int32_t*>(
                        local_byp + pops_trade_rva::kBypassLinkedCntOff);
                    if (linked_arr != nullptr && linked_cnt > 0) {
                        for (int32_t k = 0; k < linked_cnt; ++k) {
                            const uint8_t* const linked_byp = resolve_pool_entity(
                                pops_trade_rva::kPoolBypass, pops_trade_rva::kNullBypass,
                                linked_arr[k], pops_trade_rva::kBypassHandleOff);
                            const uint32_t target_sys_h = *reinterpret_cast<const uint32_t*>(
                                linked_byp + pops_trade_rva::kBypassSystemHandleOff);
                            uint8_t* const nb = resolve_pool_entity(
                                pops_trade_rva::kPoolGalacticObject, pops_trade_rva::kNullGalacticObject,
                                target_sys_h, pops_trade_rva::kGalObjHandleOff);
                            bool dup = false;
                            for (int32_t e = 0; e < nb_cnt; ++e) {
                                if (nbs[e] == nb) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                push_nb(nb);
                            }
                        }
                    }
                }
            }

            // Replicate 0x01370794..0x013707f6: expand iff neighbor's system owner == visitor->country
            for (int32_t i = 0; i < nb_cnt; ++i) {
                auto* const nb = static_cast<uint8_t*>(nbs[i]);
                if (!nb) continue;
                const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(nb + pops_trade_rva::kGalObjOwnerHandleOff);
                uint8_t* const owner   = resolve_pool_entity(
                    pops_trade_rva::kPoolCountry, pops_trade_rva::kNullCountry,
                    owner_h, 0x10u);
                if (owner == target_country) {
                    const uint32_t nb_h  = *reinterpret_cast<const uint32_t*>(nb + pops_trade_rva::kGalObjHandleOff);
                    const int32_t nb_idx = static_cast<int32_t>(nb_h & 0x00ffffffu);
                    if (nb_idx >= 0 && nb_idx < max_sys_count) {
                        tls->bfs_sys_ptrs[nb_idx] = nb;
                        emit_owned_neighbor(nb_idx);
                    }
                }
            }
        },
        [&](int32_t visited_idx, int32_t dist) {
            invoke_visitor_callback(visitor, tls->bfs_sys_ptrs[visited_idx], dist);
        });

    return true;
}

void __fastcall detour_starbase_bounded_bfs_visit(void* visitor_void) {
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_trade_shadow_verify || visitor_void == nullptr) {
        g_orig_starbase_bfs(visitor_void);
        return;
    }

    g_stats.trade_bfs_calls.fetch_add(1, std::memory_order_relaxed);
    auto* const visitor = static_cast<STradeRangeVisitorRaw*>(visitor_void);

    if (should_verify(g_trade_verify_n, tls->trade_call_seq)) {
        std::vector<RecordedBfsVisit> orig_log;
        std::vector<RecordedBfsVisit> fast_log;
        orig_log.reserve(64);
        fast_log.reserve(64);

        ProxyTradeRangeVisitor pv_orig{};
        pv_orig.hdr.vtable         = g_proxy_visitor_vtbl;
        pv_orig.hdr.start_sys      = visitor->start_sys;
        pv_orig.hdr.country        = visitor->country;
        pv_orig.hdr.max_range      = visitor->max_range;
        pv_orig.dummy_node.vtable  = g_proxy_node_vtbl;
        pv_orig.dummy_node.log     = &orig_log;

        ProxyTradeRangeVisitor pv_fast = pv_orig;
        pv_fast.dummy_node.log         = &fast_log;

        tls->in_trade_shadow_verify = true;
        g_orig_starbase_bfs(&pv_orig);
        tls->in_trade_shadow_verify = false;

        const bool fast_ok = run_starbase_bfs_live(tls, &pv_fast.hdr);
        if (fast_ok) {
            if (orig_log == fast_log) {
                g_stats.trade_verify_ok.fetch_add(1, std::memory_order_relaxed);
                // Replay the verified visit list onto the real visitor once!
                for (const auto& v : fast_log) {
                    invoke_visitor_callback(visitor, v.visited_sys, v.dist);
                }
                return;
            } else {
                g_stats.trade_verify_fail.fetch_add(1, std::memory_order_relaxed);
                if (g_log_fn) {
                    g_log_fn("V314_TRADE VERIFY MISMATCH in StarbaseBoundedBfsVisit (range=%d, orig_n=%zu, fast_n=%zu)",
                             visitor->max_range, orig_log.size(), fast_log.size());
                }
                tls->in_trade_shadow_verify = true;
                g_orig_starbase_bfs(visitor_void);
                tls->in_trade_shadow_verify = false;
                return;
            }
        }
    }

    if (!run_starbase_bfs_live(tls, visitor)) {
        g_stats.trade_bfs_fallbacks.fetch_add(1, std::memory_order_relaxed);
        g_orig_starbase_bfs(visitor_void);
    }
}

// ============================================================================
// Part 2 Detour 2: TradeRouteFindPath (0x0136f110)
// ============================================================================

// Exact 0x20-byte CPdxList<STradePathHop> node layout verified at 0x0136fc80..0x0136fcc8:
struct STradePathListNode {
    int32_t             sys_handle; // +0x00
    int32_t             is_bypass;  // +0x04
    STradePathListNode* prev;       // +0x08
    STradePathListNode* next;       // +0x10
    uint8_t             flag_18;    // +0x18 (0)
    uint8_t             pad[7];
};
static_assert(sizeof(STradePathListNode) == 0x20, "STradePathListNode must be 0x20 bytes");

struct STradePathList {
    STradePathListNode* head; // +0x00
    STradePathListNode* tail; // +0x08
    int32_t             size; // +0x10
    int32_t             pad;
};

inline void prepend_trade_path_node(STradePathList* list, int32_t sys_handle, int32_t is_bypass) noexcept {
    auto* const node = static_cast<STradePathListNode*>(g_fn_stellaris_new(0x20u));
    if (!node) return;
    STradePathListNode* const old_head = list->head;
    node->sys_handle = sys_handle;
    node->is_bypass  = is_bypass;
    node->prev       = nullptr;
    node->next       = old_head;
    node->flag_18    = 0;

    list->head = node;
    const int32_t old_sz = list->size;
    list->size = old_sz + 1;
    if (old_sz != 0 && old_head != nullptr) {
        old_head->prev = node;
    } else {
        list->tail = node;
    }
}

inline void free_trade_path_list(STradePathList* list) noexcept {
    STradePathListNode* cur = list->head;
    while (cur != nullptr) {
        STradePathListNode* const nxt = cur->next;
        g_fn_stellaris_delete(cur, 0x20u);
        cur = nxt;
    }
    list->head = nullptr;
    list->tail = nullptr;
    list->size = 0;
}

inline bool bypass_linked_contains(const uint8_t* local_byp, uint32_t target_byp_handle) noexcept {
    const uint32_t* const arr = *reinterpret_cast<const uint32_t* const*>(local_byp + pops_trade_rva::kBypassLinkedPtrOff);
    const int32_t cnt         = *reinterpret_cast<const int32_t*>(local_byp + pops_trade_rva::kBypassLinkedCntOff);
    if (!arr || cnt <= 0) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        if (arr[i] == target_byp_handle) return true;
    }
    return false;
}

int64_t* __fastcall detour_trade_route_find_path(
    int64_t* out_cost,
    void*    src_sys,
    void*    dst_sys,
    void*    out_list_void,
    void*    country)
{
    V314TlsState* const tls = get_tls();
    if (!tls || tls->in_trade_shadow_verify || out_cost == nullptr || src_sys == nullptr || out_list_void == nullptr) {
        return g_orig_trade_find_path(out_cost, src_sys, dst_sys, out_list_void, country);
    }

    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kGlobalGameStatePtr);
    if (gs == nullptr) {
        return g_orig_trade_find_path(out_cost, src_sys, dst_sys, out_list_void, country);
    }

    const int32_t num_systems = *reinterpret_cast<const int32_t*>(gs + pops_trade_rva::kGsNumGalObjsOff);
    const uint32_t src_handle = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(src_sys) + pops_trade_rva::kGalObjHandleOff);
    const int16_t src_idx = static_cast<int16_t>(static_cast<uint16_t>(src_handle));
    if (num_systems <= 0 || src_idx < 0 || src_idx >= num_systems) {
        return g_orig_trade_find_path(out_cost, src_sys, dst_sys, out_list_void, country);
    }

    const uint8_t* const byp_pool = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pops_trade_rva::kPoolBypass);
    const int32_t byp_pool_cap    = (byp_pool != nullptr) ? static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(byp_pool + 0x20)) : 0;
    tls->dijkstra_scratch.ensure_bypass_cap(byp_pool_cap);

    g_stats.trade_dijkstra_calls.fetch_add(1, std::memory_order_relaxed);
    V314TradeDijkstraScratch& sc = tls->dijkstra_scratch;

    int32_t hop_count = 0;
    const int64_t fast_cost = v314_run_trade_dijkstra_exact(
        sc,
        num_systems,
        src_idx,
        src_sys,
        src_handle,
        dst_sys,
        [&](int16_t /*u_idx*/, const void* u_void, auto&& emit_edge) {
            const auto* u_sys = static_cast<const uint8_t*>(u_void);
            if (!u_sys) return;

            // 1. Hyperlane edges (0 .. hl_cnt - 1)
            const uint8_t* const hl_base = *reinterpret_cast<const uint8_t* const*>(u_sys + pops_trade_rva::kGalObjHyperlanesPtrOff);
            const int32_t hl_cnt         = *reinterpret_cast<const int32_t*>(u_sys + pops_trade_rva::kGalObjHyperlanesCntOff);
            if (hl_base != nullptr && hl_cnt > 0) {
                for (int32_t i = 0; i < hl_cnt; ++i) {
                    const uint32_t v_handle = *reinterpret_cast<const uint32_t*>(hl_base + static_cast<size_t>(i) * 0x20u + 8u);
                    const int16_t v_idx     = static_cast<int16_t>(static_cast<uint16_t>(v_handle));
                    if (v_idx < 0 || v_idx >= num_systems) continue;
                    if (sc.node_gen[v_idx] == sc.cur_gen && sc.node_state[v_idx] == 2u) continue;
                    uint8_t* const v_sys = resolve_pool_entity(
                        pops_trade_rva::kPoolGalacticObject, pops_trade_rva::kNullGalacticObject,
                        v_handle, pops_trade_rva::kGalObjHandleOff);
                    emit_edge(v_idx, v_sys, 0, [&]() noexcept {
                        return g_fn_trade_can_enter_sys(country, v_sys);
                    });
                }
            }

            // 2. Bypass edges ([u_sys + 0x358/+0x364] -> [local_byp + 0x40/+0x4c]), eliminating TLS+0x150 & O(G^2) scans!
            const uint32_t* const local_byp_handles = *reinterpret_cast<const uint32_t* const*>(u_sys + pops_trade_rva::kGalObjBypassesPtrOff);
            const int32_t local_byp_cnt             = *reinterpret_cast<const int32_t*>(u_sys + pops_trade_rva::kGalObjBypassesCntOff);
            if (local_byp_handles == nullptr || local_byp_cnt <= 0) return;

            const uint8_t* stack_lb_ptrs[16];
            int8_t stack_lb_usable[16];
            std::vector<const uint8_t*> vec_lb_ptrs;
            std::vector<int8_t> vec_lb_usable;
            const uint8_t** lb_ptrs = stack_lb_ptrs;
            int8_t* lb_usable       = stack_lb_usable;
            if (local_byp_cnt > 16) {
                vec_lb_ptrs.resize(static_cast<size_t>(local_byp_cnt));
                vec_lb_usable.assign(static_cast<size_t>(local_byp_cnt), static_cast<int8_t>(-1));
                lb_ptrs   = vec_lb_ptrs.data();
                lb_usable = vec_lb_usable.data();
            }
            for (int32_t b = 0; b < local_byp_cnt; ++b) {
                lb_ptrs[b] = resolve_pool_entity(
                    pops_trade_rva::kPoolBypass, pops_trade_rva::kNullBypass,
                    local_byp_handles[b], pops_trade_rva::kBypassHandleOff);
                if (local_byp_cnt <= 16) lb_usable[b] = -1;
            }

            auto is_local_byp_usable = [&](int32_t b_idx) noexcept -> bool {
                if (lb_usable[b_idx] < 0) {
                    lb_usable[b_idx] = g_fn_bypass_can_use(country, const_cast<uint8_t*>(lb_ptrs[b_idx])) ? 1 : 0;
                }
                return lb_usable[b_idx] != 0;
            };

            auto is_remote_byp_usable = [&](uint8_t* remote_byp) noexcept -> bool {
                const uint32_t rh   = *reinterpret_cast<const uint32_t*>(remote_byp + pops_trade_rva::kBypassHandleOff);
                const uint32_t ridx = rh & 0x00ffffffu;
                if (ridx < static_cast<uint32_t>(sc.bypass_cap)) {
                    if (sc.bypass_cache_gen[ridx] == sc.cur_gen) {
                        return sc.bypass_cache_val[ridx] != 0u;
                    }
                    const bool ok = g_fn_bypass_can_use(country, remote_byp);
                    sc.bypass_cache_gen[ridx] = sc.cur_gen;
                    sc.bypass_cache_val[ridx] = ok ? 1u : 0u;
                    return ok;
                }
                return g_fn_bypass_can_use(country, remote_byp);
            };

            for (int32_t b = 0; b < local_byp_cnt; ++b) {
                const uint8_t* const lb = lb_ptrs[b];
                const uint32_t* const linked_arr = *reinterpret_cast<const uint32_t* const*>(lb + pops_trade_rva::kBypassLinkedPtrOff);
                const int32_t linked_cnt         = *reinterpret_cast<const int32_t*>(lb + pops_trade_rva::kBypassLinkedCntOff);
                if (!linked_arr || linked_cnt <= 0) continue;

                for (int32_t k = 0; k < linked_cnt; ++k) {
                    const uint32_t rem_h = linked_arr[k];
                    uint8_t* const r14   = resolve_pool_entity(
                        pops_trade_rva::kPoolBypass, pops_trade_rva::kNullBypass,
                        rem_h, pops_trade_rva::kBypassHandleOff);
                    const uint32_t v_handle = *reinterpret_cast<const uint32_t*>(r14 + pops_trade_rva::kBypassSystemHandleOff);
                    const int16_t v_idx     = static_cast<int16_t>(static_cast<uint16_t>(v_handle));
                    if (v_idx < 0 || v_idx >= num_systems) continue;
                    if (sc.node_gen[v_idx] == sc.cur_gen && sc.node_state[v_idx] == 2u) continue;

                    uint8_t* const v_sys = resolve_pool_entity(
                        pops_trade_rva::kPoolGalacticObject, pops_trade_rva::kNullGalacticObject,
                        v_handle, pops_trade_rva::kGalObjHandleOff);
                    if (v_sys == u_sys) continue;

                    const uint32_t r14_actual_h = *reinterpret_cast<const uint32_t*>(r14 + pops_trade_rva::kBypassHandleOff);

                    // Exact vanilla 0x0136f784..0x0136f826 check:
                    bool any_pair_usable = false;
                    if (local_byp_cnt == 1) {
                        const bool has_h = (r14_actual_h == rem_h) || bypass_linked_contains(lb, r14_actual_h);
                        if (has_h && is_local_byp_usable(0) && is_remote_byp_usable(r14)) {
                            any_pair_usable = true;
                        }
                    } else {
                        for (int32_t b2 = 0; b2 < local_byp_cnt; ++b2) {
                            if (bypass_linked_contains(lb_ptrs[b2], r14_actual_h) &&
                                is_local_byp_usable(b2) &&
                                is_remote_byp_usable(r14))
                            {
                                any_pair_usable = true;
                                break;
                            }
                        }
                    }

                    if (!any_pair_usable) continue;

                    emit_edge(v_idx, v_sys, 1, [&]() noexcept {
                        return g_fn_trade_can_enter_sys(country, v_sys);
                    });
                }
            }
        },
        &hop_count);

    if (fast_cost >= 0 && hop_count > 0) {
        g_stats.trade_dijkstra_paths_found.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_stats.trade_dijkstra_unreachable.fetch_add(1, std::memory_order_relaxed);
    }

    auto* const out_list = static_cast<STradePathList*>(out_list_void);

    if (should_verify(g_trade_verify_n, tls->trade_call_seq)) {
        int64_t orig_cost = -100000LL;
        STradePathList shadow_list{nullptr, nullptr, 0, 0};

        tls->in_trade_shadow_verify = true;
        g_orig_trade_find_path(&orig_cost, src_sys, dst_sys, &shadow_list, country);
        tls->in_trade_shadow_verify = false;

        bool match = (fast_cost == orig_cost) && (hop_count == shadow_list.size);
        if (match && hop_count > 0) {
            const STradePathListNode* cur = shadow_list.head;
            for (int32_t i = 0; i < hop_count; ++i) {
                if (cur == nullptr ||
                    cur->sys_handle != sc.rev_hops[i].sys_handle ||
                    cur->is_bypass  != sc.rev_hops[i].is_bypass)
                {
                    match = false;
                    break;
                }
                cur = cur->next;
            }
        }

        if (match) {
            g_stats.trade_verify_ok.fetch_add(1, std::memory_order_relaxed);
            if (out_list->size == 0 && out_list->head == nullptr) {
                // Zero-copy transfer of already-verified Stellaris nodes into empty out_list!
                *out_list = shadow_list;
                *out_cost = fast_cost;
                return out_cost;
            }
            free_trade_path_list(&shadow_list);
        } else {
            g_stats.trade_verify_fail.fetch_add(1, std::memory_order_relaxed);
            if (g_log_fn) {
                g_log_fn("V314_TRADE VERIFY MISMATCH in TradeRouteFindPath: fast_cost=%lld orig_cost=%lld fast_hops=%d orig_hops=%d",
                         static_cast<long long>(fast_cost), static_cast<long long>(orig_cost), hop_count, shadow_list.size);
            }
            if (out_list->size == 0 && out_list->head == nullptr) {
                *out_list = shadow_list;
            } else {
                // Prepend shadow_list nodes in reverse to non-empty out_list
                std::vector<V314TradePathHop> orig_hops;
                for (const STradePathListNode* c = shadow_list.head; c != nullptr; c = c->next) {
                    orig_hops.push_back(V314TradePathHop{c->sys_handle, c->is_bypass});
                }
                free_trade_path_list(&shadow_list);
                for (int32_t k = static_cast<int32_t>(orig_hops.size()) - 1; k >= 0; --k) {
                    prepend_trade_path_node(out_list, orig_hops[static_cast<size_t>(k)].sys_handle,
                                            orig_hops[static_cast<size_t>(k)].is_bypass);
                }
            }
            *out_cost = orig_cost;
            return out_cost;
        }
    }

    // Replicate 0x0136fc60..0x0136fcd3: prepend hops from dst back to src using Stellaris operator new(0x20)
    if (fast_cost >= 0 && hop_count > 0) {
        for (int32_t k = hop_count - 1; k >= 0; --k) {
            prepend_trade_path_node(out_list, sc.rev_hops[k].sys_handle, sc.rev_hops[k].is_bypass);
        }
    }
    *out_cost = fast_cost;
    return out_cost;
}

} // namespace

// ============================================================================
// Public Module Lifecycle & JSON Telemetry Contract
// ============================================================================

OptModuleResult init_opt_pops_trade(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "v314_pops_trade";

    const bool default_pops  = mts::mts_env_bool(L"MTS_OPT_DAILY", false) || mts::mts_env_bool(L"MTS_OPT_S4_AI", false);
    const bool default_trade = mts::mts_env_bool(L"MTS_OPT_AI", false)    || mts::mts_env_bool(L"MTS_OPT_S4_DAILY", false);

    g_pops_enabled         = mts::mts_env_bool(L"MTS_OPT_V314_POPS",  default_pops);
    // Cross-call CPop::CalcJobWeights memoization (0x004cdcd0) defaults OFF for 100% script parity
    // because CPlanet::UpdatePopJobWeights (0x00ae0ac0) already deduplicates (species, job, category)
    // per colony bit-identically to vanilla while scripted job_weights can read dynamic planet/country state.
    g_pops_jobmemo_enabled = mts::mts_env_bool(L"MTS_OPT_V314_POPS_JOBMEMO", false);
    g_trade_enabled        = mts::mts_env_bool(L"MTS_OPT_V314_TRADE", default_trade);
    g_pops_verify_n  = parse_verify_stride(L"MTS_V314_POPS_VERIFY");
    g_trade_verify_n = parse_verify_stride(L"MTS_V314_TRADE_VERIFY");
    g_use_avx2       = v314_cpu_supports_avx2();
    g_exe_base       = ctx.exe_base;
    g_log_fn         = ctx.log_fn;

    res.enabled = (g_pops_enabled || g_trade_enabled);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary),
                      "disabled (set MTS_OPT_V314_POPS=1 or MTS_OPT_V314_TRADE=1)");
        return res;
    }

    if (ctx.exe_base == 0) {
        res.hooks_failed = 1;
        std::snprintf(res.summary, sizeof(res.summary), "exe_base is 0");
        return res;
    }

    // Resolve engine helper functions
    g_fn_pop_precalc_weights = reinterpret_cast<PopPreCalcJobWeightsFn>(ctx.exe_base + pops_trade_rva::kPopPreCalcJobWeights);
    g_fn_pdx_reserve_i64     = reinterpret_cast<PdxArrayReserveInt64Fn>(ctx.exe_base + pops_trade_rva::kPdxArrayReserveInt64);
    g_fn_trade_can_enter_sys = reinterpret_cast<TradeCanEnterSystemFn>(ctx.exe_base + pops_trade_rva::kTradeCanEnterSystem);
    g_fn_bypass_can_use      = reinterpret_cast<BypassCanCountryUseFn>(ctx.exe_base + pops_trade_rva::kBypassCanCountryUse);
    g_fn_stellaris_new       = reinterpret_cast<StellarisNewFn>(ctx.exe_base + pops_trade_rva::kStellarisOperatorNew);
    g_fn_stellaris_delete    = reinterpret_cast<StellarisDeleteFn>(ctx.exe_base + pops_trade_rva::kStellarisOperatorDelete);

    uint32_t pops_ok  = 0;
    uint32_t trade_ok = 0;
    const mts::HookTxMark tx = mts::mts_hook_tx_begin();

    if (g_pops_enabled) {
        if (mts::mts_install_detour(
                "V314Pops_CalcAvailableJobSlots",
                ctx.exe_base + pops_trade_rva::kCalcAvailableJobSlots,
                reinterpret_cast<void*>(&detour_calc_available_job_slots),
                reinterpret_cast<void**>(&g_orig_calc_avail_job_slots),
                pops_trade_rva::kSigCalcAvailableJobSlots,
                sizeof(pops_trade_rva::kSigCalcAvailableJobSlots))) {
            ++res.hooks_ok;
            ++pops_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts::mts_install_detour(
                "V314Pops_GetMaxJobSlots",
                ctx.exe_base + pops_trade_rva::kGetMaxJobSlots,
                reinterpret_cast<void*>(&detour_get_max_job_slots),
                reinterpret_cast<void**>(&g_orig_get_max_job_slots),
                pops_trade_rva::kSigGetMaxJobSlots,
                sizeof(pops_trade_rva::kSigGetMaxJobSlots))) {
            ++res.hooks_ok;
            ++pops_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts::mts_install_detour(
                "V314Pops_UpdatePopJobWeights",
                ctx.exe_base + pops_trade_rva::kUpdatePopJobWeights,
                reinterpret_cast<void*>(&detour_update_pop_job_weights),
                reinterpret_cast<void**>(&g_orig_update_pop_job_weights),
                pops_trade_rva::kSigUpdatePopJobWeights,
                sizeof(pops_trade_rva::kSigUpdatePopJobWeights))) {
            ++res.hooks_ok;
            ++pops_ok;
        } else {
            ++res.hooks_failed;
        }

        const uint32_t expected_pops = g_pops_jobmemo_enabled ? 6u : 5u;
        if (g_pops_jobmemo_enabled) {
            if (mts::mts_install_detour(
                    "V314Pops_PopCalcJobWeights",
                    ctx.exe_base + pops_trade_rva::kPopCalcJobWeights,
                    reinterpret_cast<void*>(&detour_pop_calc_job_weights),
                    reinterpret_cast<void**>(&g_orig_pop_calc_job_weights),
                    pops_trade_rva::kSigPopCalcJobWeights,
                    sizeof(pops_trade_rva::kSigPopCalcJobWeights))) {
                ++res.hooks_ok;
                ++pops_ok;
            } else {
                ++res.hooks_failed;
            }
        } else {
            g_orig_pop_calc_job_weights = nullptr;
        }

        if (mts::mts_install_detour(
                "V314Pops_PopCalcHousingUsage",
                ctx.exe_base + pops_trade_rva::kPopCalcHousingUsage,
                reinterpret_cast<void*>(&detour_pop_calc_housing_usage),
                reinterpret_cast<void**>(&g_orig_pop_calc_housing),
                pops_trade_rva::kSigPopCalcHousingUsage,
                sizeof(pops_trade_rva::kSigPopCalcHousingUsage))) {
            ++res.hooks_ok;
            ++pops_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts::mts_install_detour(
                "V314Pops_PopCalcPoliticalPower",
                ctx.exe_base + pops_trade_rva::kPopCalcPoliticalPower,
                reinterpret_cast<void*>(&detour_pop_calc_political_power),
                reinterpret_cast<void**>(&g_orig_pop_calc_pol_power),
                pops_trade_rva::kSigPopCalcPoliticalPower,
                sizeof(pops_trade_rva::kSigPopCalcPoliticalPower))) {
            ++res.hooks_ok;
            ++pops_ok;
        } else {
            ++res.hooks_failed;
        }

        g_pops_installed = (pops_ok == expected_pops);
    }

    if (g_trade_enabled) {
        if (mts::mts_install_detour(
                "V314Trade_StarbaseBoundedBfsVisit",
                ctx.exe_base + pops_trade_rva::kStarbaseBoundedBfsVisit,
                reinterpret_cast<void*>(&detour_starbase_bounded_bfs_visit),
                reinterpret_cast<void**>(&g_orig_starbase_bfs),
                pops_trade_rva::kSigStarbaseBoundedBfsVisit,
                sizeof(pops_trade_rva::kSigStarbaseBoundedBfsVisit))) {
            ++res.hooks_ok;
            ++trade_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts::mts_install_detour(
                "V314Trade_RouteFindPath",
                ctx.exe_base + pops_trade_rva::kTradeRouteFindPath,
                reinterpret_cast<void*>(&detour_trade_route_find_path),
                reinterpret_cast<void**>(&g_orig_trade_find_path),
                pops_trade_rva::kSigTradeRouteFindPath,
                sizeof(pops_trade_rva::kSigTradeRouteFindPath))) {
            ++res.hooks_ok;
            ++trade_ok;
        } else {
            ++res.hooks_failed;
        }

        g_trade_installed = (trade_ok == 2u);
    }

    if (res.hooks_failed > 0u) {
        mts::mts_hook_tx_rollback(tx);
        g_orig_calc_avail_job_slots   = nullptr;
        g_orig_get_max_job_slots      = nullptr;
        g_orig_update_pop_job_weights = nullptr;
        g_orig_pop_calc_job_weights   = nullptr;
        g_orig_pop_calc_housing       = nullptr;
        g_orig_pop_calc_pol_power     = nullptr;
        g_orig_starbase_bfs           = nullptr;
        g_orig_trade_find_path        = nullptr;
        g_pops_installed              = false;
        g_trade_installed             = false;
        pops_ok                       = 0u;
        trade_ok                      = 0u;
        res.hooks_ok                  = 0u;
    }

    res.installed = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "pops=%d(%u/%u,jobmemo=%d,verify=%u) trade=%d(%u/2,verify=%u) avx2=%d",
        g_pops_enabled ? 1 : 0, pops_ok, g_pops_jobmemo_enabled ? 6u : 5u, g_pops_jobmemo_enabled ? 1 : 0, g_pops_verify_n,
        g_trade_enabled ? 1 : 0, trade_ok, g_trade_verify_n,
        g_use_avx2 ? 1 : 0);
    return res;
}

void shutdown_opt_pops_trade(bool process_terminating) {
    g_pops_installed  = false;
    g_trade_installed = false;
    if (process_terminating) {
        return;
    }
    if (g_tls != nullptr) {
        std::free(g_tls->colony_weights_scratch.arena);
        g_tls->colony_weights_scratch.arena = nullptr;
        std::free(g_tls->bfs_sys_ptrs);
        g_tls->bfs_sys_ptrs = nullptr;
        g_tls->~V314TlsState();
        std::free(g_tls);
        g_tls = nullptr;
    }
}

void append_opt_pops_trade_json(char* buf, size_t buf_cap, size_t* pos) {
    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": %s, "
        "\"pops_enabled\": %s, "
        "\"trade_enabled\": %s, "
        "\"pops_installed\": %s, "
        "\"trade_installed\": %s, "
        "\"avx2\": %s, "
        "\"pops_verify_stride\": %u, "
        "\"trade_verify_stride\": %u, "
        "\"job_slots_passes\": %llu, "
        "\"max_job_slots_calls\": %llu, "
        "\"max_job_slots_cache_hits\": %llu, "
        "\"max_job_slots_scan_calls\": %llu, "
        "\"update_planet_weights_calls\": %llu, "
        "\"update_planet_pop_hits\": %llu, "
        "\"update_planet_pop_misses\": %llu, "
        "\"pop_calc_weights_calls\": %llu, "
        "\"pop_calc_weights_hits\": %llu, "
        "\"pop_calc_weights_misses\": %llu, "
        "\"pop_calc_weights_bypasses\": %llu, "
        "\"pop_housing_calls\": %llu, "
        "\"pop_pol_power_calls\": %llu, "
        "\"pop_pol_power_tooltip_bypasses\": %llu, "
        "\"pops_verify_ok\": %llu, "
        "\"pops_verify_fail\": %llu, "
        "\"trade_bfs_calls\": %llu, "
        "\"trade_bfs_zero_range_fast\": %llu, "
        "\"trade_bfs_positive_fast\": %llu, "
        "\"trade_bfs_fallbacks\": %llu, "
        "\"trade_dijkstra_calls\": %llu, "
        "\"trade_dijkstra_paths_found\": %llu, "
        "\"trade_dijkstra_unreachable\": %llu, "
        "\"trade_verify_ok\": %llu, "
        "\"trade_verify_fail\": %llu"
        "}",
        (g_pops_enabled || g_trade_enabled) ? "true" : "false",
        g_pops_enabled ? "true" : "false",
        g_trade_enabled ? "true" : "false",
        g_pops_installed ? "true" : "false",
        g_trade_installed ? "true" : "false",
        g_use_avx2 ? "true" : "false",
        g_pops_verify_n,
        g_trade_verify_n,
        static_cast<unsigned long long>(g_stats.job_slots_passes.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.max_job_slots_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.max_job_slots_cache_hits.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.max_job_slots_scan_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.update_planet_weights_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.update_planet_pop_hits.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.update_planet_pop_misses.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_calc_weights_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_calc_weights_hits.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_calc_weights_misses.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_calc_weights_bypasses.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_housing_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_pol_power_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pop_pol_power_tooltip_bypasses.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pops_verify_ok.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.pops_verify_fail.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_bfs_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_bfs_zero_range_fast.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_bfs_positive_fast.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_bfs_fallbacks.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_dijkstra_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_dijkstra_paths_found.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_dijkstra_unreachable.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_verify_ok.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_stats.trade_verify_fail.load(std::memory_order_relaxed)));
}

} // namespace mts::v314
