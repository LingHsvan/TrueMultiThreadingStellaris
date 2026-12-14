// Pure C++20 core algorithms for opt_s4_micro (shared by Windows opt_s4_micro.cpp
// and portable macOS/CTest kernel_s4_micro.cpp).

inline uint32_t s4m_rotl32(uint32_t x, int r) noexcept {
#if defined(_MSC_VER)
    return _rotl(x, r);
#else
    return (x << r) | (x >> (32 - r));
#endif
}

uint32_t s4_crandom_eval_exact(uint32_t seed, uint32_t counter) {
    // Exact bit-for-bit match of Stellaris 0x01c3e32e..0x01c3e383 (CRandom::GenerateBatch).
    uint32_t x = seed - counter * 0x4ad685b3u;
    x ^= (x >> 8);
    x += 0x68e31da4u;
    x ^= (x << 8);
    x *= 0x1b56c4e9u;
    x ^= (x >> 8);
    x *= 0x92d68ca2u;
    x ^= (x >> 8);
    return x & 0x7fffffffu;
}

uint32_t s4_murmur3_u32_exact(const uint32_t* data, int32_t count) {
    // Exact bit-for-bit match of Stellaris 0x01d06850(seed=0, data, count*4) -> 0x01d066b0.
    if (count <= 0 || !data) return 0u;
    uint32_t h = 0u;
    for (int32_t i = 0; i < count; ++i) {
        uint32_t k = data[i] * 0xcc9e2d51u;
        k = s4m_rotl32(k, 15);
        k *= 0x1b873593u;
        h ^= k;
        h = s4m_rotl32(h, 13);
        h = (h + 0xfaddaf14u) * 5u; // identical to h*5 + 0xe6546b64
    }
    h ^= static_cast<uint32_t>(count) * 4u;
    h ^= (h >> 16);
    h *= 0x85ebca6bu;
    h ^= (h >> 13);
    h *= 0xc2b2ae35u;
    h ^= (h >> 16);
    return h;
}

int64_t s4m_fixed_mul_exact(int64_t a, int64_t b) {
    constexpr uint64_t kMulOff  = 0xb504f333ULL;
    constexpr uint64_t kMulSpan = 0x16a09e666ULL;
    if ((static_cast<uint64_t>(a) + kMulOff) <= kMulSpan &&
        (static_cast<uint64_t>(b) + kMulOff) <= kMulSpan) {
        return (a * b) / kS4FixedScale;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / kS4FixedScale;
    const int64_t r  = hi - q * kS4FixedScale;
    return (r * lo) / kS4FixedScale + q * lo;
}

int64_t s4_fixed_div_exact(int64_t num, int64_t den) {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL;
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * kS4FixedScale) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) {
        return num / (den / kS4FixedScale);
    }
    const int64_t n_hi = (num / kS4FixedScale) * kS4FixedScale;
    const int64_t n_lo = num - n_hi;
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    return (n_lo * kS4FixedScale) / den + (r1 * kS4FixedScale) / den + q1 * kS4FixedScale;
}

int64_t s4_sin_quarter_taylor_exact(int64_t x) {
    int64_t term = x;
    int64_t sum  = 0;
    int32_t fact = 1;
    int32_t k    = 2;
    bool    add  = true;
    for (int iter = 0; iter < 3; ++iter) {
        const int64_t q = term / static_cast<int64_t>(fact);
        sum = add ? (sum + q) : (sum - q);
        const int64_t t1 = s4m_fixed_mul_exact(term, x);
        term = s4m_fixed_mul_exact(t1, x);
        add = !add;
        fact *= k * (k + 1);
        k += 2;
    }
    return sum;
}

void s4_build_sin_quarter_lut(int32_t* out_lut) {
    if (!out_lut) return;
    for (size_t i = 0; i < kS4SinLutSize; ++i) {
        out_lut[i] = static_cast<int32_t>(s4_sin_quarter_taylor_exact(static_cast<int64_t>(i)));
    }
}

int64_t s4_fixed_sin_lut(int64_t angle, const int32_t* lut) {
    int64_t r = angle % kS4FixedTwoPiMod;
    if (r < 0) r += kS4FixedTwoPiMod;
    bool neg = false;
    if (r > kS4FixedPiFold) {
        r -= kS4FixedPiFold;
        neg = true;
    }
    if (r > kS4FixedPiHalfMax) {
        r = 0x4cb30LL - r;
    }
    const int64_t val = static_cast<int64_t>(lut[static_cast<size_t>(r)]);
    return neg ? -val : val;
}

int64_t s4_fixed_cos_lut(int64_t angle, const int32_t* lut) {
    return s4_fixed_sin_lut(angle + kS4FixedPiHalfMax, lut);
}

int64_t s4_isqrt64_exact(int64_t n) {
    if (n <= 1) return n;
    const uint64_t un = static_cast<uint64_t>(n);
    uint64_t r = static_cast<uint64_t>(std::sqrt(static_cast<double>(un)));
    while ((r + 1ULL) * (r + 1ULL) <= un) {
        ++r;
    }
    while (r * r > un) {
        --r;
    }
    return static_cast<int64_t>(r);
}

int64_t s4_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                    int64_t two_pi, int64_t turn_divisor) {
    int64_t diff = target_angle - cur_angle;
    if (diff == 0 && max_turn >= 0) {
        return 0;
    }
    if (two_pi > 0) {
        while (diff > kS4FixedPiWrap)  diff -= two_pi;
        while (diff < -kS4FixedPiWrap) diff += two_pi;
    }
    const int64_t abs_diff = (diff < 0) ? -diff : diff;
    int64_t ratio = s4_fixed_div_exact(abs_diff, turn_divisor);
    if (ratio > kS4FixedScale) ratio = kS4FixedScale;
    const int64_t step = s4m_fixed_mul_exact(diff, ratio);
    const int64_t neg_max = -max_turn;
    if (step < neg_max) return neg_max;
    if (step > max_turn) return max_turn;
    return step;
}

uint32_t s4m_fnv1a_u32(uint32_t key) {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x1000193u;
    return h;
}

const uint8_t* s4_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id) {
    if (!map_hdr) return nullptr;
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(map_hdr + 0x08);
    const int32_t  count   = *reinterpret_cast<const int32_t*>(map_hdr + 0x10);
    if (!buckets || count <= 0) return nullptr;
    const int32_t  mask    = *reinterpret_cast<const int32_t*>(map_hdr + 0x14);
    const uint32_t hash    = s4m_fnv1a_u32(fleet_id);
    const int64_t  idx     = static_cast<int64_t>(static_cast<int32_t>(hash) & mask);
    const uint8_t* b       = buckets + idx * 0xC0LL;
    uint8_t psl = 1;
    if (b[0x04] < psl) return nullptr;
    for (;;) {
        if (*reinterpret_cast<const uint32_t*>(b + 0x08) == fleet_id) {
            return (b[0x04] == 0xFFu) ? nullptr : (b + 0x10);
        }
        b += 0xC0;
        ++psl;
        if (psl > b[0x04]) return nullptr;
    }
}

S4HangarModResult s4_scan_hangar_mods_scalar(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count) {
    S4HangarModResult r{};
    if (!ids || !vals_stride16 || count <= 0) return r;
    for (int32_t i = 0; i < count; ++i) {
        const uint32_t id = ids[i];
        if (id == 0x1bfu && !r.found_1bf) {
            r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1bf = true;
            if (r.found_1c0 && r.found_1c1) break;
        } else if (id == 0x1c0u && !r.found_1c0) {
            r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c0 = true;
            if (r.found_1bf && r.found_1c1) break;
        } else if (id == 0x1c1u && !r.found_1c1) {
            r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c1 = true;
            if (r.found_1bf && r.found_1c0) break;
        }
    }
    return r;
}

S4HangarModResult s4_scan_hangar_mods_avx2(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count) {
    S4HangarModResult r{};
    if (!ids || !vals_stride16 || count <= 0) return r;

    int32_t i = 0;
#if defined(__aarch64__)
    if (count >= 8) {
        const uint32x4_t v1bf = vdupq_n_u32(0x1bfu);
        const uint32x4_t v1c0 = vdupq_n_u32(0x1c0u);
        const uint32x4_t v1c1 = vdupq_n_u32(0x1c1u);
        for (; i + 8 <= count; i += 8) {
            const uint32x4_t v0 = vld1q_u32(ids + i);
            const uint32x4_t v1 = vld1q_u32(ids + i + 4);
            const uint32x4_t m0a = vceqq_u32(v0, v1bf), m0b = vceqq_u32(v1, v1bf);
            const uint32x4_t m1a = vceqq_u32(v0, v1c0), m1b = vceqq_u32(v1, v1c0);
            const uint32x4_t m2a = vceqq_u32(v0, v1c1), m2b = vceqq_u32(v1, v1c1);
            const uint32x4_t any = vorrq_u32(vorrq_u32(vorrq_u32(m0a, m1a), m2a),
                                             vorrq_u32(vorrq_u32(m0b, m1b), m2b));
            if (vmaxvq_u32(any) != 0u) {
                for (int32_t k = 0; k < 8; ++k) {
                    const uint32_t id = ids[i + k];
                    if (id == 0x1bfu && !r.found_1bf) {
                        r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + k) * 16u);
                        r.found_1bf = true;
                    } else if (id == 0x1c0u && !r.found_1c0) {
                        r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + k) * 16u);
                        r.found_1c0 = true;
                    } else if (id == 0x1c1u && !r.found_1c1) {
                        r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + k) * 16u);
                        r.found_1c1 = true;
                    }
                }
                if (r.found_1bf && r.found_1c0 && r.found_1c1) {
                    return r;
                }
            }
        }
    }
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    if (count >= 8) {
        const __m256i v1bf = _mm256_set1_epi32(0x1bf);
        const __m256i v1c0 = _mm256_set1_epi32(0x1c0);
        const __m256i v1c1 = _mm256_set1_epi32(0x1c1);
        for (; i + 8 <= count; i += 8) {
            const __m256i v  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i m0 = _mm256_cmpeq_epi32(v, v1bf);
            const __m256i m1 = _mm256_cmpeq_epi32(v, v1c0);
            const __m256i m2 = _mm256_cmpeq_epi32(v, v1c1);
            const __m256i any = _mm256_or_si256(_mm256_or_si256(m0, m1), m2);
            if (!_mm256_testz_si256(any, any)) {
                if (!r.found_1bf) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m0));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1bf = true;
                    }
                }
                if (!r.found_1c0) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m1));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1c0 = true;
                    }
                }
                if (!r.found_1c1) {
                    const int mask = _mm256_movemask_ps(_mm256_castsi256_ps(m2));
                    if (mask != 0) {
                        unsigned long lane = 0;
                        _BitScanForward(&lane, static_cast<unsigned long>(mask));
                        r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i + static_cast<int32_t>(lane)) * 16u);
                        r.found_1c1 = true;
                    }
                }
                if (r.found_1bf && r.found_1c0 && r.found_1c1) {
                    return r;
                }
            }
        }
    }
#endif

    for (; i < count; ++i) {
        const uint32_t id = ids[i];
        if (id == 0x1bfu && !r.found_1bf) {
            r.val_1bf   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1bf = true;
        } else if (id == 0x1c0u && !r.found_1c0) {
            r.val_1c0   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c0 = true;
        } else if (id == 0x1c1u && !r.found_1c1) {
            r.val_1c1   = *reinterpret_cast<const int64_t*>(vals_stride16 + static_cast<size_t>(i) * 16u);
            r.found_1c1 = true;
        }
    }
    return r;
}

void s4_compute_hangar_update_exact(const S4HangarUpdateParams& p,
                                    const S4HangarModResult& mods,
                                    int64_t* out_craft,
                                    int64_t* out_cooldown) {
    // 1. Regen rate per micro-tick (matches 0x00730079..0x0073023c)
    int64_t v_1bf = 0;
    if (mods.found_1bf) {
        v_1bf = mods.val_1bf;
        if (p.clamp_1bf) {
            if (v_1bf < 0) v_1bf = 0;
            else if (v_1bf > kS4FixedScale) v_1bf = kS4FixedScale;
        }
    }
    const int64_t regen_mult = v_1bf + kS4FixedScale;
    const int64_t regen_day  = s4m_fixed_mul_exact(regen_mult, p.base_regen);
    const int64_t regen_tick = s4_fixed_div_exact(regen_day, 1000000LL); // / 10.0 fixed

    // 2. Max strike craft count (matches 0x00bc3e40..0x00bc4002)
    int64_t v_1c1 = 0;
    if (mods.found_1c1) {
        v_1c1 = mods.val_1c1;
        if (p.clamp_1c1) {
            if (v_1c1 < 0) v_1c1 = 0;
            else if (v_1c1 > kS4FixedScale) v_1c1 = kS4FixedScale;
        }
    }
    int64_t count_mult = v_1c1 + kS4FixedScale;
    if (p.min_count_mult > count_mult) count_mult = p.min_count_mult;
    const int64_t base_fixed = static_cast<int64_t>(p.base_count) * kS4FixedScale;
    int64_t scaled = s4m_fixed_mul_exact(base_fixed, count_mult);

    int64_t v_1c0 = 0;
    if (mods.found_1c0) {
        v_1c0 = mods.val_1c0;
        if (p.clamp_1c0) {
            if (v_1c0 < 0) v_1c0 = 0;
            else if (v_1c0 > kS4FixedScale) v_1c0 = kS4FixedScale;
        }
    }
    scaled += v_1c0;

    // Exact floor(scaled / 100000) matching 0x00bc3fc6..0x00bc3ff5
    int64_t q = scaled / kS4FixedScale;
    if ((scaled - q * kS4FixedScale) != 0 && scaled < 0) {
        --q;
    }
    const int64_t max_craft_fixed = static_cast<int64_t>(static_cast<int32_t>(q)) * kS4FixedScale;

    int64_t new_craft = p.cur_craft + regen_tick;
    if (new_craft > max_craft_fixed) new_craft = max_craft_fixed;

    int64_t new_cd = p.cur_cooldown + 10000LL;
    if (new_cd > p.max_cooldown) new_cd = p.max_cooldown;

    *out_craft    = new_craft;
    *out_cooldown = new_cd;
}
