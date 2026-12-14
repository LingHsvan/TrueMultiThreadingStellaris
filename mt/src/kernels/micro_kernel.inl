// Pure C++20 MicroUpdate Math & Fleet-Combat Map Kernel
// Shared between Windows opt_micro.cpp and macOS kernel_micro.cpp.

int64_t fixed_mul_exact(int64_t a, int64_t b) {
    constexpr uint64_t kMulOff  = 0xb504f333ULL;
    constexpr uint64_t kMulSpan = 0x16a09e666ULL;
    if ((static_cast<uint64_t>(a) + kMulOff) <= kMulSpan &&
        (static_cast<uint64_t>(b) + kMulOff) <= kMulSpan) {
        return (a * b) / kFixedScale;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / kFixedScale;
    const int64_t r  = hi - q * kFixedScale;
    return (r * lo) / kFixedScale + q * lo;
}

int64_t fixed_div_exact(int64_t num, int64_t den) {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL;
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * kFixedScale) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) {
        return num / (den / kFixedScale);
    }
    const int64_t n_hi = (num / kFixedScale) * kFixedScale;
    const int64_t n_lo = num - n_hi;
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    return (n_lo * kFixedScale) / den + (r1 * kFixedScale) / den + q1 * kFixedScale;
}

int64_t sin_quarter_taylor_exact(int64_t x) {
    int64_t term = x;
    int64_t sum  = 0;
    int32_t fact = 1;
    int32_t k    = 2;
    bool    add  = true;
    for (int iter = 0; iter < 3; ++iter) {
        const int64_t q = term / static_cast<int64_t>(fact);
        sum = add ? (sum + q) : (sum - q);
        const int64_t t1 = fixed_mul_exact(term, x);
        term = fixed_mul_exact(t1, x);
        add = !add;
        fact *= k * (k + 1);
        k += 2;
    }
    return sum;
}

void build_sin_quarter_lut(int32_t* out_lut) {
    if (!out_lut) return;
    for (size_t i = 0; i < kSinLutSize; ++i) {
        out_lut[i] = static_cast<int32_t>(sin_quarter_taylor_exact(static_cast<int64_t>(i)));
    }
}

int64_t fixed_sin_lut(int64_t angle, const int32_t* lut) {
    int64_t r = angle % kFixedTwoPiMod;
    if (r < 0) r += kFixedTwoPiMod;
    bool neg = false;
    if (r > kFixedPiFold) {
        r -= kFixedPiFold;
        neg = true;
    }
    if (r > kFixedPiHalfMax) {
        r = 0x4cb30LL - r;
    }
    const int64_t val = static_cast<int64_t>(lut[static_cast<size_t>(r)]);
    return neg ? -val : val;
}

int64_t fixed_cos_lut(int64_t angle, const int32_t* lut) {
    return fixed_sin_lut(angle + kFixedPiHalfMax, lut);
}

int64_t isqrt64_exact(int64_t n) {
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

int64_t compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                 int64_t two_pi, int64_t turn_divisor) {
    int64_t diff = target_angle - cur_angle;
    if (diff == 0) {
        if (max_turn >= 0) return 0;
    }
    if (two_pi > 0) {
        while (diff > kFixedPiWrap)  diff -= two_pi;
        while (diff < -kFixedPiWrap) diff += two_pi;
    }
    const int64_t abs_diff = (diff < 0) ? -diff : diff;
    int64_t ratio = fixed_div_exact(abs_diff, turn_divisor);
    if (ratio > kFixedScale) ratio = kFixedScale;
    const int64_t step = fixed_mul_exact(diff, ratio);
    const int64_t neg_max = -max_turn;
    if (step < neg_max) return neg_max;
    if (step > max_turn) return max_turn;
    return step;
}

uint32_t fnv1a_u32(uint32_t key) {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x1000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x1000193u;
    return h;
}

const uint8_t* probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id) {
    if (!map_hdr) return nullptr;
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(map_hdr + 0x08);
    const int32_t  count   = *reinterpret_cast<const int32_t*>(map_hdr + 0x10);
    if (!buckets || count <= 0) return nullptr;
    const int32_t  mask    = *reinterpret_cast<const int32_t*>(map_hdr + 0x14);
    const uint32_t hash    = fnv1a_u32(fleet_id);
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
